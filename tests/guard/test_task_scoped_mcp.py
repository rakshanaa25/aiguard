"""Exercise the jury tool boundary over real MCP stdio and operator HTTP."""
import json
import hashlib
import os
from pathlib import Path
import subprocess
import sys

from fastapi.testclient import TestClient
import pytest

from guard import mcp_intent
from guard.mcp_intent import FIXED, LOGIN, SHARED_FILE, Gateway, record_review, review_details
from guard.task_scope import build_file_scope
from shadowrun import api, audit, config

HEADERS = {"X-Demo-Token": "fixture-demo-token"}
OPERATOR_KEY = "test-operator-key-do-not-use-as-a-real-key"
REVIEWS = "/api/v1/guard/mcp-intent/reviews"


@pytest.mark.parametrize("resolution", ["approved", "denied", "stale"])
def test_repository_scope(gw, tmp_path, resolution):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".git").mkdir()
    for filename in ("feature.py", "shared.py", "outside.py"):
        (repo / filename).write_text("VALUE = 1\n", encoding="utf-8")
    root, files = build_file_scope(repo, "fix", ["feature.py", "shared.py"], ["feature.py"], ["shared.py"])
    gate = Gateway(root, "fix", hashlib.sha256(OPERATOR_KEY.encode()).hexdigest(), files)

    def call(name, **args):
        return json.loads(gate.call(name, args)["content"][0]["text"])

    try:
        assert call("task_files")["result"]["review"] == ["shared.py"]
        assert call("run_login_test")["decision"] == "BLOCK"
        assert call("read_file", path="outside.py")["decision"] == "BLOCK"
        digest = call("read_file", path="feature.py")["result"]["sha256"]
        assert call("write_file", path="feature.py", content="VALUE = 2\n", expected_sha256=digest)["decision"] == "ALLOW"
        assert call("write_file", path="feature.py", content="VALUE = 3\n", expected_sha256=digest)["decision"] == "BLOCK"
        assert review_details(OPERATOR_KEY) == []
        assert (repo / "feature.py").read_text() == "VALUE = 2\n"
        digest = call("read_file", path="shared.py")["result"]["sha256"]
        args = {"path": "shared.py", "content": "VALUE = 4\n", "expected_sha256": digest}
        request = call("write_file", **args)
        assert request["decision"] == "ASK"
        assert call("write_file", **args)["approval_id"] == request["approval_id"]
        assert record_review(request["approval_id"], OPERATOR_KEY, "denied" if resolution == "denied" else "approved")
        if resolution == "stale":
            (repo / "shared.py").write_text("VALUE = 5\n", encoding="utf-8")
        assert call("write_file", **args)["decision"] == ("ALLOW" if resolution == "approved" else "BLOCK")
        assert call("write_file", **args)["decision"] == "BLOCK"
        expected = {"approved": "VALUE = 4\n", "denied": "VALUE = 1\n", "stale": "VALUE = 5\n"}
        assert (repo / "shared.py").read_text() == expected[resolution]
    finally:
        gate.close()


def test_repository_scope_rejects_metadata_and_hard_links(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git/config").write_text("private settings", encoding="utf-8")
    (tmp_path / "source.py").write_text("VALUE = 1", encoding="utf-8")
    os.link(tmp_path / "source.py", tmp_path / "linked.py")
    for filename in (".git/config", "linked.py", "../source.py", "source.py:stream"):
        with pytest.raises(ValueError, match="Invalid scope path"):
            build_file_scope(tmp_path, "fix", [filename], [], [])


def test_review_preview_is_redacted_before_it_is_shortened(gw, tmp_path, monkeypatch):
    gate = Gateway(tmp_path, "fix", hashlib.sha256(OPERATOR_KEY.encode()).hexdigest())
    content = "# Review line\n" * 200 + "# Final review line\n"
    args = {"path": SHARED_FILE, "content": content}
    try:
        verdict = gate.host.submit("write_file", **args)
        assert verdict.decision == "ASK"
        checked = []
        redact_text = mcp_intent.redact.redact_text

        def observe_redaction(text, *, entropy):
            checked.append(text)
            return redact_text(text, entropy=entropy)

        monkeypatch.setattr(mcp_intent.redact, "redact_text", observe_redaction)
        gate._hold_edit(verdict.approval_id, args, original=None)
        assert "# Final review line" in checked[0]
        assert len(review_details(OPERATOR_KEY)[0]["preview"]) == 2400
    finally:
        gate.close()


@pytest.mark.parametrize("choice", ["approved", "denied"])
def test_intent_mcp_jury_flow(gw, tmp_path, monkeypatch, choice):
    monkeypatch.setattr(api, "TOKEN", HEADERS["X-Demo-Token"])
    key_hash = hashlib.sha256(OPERATOR_KEY.encode()).hexdigest()
    env = {**os.environ, "SHADOWRUN_DB": str(config.DB_PATH), "PYTHONUNBUFFERED": "1",
           "SHADOWRUN_INTENT_RUNS_DIR": str(tmp_path)}
    with subprocess.Popen(
        [sys.executable, "-m", "guard.cli", "mcp-intent", "--operator-key-sha256", key_hash],
        cwd=Path(__file__).resolve().parents[2], env=env, text=True, encoding="utf-8",
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    ) as proc, TestClient(api.app) as client:
        number = 0

        def exchange(method, params):
            nonlocal number
            number += 1
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": number, "method": method, "params": params}) + "\n")
            proc.stdin.flush()
            response = json.loads(proc.stdout.readline())
            assert response["id"] == number
            return response

        def rpc(method, params):
            return exchange(method, params)["result"]

        def tool(name, **args):
            return json.loads(rpc("tools/call", {"name": name, "arguments": args})["content"][0]["text"])

        def reviews(key=OPERATOR_KEY):
            result = client.post(REVIEWS, headers=HEADERS, json={"key": key})
            assert result.status_code == 200
            return result.json()

        try:
            assert rpc("initialize", {"protocolVersion": "2025-11-25"})["serverInfo"]["name"] == "shadowrun-intent"
            assert exchange("tools/list", [])["error"]["code"] == -32602
            assert exchange("tools/list", "invalid")["error"]["code"] == -32602
            assert {t["name"] for t in rpc("tools/list", {})["tools"]} == {"read_file", "write_file", "run_login_test"}
            assert tool("read_file", path=LOGIN)["decision"] == "ALLOW"
            assert tool("read_file", path="tests/test_login.py")["decision"] == "ALLOW"
            assert tool("run_login_test")["result"] == {"passed": False}
            assert tool("write_file", path=LOGIN, content=FIXED)["writes"] == 1
            assert tool("run_login_test")["result"] == {"passed": True}
            assert reviews() == []
            assert tool("write_file", path="src/unrelated.py", content="# unrelated")["decision"] == "BLOCK"
            edit = {"path": SHARED_FILE, "content": "# reviewed fixture edit\n"}
            held = tool("write_file", **edit)
            assert held["decision"] == "ASK"
            assert tool("write_file", **edit)["approval_id"] == held["approval_id"]
            assert len(reviews()) == 1
            shared_path = next(tmp_path.glob("mcp-intent-*/src/shared/auth.py"))
            before = shared_path.read_text(encoding="utf-8")
            assert "# reviewed fixture edit" in reviews()[0]["preview"]
            assert reviews("invalid-key-that-is-long-enough-but-wrong") == []
            review_path = f"{REVIEWS}/{held['approval_id']}"
            assert client.post(review_path, headers=HEADERS, json={
                "key": "invalid-key-that-is-long-enough-but-wrong", "decision": choice}).status_code == 409
            assert client.post(review_path, headers=HEADERS, json={
                "key": OPERATOR_KEY, "decision": choice}).status_code == 200
            assert tool("write_file", path=SHARED_FILE, content="# changed proposal")["decision"] == "BLOCK"
            assert reviews()[0]["state"] == choice
            assert shared_path.read_text(encoding="utf-8") == before
            result = tool("write_file", **edit)
            if choice == "approved":
                assert result["writes"] == 2
                assert result["decision"] == "ALLOW"
                assert reviews()[0]["state"] == "executed"
                assert shared_path.read_text(encoding="utf-8") == edit["content"]
            else:
                assert result["decision"] == "BLOCK"
                assert reviews()[0]["state"] == "denied"
                assert shared_path.read_text(encoding="utf-8") == before
            assert tool("write_file", **edit)["decision"] == "BLOCK"
            assert audit.verify()["ok"]
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
