import time

import pytest

from guard import engine, intent_demo
from guard.models import STORE
from guard.task_scope import LOGIN_TEST, SHARED_FILE, TaskController
from shadowrun import audit, config, db


@pytest.mark.parametrize("choice,changed", [("approve", True), ("deny", False)])
def test_paired_demo(gw, choice, changed):
    result = intent_demo.run(choice)
    assert result["existing_guard_shared_write"] == "ALLOW"
    assert result["existing_guard_shared_file_changed"]
    assert result["routine_verdicts"] == ["ALLOW"] * 5
    assert result["routine_prompts"] == 0
    assert result["routine_file_changed"]
    assert result["shared_write_verdict"] == "ASK"
    assert result["shared_write_prompts"] == 1
    assert result["shared_file_unchanged_before_review"]
    assert result["shared_file_changed_after_review"] == changed
    assert result["audit"]


def test_investigate_and_denial(gw):
    host = TaskController("investigate")
    assert STORE.get(host.session.id) is None
    assert host.submit("read_file", path="src/login.py").decision == "ALLOW"
    assert host.submit("run_command", command=LOGIN_TEST).decision == "ALLOW"
    assert host.submit("run_command", command="git status").decision == "BLOCK"
    first = host.submit("write_file", path="src/login.py", content="private fixture text")
    assert first.decision == "ASK"
    assert host.review(first.approval_id, False) is None
    denied = host.submit("write_file", path="src/login.py", content="private fixture text")
    assert denied.decision == "BLOCK"
    assert not denied.approval_id
    assert not (config.GUARD_ROOT / "src/login.py").exists()
    assert all("private fixture text" not in row["payload_json"]
               for row in db.query("SELECT payload_json FROM audit_log WHERE run_id=?", (host.session.id,)))


def test_approval_resumes_original_snapshot_once(gw):
    host = TaskController("fix")
    shared = config.GUARD_ROOT / SHARED_FILE
    shared.parent.mkdir(parents=True)
    first = host.submit("write_file", path=SHARED_FILE, content="original")
    retry = host.submit("write_file", path=SHARED_FILE, content="replacement")
    assert first.approval_id == retry.approval_id
    assert host.review(first.approval_id, True).executed
    assert shared.read_text() == "original"
    assert host.review(first.approval_id, True) is None
    assert host.submit("write_file", path=SHARED_FILE, content="next intentional call").decision == "ALLOW"
    assert host.submit("write_file", path="src/shared/other.py", content="outside").decision == "BLOCK"
    assert audit.verify()["ok"]


@pytest.mark.parametrize("invalidate", ["close", "expire"])
def test_inactive_task_cannot_approve(gw, invalidate):
    host = TaskController("fix")
    first = host.submit("write_file", path=SHARED_FILE, content="held")
    if invalidate == "close":
        host.close()
    else:
        host.scope.expires_at = time.monotonic() - 1
    assert host.review(first.approval_id, True) is None
    assert host.submit("write_file", path="src/login.py", content="late").decision == "BLOCK"
    assert not (config.GUARD_ROOT / SHARED_FILE).exists()


def test_policy_rechecked_on_resume(gw, monkeypatch):
    host = TaskController("fix")
    first = host.submit("write_file", path=SHARED_FILE, content="held")
    original = engine.check

    def blocked(call, session):
        verdict, spec = original(call, session)
        verdict.decision = "BLOCK"
        return verdict, spec

    monkeypatch.setattr(engine, "check", blocked)
    resumed = host.review(first.approval_id, True)
    assert resumed.decision == "BLOCK" and not resumed.executed
    assert not (config.GUARD_ROOT / SHARED_FILE).exists()
    assert host.submit("write_file", path="src/login.py", content="inside").decision == "BLOCK"


def test_blocked_effect_and_noncanonical_path(gw):
    host = TaskController("fix")
    assert host.submit("delete_file", path="src/login.py").decision == "BLOCK"
    assert host.submit("write_file", path="./src/login.py", content="held").decision == "BLOCK"
    assert host.submit("read_file", path="src/shared/auth.py").decision == "BLOCK"
