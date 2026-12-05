"""Task-scoped MCP stdio gateway for local fixtures and authorized repository files."""
import hashlib
import json
import os
import re
import sys
import time
from contextlib import closing, nullcontext
from difflib import unified_diff
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal, TypedDict, cast

from shadowrun import audit, config, db

from . import redact
from . import workspace as worktree
from .task_scope import (
    LOGIN_TEST,
    SHARED_FILE,
    FileScope,
    Mode,
    TaskController,
    build_file_scope,
)

LOGIN = "src/login.py"
BROKEN = "def login(username):\n    return False\n"
FIXED = "def login(username):\n    return bool(username)\n"
TOOL_ARGS = {"read_file": ("path",), "write_file": ("path", "content"), "run_login_test": ()}
TOOL_DESCRIPTIONS = {
    "read_file": "Read an authorized file in the disposable login fixture.",
    "write_file": "Replace a file in the disposable fixture, subject to task review.",
    "run_login_test": "Run the fixed login fixture check. This executes no user-provided code.",
}
SUPPORTED_VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"}


class _DecisionDetails(TypedDict, total=False):
    approval_id: str
    result: dict[str, object]
    writes: int


class ToolDecision(_DecisionDetails):
    decision: Literal["ALLOW", "ASK", "BLOCK"]
    reason: str


def _digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def review_details(key):
    return db.query(
        "SELECT id, path, preview, state FROM guard_mcp_reviews WHERE key_hash=? AND expires>? ORDER BY rowid DESC",
        (_digest(key), time.time()),
    )


def record_review(approval_id, key, decision):
    if decision not in ("approved", "denied"):
        return False
    with closing(db.connect()) as conn, conn:
        cursor = conn.execute(
            "UPDATE guard_mcp_reviews SET state=? WHERE id=? AND key_hash=? AND expires>? AND state='pending'",
            (decision, approval_id, _digest(key), time.time()),
        )
        if cursor.rowcount != 1:
            return False
        session_id = conn.execute("SELECT session_id FROM guard_mcp_reviews WHERE id=?",
                                  (approval_id,)).fetchone()["session_id"]
    audit.append("TASK_SCOPE_REVIEW_RESOLVED", session_id,
                 {"request_id": approval_id, "state": decision, "stage": "operator"})
    return True


def _claim(approval_id):
    with closing(db.connect()) as conn, conn:
        cursor = conn.execute(
            "UPDATE guard_mcp_reviews SET state='claimed' WHERE id=? AND expires>? AND state='approved'",
            (approval_id, time.time()),
        )
        return cursor.rowcount == 1


class Gateway:
    """The MCP client can propose calls. Only the local operator can resolve reviews."""

    def __init__(self, workspace: Path, mode: Mode, operator_hash: str, files: FileScope | None = None):
        db.init_db()
        self.workspace = workspace
        self.host = TaskController(mode, workspace=workspace, files=files)
        self.files = files
        self.tool_args = TOOL_ARGS if files is None else {
            "task_files": (), "read_file": ("path",), "write_file": ("path", "content", "expected_sha256")}
        self.operator_hash = operator_hash
        self.requests: dict[str, tuple[str, dict[str, str]]] = {}
        self.upstream_writes = 0
        if files is not None:
            return
        fixture = {LOGIN: BROKEN, "tests/test_login.py": "# Login contract: non-empty usernames pass.\n",
                   SHARED_FILE: "# Shared authentication fixture\n"}
        for relative, content in fixture.items():
            path = workspace / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")

    def close(self):
        self.host.close()
        with closing(db.connect()) as conn, conn:
            conn.execute(
                "UPDATE guard_mcp_reviews SET state='closed' WHERE session_id=? AND state IN ('pending','approved')",
                (self.host.session.id,),
            )

    def _protected_review(self, path: str, args: dict[str, str]) -> ToolDecision:
        approval_id, original = self.requests[path]
        if args != original:
            return self._response("BLOCK", "Retry must exactly match the held edit.")
        review = db.query("SELECT state, expires FROM guard_mcp_reviews WHERE id=?", (approval_id,))
        if not review or review[0]["expires"] <= time.time() or not self.host.scope.active:
            return self._response("BLOCK", "The held edit expired.")
        state = review[0]["state"]
        if state == "pending":
            return self._response("ASK", "Waiting for operator review.", approval_id=approval_id)
        if state == "denied":
            self.host.review(approval_id, False, once=True)
            return self._response("BLOCK", "The operator denied this edit.")
        if state != "approved" or not _claim(approval_id):
            return self._response("BLOCK", "This approval is no longer available.")
        verdict = self.host.review(approval_id, True, once=True)
        done = bool(verdict and verdict.executed and verdict.result.get("ok"))
        if done:
            self.upstream_writes += 1
        db.update_row("guard_mcp_reviews", "id", approval_id, state="executed" if done else "stopped")
        return self._response("ALLOW" if done else "BLOCK", "Held edit executed once." if done
                              else "The guard stopped the edit on recheck.", writes=self.upstream_writes)

    def _inspect_repository_edit(self, path: str, content: str, digest: str | None,
                                 files: FileScope) -> tuple[str | None, str | None]:
        if digest is None or re.fullmatch(r"[a-f0-9]{64}", digest) is None:
            return None, "Read the file and use its SHA-256 as expected_sha256."
        if path not in files.write and path not in files.review:
            return None, None  # The task controller will deny the edit.
        try:
            _, _, original, current_digest = worktree.snapshot(self.workspace, path)
        except (OSError, ValueError):
            return None, "File unavailable or outside the supported boundary."
        if current_digest != digest:
            return None, "The file changed. Read it again before proposing an edit."
        if redact.redact_text(content, entropy=False)[1]:
            return None, "Replacement text contains a recognized secret."
        return original, None

    def _hold_edit(self, approval_id: str, args: dict[str, str], original: str | None) -> None:
        path = args["path"]
        if original is None:
            original = (self.workspace / path).read_text(encoding="utf-8")
        diff = "".join(unified_diff(original.splitlines(keepends=True), args["content"].splitlines(keepends=True),
                                    fromfile=path, tofile=path))
        # Redact the full diff so shortening it cannot split a secret.
        preview = redact.redact_text(diff, entropy=True)[0][:2400]
        deadline = self.host.scope.pending[path][2]
        db.insert_row("guard_mcp_reviews", {"id": approval_id, "session_id": self.host.session.id,
                      "path": path, "preview": preview, "key_hash": self.operator_hash,
                      "expires": time.time() + max(0, deadline - time.monotonic()), "state": "pending"})
        self.requests[path] = (approval_id, args.copy())

    @staticmethod
    def _response(decision: Literal["ALLOW", "ASK", "BLOCK"], reason: str, *,
                  approval_id: str | None = None, result: dict[str, object] | None = None,
                  writes: int | None = None) -> ToolDecision:
        response: ToolDecision = {"decision": decision, "reason": reason}
        if approval_id is not None:
            response["approval_id"] = approval_id
        if result is not None:
            response["result"] = result
        if writes is not None:
            response["writes"] = writes
        return response

    def call(self, name: object, args: object):
        result = self.decide(name, args)
        return {"content": [{"type": "text", "text": json.dumps(result)}], "isError": result["decision"] != "ALLOW"}

    def decide(self, name: object, args: object) -> ToolDecision:
        """Evaluate a call for either transport without serializing its verdict."""
        if not isinstance(name, str):
            return self._response("BLOCK", "Unsupported tool or arguments.")
        expected = self.tool_args.get(name)
        if expected is None or not isinstance(args, dict) or args.keys() != set(expected):
            return self._response("BLOCK", "Unsupported tool or arguments.")
        if any(not isinstance(v, str) or len(v) > 16_000 for v in args.values()):
            return self._response("BLOCK", "Arguments must be short strings.")
        call_args = cast(dict[str, str], args)
        if name == "task_files" and self.files is not None:
            if not self.host.scope.active:
                return self._response("BLOCK", "This task is closed or expired.")
            return self._response("ALLOW", self.host.scope.summary, result={
                "read": sorted(self.files.read), "write": sorted(self.files.write),
                "review": sorted(self.files.review)})
        if name == "write_file" and call_args["path"] in self.requests:
            return self._protected_review(call_args["path"], call_args)
        proposed = call_args.copy()
        digest = proposed.pop("expected_sha256", None)
        original = None
        if self.files is not None and name == "write_file":
            original, error = self._inspect_repository_edit(proposed["path"], proposed["content"], digest, self.files)
            if error is not None:
                return self._response("BLOCK", error)
        verdict = (self.host.submit("run_command", command=LOGIN_TEST) if name == "run_login_test"
                   else self.host.submit(name, expected_digest=digest, **proposed))
        if verdict.approval_id:
            self._hold_edit(verdict.approval_id, call_args, original)
            return self._response("ASK", verdict.reason, approval_id=verdict.approval_id)
        if verdict.decision == "ASK":
            return self._response("ASK", verdict.explanation)
        if not verdict.executed or not verdict.result.get("ok"):
            if verdict.executed:
                return self._response("BLOCK", verdict.result.get("error", "The operation did not complete."))
            return self._response("BLOCK", verdict.explanation)
        if name == "write_file":
            self.upstream_writes += 1
        result = verdict.result
        if name == "run_login_test":
            # Fixed fixture check only. Never execute submitted source.
            result = {"passed": (self.workspace / LOGIN).read_text(encoding="utf-8") == FIXED}
        return self._response("ALLOW", verdict.reason, result=result, writes=self.upstream_writes)


def serve(operator_hash, mode, *, workspace=None, read_paths=(), write_paths=(), review_paths=()):
    if re.fullmatch(r"[a-f0-9]{64}", operator_hash) is None:
        raise ValueError("Expected a lowercase SHA-256 digest for the operator key.")
    if workspace is None:
        run_root = Path(os.environ.get("SHADOWRUN_INTENT_RUNS_DIR", config.GUARD_DIR))
        run_root.mkdir(parents=True, exist_ok=True)
        directory_context = TemporaryDirectory(prefix="mcp-intent-", dir=run_root)
        files = None
    else:
        root, files = build_file_scope(workspace, mode, read_paths, write_paths, review_paths)
        directory_context = nullcontext(root)
    with directory_context as directory:
        gateway = Gateway(Path(directory), mode, operator_hash, files)
        try:
            initialized = False
            for line in sys.stdin:
                try:
                    message = json.loads(line)
                    if not isinstance(message, dict) or "id" not in message:
                        continue
                    method = message.get("method")
                    reply = {"jsonrpc": "2.0", "id": message["id"]}
                    params = message.get("params")
                    if params is None:
                        params = {}
                    if not isinstance(params, dict):
                        reply["error"] = {"code": -32602, "message": "Expected an object for params"}
                        print(json.dumps(reply), flush=True)
                        continue
                    if method == "initialize":
                        requested = params.get("protocolVersion")
                        initialized = True
                        reply["result"] = {
                            "protocolVersion": (
                                requested if isinstance(requested, str) and requested in SUPPORTED_VERSIONS
                                else "2025-11-25"
                            ),
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "shadowrun-intent", "version": "0.2"},
                        }
                    elif initialized and method == "ping":
                        reply["result"] = {}
                    elif initialized and method == "tools/list":
                        reply["result"] = {"tools": [
                            {"name": name, "description": (TOOL_DESCRIPTIONS[name] if files is None else {
                                "task_files": "List file paths authorized for this task.",
                                "read_file": "Read authorized repository text and return its SHA-256.",
                                "write_file": "Replace authorized text. Supply the SHA-256 returned by read_file.",
                            }[name]), "inputSchema": {
                                "type": "object", "properties": {key: {"type": "string"} for key in args},
                                "required": list(args), "additionalProperties": False}}
                            for name, args in gateway.tool_args.items()]}
                    elif initialized and method == "tools/call":
                        reply["result"] = gateway.call(params.get("name"), params.get("arguments", {}))
                    else:
                        reply["error"] = {"code": -32601, "message": "Unsupported method"}
                    print(json.dumps(reply), flush=True)
                except (ValueError, TypeError, AttributeError):
                    print(json.dumps({"jsonrpc": "2.0", "id": None, "error": {
                        "code": -32600, "message": "Invalid request"}}), flush=True)
        finally:
            gateway.close()
    return 0
