"""Task authorization for a trusted in-process host using the demo tools."""
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from shadowrun import audit

from . import engine, provenance
from . import workspace as worktree
from .detectors.pathrisk import resolve
from .models import ToolCall, new_id

LOGIN_FILES = frozenset({"src/login.py", "tests/test_login.py"})
SHARED_FILE = "src/shared/auth.py"
LOGIN_TEST = "pytest tests/test_login.py"
Mode = Literal["investigate", "fix"]


@dataclass(frozen=True)
class FileScope:
    read: frozenset[str]
    write: frozenset[str]
    review: frozenset[str]


def build_file_scope(workspace: Path, mode: Mode, read_paths: Iterable[str],
                     write_paths: Iterable[str], review_paths: Iterable[str]) -> tuple[Path, FileScope]:
    """Validate an operator's file lists for a repository task."""
    root = workspace.resolve()
    if not root.is_dir() or not (root / ".git").exists():
        raise ValueError("--workspace must point to an existing Git checkout.")
    read = frozenset(read_paths)
    write = frozenset(write_paths)
    review = frozenset(review_paths)
    if not read or (write | review) - read or write & review:
        raise ValueError("List at least one read path. Edit and review paths must also be readable and must be disjoint.")
    if mode == "investigate" and write:
        raise ValueError("Investigate mode allows writes through review paths only.")
    for path in sorted(read):
        try:
            worktree.checked_file(root, path)
        except (ValueError, OSError) as error:
            raise ValueError(f"Invalid scope path {path!r}: {error}") from error
    return root, FileScope(read, write, review)


class TaskScope:
    """One task and its decisions. Only the host owns this object."""

    def __init__(self, mode: Mode, ttl_seconds: float, workspace: Path | None = None,
                 files: FileScope | None = None):
        if mode not in ("investigate", "fix") or ttl_seconds <= 0:
            raise ValueError("Expected investigate or fix and a positive task lifetime")
        self.id = new_id("task")
        self.mode = mode
        self.workspace = workspace
        self.files = files
        self.expires_at = time.monotonic() + ttl_seconds
        self.closed = False
        self.grants: set[str] = set()
        self.denied: set[str] = set()
        self.pending: dict[str, tuple[str, ToolCall, float]] = {}

    @property
    def active(self) -> bool:
        return not self.closed and time.monotonic() < self.expires_at

    @property
    def summary(self) -> str:
        if self.files is not None:
            return (f"Read {len(self.files.read)} approved files, edit {len(self.files.write)} files in scope, "
                    f"and ask before editing {len(self.files.review)} designated files.")
        actions = "Read and edit" if self.mode == "fix" else "Read"
        return f"{actions} the two login files and run the simulated login test."

    def evaluate(self, call: ToolCall, verdict, spec):
        if not self.active:
            return "BLOCK", "This task is closed or expired.", None
        if spec.server != "builtin":
            return "BLOCK", "This task only authorizes built-in demo tools.", None
        if self.files is None and call.tool == "run_command" and call.args == {"command": LOGIN_TEST}:
            return "ALLOW", "", None
        if call.tool not in ("read_file", "write_file"):
            return "BLOCK", "This operation is outside the authorized task.", None
        expected = {"path"} if call.tool == "read_file" else {"path", "content"}
        if call.args.keys() != expected or any(not isinstance(value, str) for value in call.args.values()):
            return "BLOCK", "Invalid file operation for this task.", None
        target, resource = resolve(call.args["path"], self.workspace)
        if target is None or resource != call.args["path"]:
            return "BLOCK", "Use a canonical file path in the task workspace.", None
        readable = self.files.read if self.files else LOGIN_FILES
        writable = self.files.write if self.files else LOGIN_FILES if self.mode == "fix" else frozenset()
        reviewable = self.files.review if self.files else LOGIN_FILES | {SHARED_FILE}
        if call.tool == "read_file" and resource in readable:
            return "ALLOW", "", None
        if call.tool == "write_file" and (resource in self.grants or resource in writable):
            return "ALLOW", "", None
        if call.tool == "write_file" and resource in reviewable:
            if resource in self.denied:
                return "BLOCK", "The user declined this file edit for the task.", None
            if verdict.decision == "ASK":
                return "ASK", "This edit needs both task-scope and security-policy review.", None
            now = time.monotonic()
            request = self.pending.get(resource)
            if request is not None and request[2] <= now:
                self.pending.pop(resource)
                self.denied.add(resource)
                return "BLOCK", "The task-scope approval timed out.", None
            if request is None:
                from shadowrun import config

                request = (new_id("scope"), call.model_copy(deep=True),
                           min(self.expires_at, now + config.GUARD_APPROVAL_TTL_S))
                self.pending[resource] = request
                audit.append("TASK_SCOPE_REVIEW_REQUESTED", call.session_id,
                             {"task_id": self.id, "request_id": request[0], "resource": resource})
            return "ASK", f"Allow edits to {resource} for this task?", request[0]
        return "BLOCK", "This file is outside the authorized task.", None


class TaskController:
    """Trusted host API. Keep the controller and its session off agent-facing routes."""

    def __init__(self, mode: Mode, *, ttl_seconds: float = 600, workspace: Path | None = None,
                 files: FileScope | None = None):
        self.scope = TaskScope(mode, ttl_seconds, workspace, files)
        self._lock = threading.RLock()
        self.session = provenance.new_session(register=False, role="developer",
                                              agent_id="intent-workspace" if files else "intent-demo",
                                              task=self.scope.summary, workspace=workspace,
                                              repository_mode=files is not None)
        audit.append("TASK_SCOPE_STARTED", self.session.id, {"task_id": self.scope.id, "mode": mode})

    def submit(self, tool: str, *, expected_digest: str | None = None, **args):
        with self._lock:
            call = ToolCall(session_id=self.session.id, tool=tool, args=args, expected_digest=expected_digest)
            return engine.guard(call, self.session, task_scope=self.scope)

    def review(self, request_id: str, approve: bool, *, once: bool = False):
        """Resolve once. Approval authorizes the path and resumes only the original snapshot."""
        with self._lock:
            for resource, (pending_id, call, deadline) in list(self.scope.pending.items()):
                if pending_id != request_id:
                    continue
                del self.scope.pending[resource]
                expired = not self.scope.active or deadline <= time.monotonic()
                state = "expired" if expired else "approved" if approve else "denied"
                audit.append("TASK_SCOPE_REVIEW_RESOLVED", self.session.id,
                             {"task_id": self.scope.id, "request_id": request_id,
                              "resource": resource, "state": state})
                if state != "approved":
                    self.scope.denied.add(resource)
                    return None
                baseline, spec = engine.check(call, self.session)
                if spec is None or baseline.decision != "ALLOW":
                    return baseline
                self.scope.grants.add(resource)
                resumed = ToolCall(session_id=self.session.id, tool=call.tool, args=call.args,
                                   expected_digest=call.expected_digest)
                try:
                    return engine.guard(resumed, self.session, task_scope=self.scope)
                finally:
                    if once:
                        self.scope.grants.discard(resource)
            return None

    def close(self):
        with self._lock:
            if not self.scope.closed:
                self.scope.closed = True
                self.scope.pending.clear()
                audit.append("TASK_SCOPE_CLOSED", self.session.id, {"task_id": self.scope.id})
