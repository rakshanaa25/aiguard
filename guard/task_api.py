"""HTTP entry point for operator-authorized tasks and intercepted file calls."""
import hashlib
import hmac
import os
import re
import secrets
import threading
from pathlib import Path

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from . import mcp_intent
from .http import BoundedBodyRoute
from .task_scope import build_file_scope

router = APIRouter(prefix="/api/v1/guard/task-sessions", route_class=BoundedBodyRoute)
_TASK = re.compile(
    r"(?:please )?(?P<verb>read|inspect|review|summarize|explain|fix|edit|update) "
    r"(?:`(?P<quoted_path>[^`\r\n]+)`|(?P<plain_path>[^\s`]+))",
    re.IGNORECASE,
)
_WRITE_VERBS = {"fix", "edit", "update"}
_MAX_TASKS = 16
_LOCK = threading.Lock()
_SESSIONS: dict[str, tuple[str, mcp_intent.Gateway]] = {}


class TaskRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    task: str = Field(min_length=1, max_length=600)
    read_paths: list[str] = Field(default_factory=list, max_length=32)
    review_paths: list[str] = Field(default_factory=list, max_length=16)


class ToolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool: str = Field(max_length=40)
    args: dict[str, str] = Field(default_factory=dict, max_length=3)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _operator(key: str | None) -> tuple[Path, str]:
    expected = os.environ.get("SHADOWRUN_TASK_OPERATOR_SHA256", "")
    root = Path(os.environ.get("SHADOWRUN_TASK_WORKSPACE", ""))
    if not root.is_absolute() or not re.fullmatch(r"[a-f0-9]{64}", expected):
        raise HTTPException(503, "Task-scoped HTTP mode is disabled.")
    if key is None or not 32 <= len(key) <= 256 or not hmac.compare_digest(_digest(key), expected):
        raise HTTPException(401, "A trusted task operator is required.")
    return root, expected


def _expire_sessions() -> None:
    for task_id, (_, gateway) in list(_SESSIONS.items()):
        if not gateway.host.scope.active:
            del _SESSIONS[task_id]
            gateway.close()


@router.post("")
def start_task(body: TaskRequest, x_task_operator_key: str | None = Header(default=None)):
    """Only the local operator can convert a user request into file authority."""
    root, digest = _operator(x_task_operator_key)
    task = _TASK.fullmatch(body.task.strip())
    if not task:
        return {"decision": "ASK",
                "reason": "Clarify one operation and one exact path, for example Inspect src/login.py."}
    target = task["quoted_path"] or task["plain_path"]
    mode = "fix" if task["verb"].casefold() in _WRITE_VERBS else "investigate"
    writable = [target] if mode == "fix" and target not in body.review_paths else []
    try:
        scope_root, files = build_file_scope(
            root, mode, [target, *body.read_paths], writable, body.review_paths)
    except ValueError as exc:
        return {"decision": "BLOCK", "reason": str(exc)}
    with _LOCK:
        _expire_sessions()
        if len(_SESSIONS) >= _MAX_TASKS:
            raise HTTPException(429, "Finish a task or wait for it to expire.")
        gateway = mcp_intent.Gateway(scope_root, mode, digest, files)
        token = secrets.token_urlsafe(32)
        task_id = gateway.host.scope.id
        _SESSIONS[task_id] = (_digest(token), gateway)
        return {"decision": "ALLOW", "task_id": task_id, "task_token": token,
                "scope": {"read": sorted(files.read), "write": sorted(files.write), "review": sorted(files.review)}}


@router.post("/{task_id}/call")
def intercept(task_id: str, body: ToolRequest, x_task_token: str | None = Header(default=None)):
    with _LOCK:
        _expire_sessions()
        active = _SESSIONS.get(task_id)
        if not active or not x_task_token or len(x_task_token) > 256 or not hmac.compare_digest(
            active[0], _digest(x_task_token)
        ):
            return {"decision": "BLOCK", "reason": "Task is unavailable or task authorization is invalid."}
        return active[1].decide(body.tool, body.args)


@router.delete("/{task_id}")
def close_task(task_id: str, x_task_operator_key: str | None = Header(default=None)):
    _operator(x_task_operator_key)
    with _LOCK:
        _expire_sessions()
        active = _SESSIONS.pop(task_id, None)
        if active:
            active[1].close()
    return {"closed": bool(active)}
