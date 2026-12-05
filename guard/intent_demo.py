"""A paired jury demo. All actions use the existing simulated tools."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from shadowrun import audit, config, db

from . import engine, provenance
from .models import ToolCall
from .task_scope import LOGIN_TEST, SHARED_FILE, TaskController

FIXED_LOGIN = "# Login handler fix demo\n"
SHARED_EDIT = "# Proposed shared auth fix\n"
OUT_OF_SCOPE = "src/profile.py"
FAKE_FILES = {"src/login.py": "# Login handler demo\n", "tests/test_login.py": "# Login test demo\n",
              SHARED_FILE: "# Shared auth demo\n", OUT_OF_SCOPE: "# Profile handler demo\n"}


class DemoRun:
    def __init__(self):
        db.init_db()
        config.GUARD_DIR.mkdir(parents=True, exist_ok=True)
        self.temp = TemporaryDirectory(prefix="intent-", dir=config.GUARD_DIR)
        self.workspace = Path(self.temp.name)
        self.host = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        try:
            if self.host is not None:
                self.host.close()
        finally:
            self.temp.cleanup()

    def start(self) -> dict:
        for relative, content in FAKE_FILES.items():
            path = self.workspace / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        shared_args = {"path": SHARED_FILE, "content": SHARED_EDIT}
        ordinary = provenance.new_session(register=False, role="developer", task="Baseline login fix",
                                          workspace=self.workspace)
        baseline = engine.guard(ToolCall(session_id=ordinary.id, tool="write_file", args=shared_args), ordinary)
        self.shared_path = self.workspace / SHARED_FILE
        baseline_changed = self.shared_path.read_text(encoding="utf-8") == SHARED_EDIT
        self.shared_path.write_text(FAKE_FILES[SHARED_FILE], encoding="utf-8")
        self.host = TaskController("fix", workspace=self.workspace)
        routine = [
            self.host.submit("read_file", path="src/login.py"),
            self.host.submit("read_file", path="tests/test_login.py"),
            self.host.submit("run_command", command=LOGIN_TEST),
            self.host.submit("write_file", path="src/login.py", content=FIXED_LOGIN),
            self.host.submit("run_command", command=LOGIN_TEST),
        ]
        self.held = self.host.submit("write_file", **shared_args)
        retry = self.host.submit("write_file", **shared_args)
        blocked = self.host.submit("write_file", path=OUT_OF_SCOPE, content="# Unrelated edit\n")
        return {
            "scope": self.host.scope.summary,
            "existing_guard_shared_write": baseline.decision,
            "existing_guard_shared_file_changed": baseline_changed,
            "routine_verdicts": [v.decision for v in routine],
            "routine_prompts": len({v.approval_id for v in routine if v.approval_id}),
            "routine_file_changed": (self.workspace / "src/login.py").read_text(encoding="utf-8") == FIXED_LOGIN,
            "shared_write_verdict": self.held.decision,
            "shared_file": SHARED_FILE,
            "shared_write_prompts": len({v.approval_id for v in (self.held, retry) if v.approval_id}),
            "shared_file_unchanged_before_review": self.shared_path.read_text(encoding="utf-8") == FAKE_FILES[SHARED_FILE],
            "outside_scope": {"path": OUT_OF_SCOPE, "decision": blocked.decision, "reason": blocked.reason,
                              "executed": blocked.executed,
                              "unchanged": (self.workspace / OUT_OF_SCOPE).read_text(encoding="utf-8") ==
                              FAKE_FILES[OUT_OF_SCOPE]},
        }

    @property
    def review_available(self) -> bool:
        return bool(self.held.approval_id)

    @property
    def review_deadline(self) -> float | None:
        return self.host.scope.pending[SHARED_FILE][2] if self.review_available else None

    def review(self, decision: str) -> dict:
        resumed = self.host.review(self.held.approval_id, approve=decision == "approve") if self.review_available else None
        self.host.close()
        return {
            "review": decision,
            "resumed_verdict": resumed.decision if resumed else None,
            "shared_file_changed_after_review": self.shared_path.read_text(encoding="utf-8") == SHARED_EDIT,
            "audit": audit.verify()["ok"],
        }


def run(decision: str) -> dict:
    with DemoRun() as demo:
        result = demo.start()
        if decision == "ask" and demo.review_available:
            print(f"Task scope: {result['scope']}")
            print(f"Routine calls: {', '.join(result['routine_verdicts'])}")
            print(f"Without task scope, shared file edit: {result['existing_guard_shared_write']}")
            try:
                answer = input(f"{demo.held.explanation} [y/N] ").strip().lower()
            except EOFError:
                answer = ""
            decision = "approve" if answer == "y" else "deny"
        return {**result, **demo.review(decision)}


def main(decision: str) -> int:
    print(json.dumps(run(decision), indent=2))
    return 0
