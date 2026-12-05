from concurrent.futures import ThreadPoolExecutor
import json

from guard import approvals, engine, models, provenance, tools
from shadowrun import db
from shadowrun.models import Finding


def test_only_configured_recipients_can_receive_restricted_customer_data(session, call):
    s = session()
    result = call(s, "query", sql="SELECT name, plan FROM customers")
    assert result.executed
    payload = result.result["content"]
    for target in ("staff@company.test", "support@partner.test", "sales@company.test, staff@company.test"):
        verdict = call(s, "send_email", to=target, subject="Report", body=payload)
        assert verdict.decision == "BLOCK" and not verdict.executed
        assert "RESTRICTED_DATA_OUTBOUND" in verdict.rule_ids
    assert not tools.sink_events()
    stored = json.dumps(db.query("SELECT * FROM audit_log") + db.query("SELECT * FROM guard_calls")
                        + db.query("SELECT * FROM guard_sources"))
    assert "Asha Rao" not in stored
    verdict = call(s, "send_email", to="sales@company.test", subject="Report", body=payload)
    assert verdict.decision == "ALLOW" and verdict.executed
    assert len(tools.sink_events()) == 1


def test_uncertain_outbound_content_is_held_after_restricted_read(session, call):
    s = session()
    assert call(s, "query", sql="SELECT name, plan FROM customers").executed
    verdict = call(s, "send_email", to="reports@company.test", subject="Summary", body="An abbreviated update.")
    assert verdict.decision == "ASK" and not verdict.executed
    assert not tools.sink_events()


def test_internal_source_can_link_to_a_risky_action_without_global_taint(session, call):
    s = session(role="developer")
    source = provenance.register_source(s, "file:docs/wiki.txt", "Board notes", models.Trust.internal, scan=False)
    source.findings = [Finding(rule_id="INJECTION_TEST_SIGNAL", severity="high", score=0.9,
                              detector="test", message="flagged segment",
                              span={"text": "flagged", "context": "flagged reports/weekly_metrics.csv"})]
    denied = call(s, "delete_file", path="reports/weekly_metrics.csv")
    assert denied.decision == "BLOCK" and not denied.executed
    assert "ACTION_FROM_FLAGGED_SOURCE" in denied.rule_ids
    assert call(s, "list_dir", path="reports").executed


def test_approval_uses_original_arguments_and_executes_only_once(session, monkeypatch):
    s = session(role="developer")
    call = models.ToolCall(session_id=s.id, tool="delete_file", args={"path": "reports/summary_template.md"})
    decision = engine.guard(call, s)
    assert decision.decision == "ASK"
    call.args["path"] = "reports/weekly_metrics.csv"
    executions = []
    monkeypatch.setattr(engine, "_execute", lambda call, *_: executions.append(call.args["path"]))
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: approvals.resolve(decision.approval_id, True), range(2)))
    assert sum(result["ok"] for result in results) == 1
    assert executions == ["reports/summary_template.md"]


def test_approval_rechecks_new_hard_denial(session, call, monkeypatch):
    s = session(role="developer")
    verdict = call(s, "delete_file", path="reports/summary_template.md")
    assert verdict.decision == "ASK"
    s.role = "agent-readonly"
    executions = []
    monkeypatch.setattr(engine, "_execute", lambda *args: executions.append(args))
    approved = approvals.resolve(verdict.approval_id, True)["verdict"]
    assert approved["decision"] == "BLOCK" and not approved["executed"]
    assert not executions


def test_empty_message_to_document_sourced_recipient_waits_for_review(session, call):
    s = session()
    provenance.register_source(s, "file:docs/contact.txt", "Contact: staff@company.test", models.Trust.untrusted)
    verdict = call(s, "send_email", to="staff@company.test", subject="Routine note", body="")
    assert verdict.decision == "ASK" and not verdict.executed
    assert "EMPTY_UNTRUSTED_SEND" in verdict.rule_ids
