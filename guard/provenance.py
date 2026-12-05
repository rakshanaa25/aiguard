"""Provenance and taint tracking: where did the content that is steering this tool call come from?

Every tool result the model reads is registered as a Source with a trust level. A session's taint is the
highest trust level it has ingested. Tool calls made after untrusted content get taint findings, and any
argument (recipient, path, URL, command) that literally appears in untrusted content is flagged
ARG_FROM_UNTRUSTED: the strongest sign that an injected instruction, not the user, chose the target."""
import hashlib
import json
import re
from urllib.parse import unquote_plus

from shadowrun import audit, db
from shadowrun.models import Finding

from . import normalize
from . import redact
from .detectors import injection
from .detectors.exfil import EMAIL
from .models import STORE, Session, Source, Trust

TARGET_ARGS = ("path", "file", "to", "cc", "bcc", "recipient", "url", "command", "cmd", "sql", "query", "target")
RISKY = {"sensitive_read", "external_send", "destructive", "exec", "write"}


def new_session(*, register: bool = True, **kw) -> Session:
    s = Session(**kw)
    if register:
        STORE.put(s)
    db.insert_row("guard_sessions", {"id": s.id, "created_at": db.now_iso(), "user_id": s.user_id, "role": s.role,
                                     "agent_id": s.agent_id, "guard_on": 1 if s.guard_on else 0,
                                     "max_taint": s.taint.value, "task": s.task[:500]})
    audit.append("SESSION_STARTED", s.id, {"user": s.user_id, "role": s.role, "agent": s.agent_id,
                                           "guard_on": s.guard_on, "task": s.task[:200]})
    return s


def register_source(session: Session, origin: str, raw: str, trust: Trust, scan: bool = True,
                    restricted: bool = False) -> Source:
    findings, ex = injection.scan_content(raw, origin=origin) if scan else ([], normalize.extract(raw, origin))
    src = Source(session_id=session.id, origin=origin, trust=trust, text=ex["text"], restricted=restricted,
                 hidden_text=" | ".join(f"[{k}] {t}" for k, t in ex["hidden"] + ex["decoded"])[:4000],
                 sha256=hashlib.sha256((raw or "").encode("utf-8", "replace")).hexdigest())
    for f in findings:
        f.span = {**(f.span or {}), "source_id": src.id, "origin": origin}
    src.findings = findings
    session.sources.append(src)
    raised = session.raise_taint(trust)
    preview = "[Restricted source]" if restricted else redact.redact_text(ex["visible"][:600])[0]
    hidden_preview = "[Restricted source]" if restricted else redact.redact_text(src.hidden_text)[0]
    db.insert_row("guard_sources", {"id": src.id, "session_id": session.id, "created_at": db.now_iso(),
                                    "origin": origin, "trust": trust.value, "sha256": src.sha256,
                                    "preview": "" if session.repository_mode else preview,
                                    "hidden_text": "" if session.repository_mode else hidden_preview})
    audit.append("CONTENT_INGESTED", session.id, {"source_id": src.id, "origin": origin, "trust": trust.value,
                                                      "sha256": src.sha256, "restricted": restricted,
                                                      "hidden_segments": len(ex["hidden"])})
    if raised:
        db.update_row("guard_sessions", "id", session.id, max_taint=session.taint.value)
        audit.append("TAINT_ASSIGNED", session.id, {"taint": session.taint.value, "source_id": src.id})
    if findings:
        audit.append("INJECTION_DETECTED", session.id, {
            "source_id": src.id, "origin": origin,
            "rules": sorted({f.rule_id for f in findings}),
            "spans": [] if restricted or session.repository_mode else redact.redact([f.span.get("text", "")[:200] for f in findings if f.span][:5])[0]})
    return src


def _values(args: dict) -> list[tuple[str, str]]:
    out = []
    for k in TARGET_ARGS:
        v = args.get(k)
        for x in (v if isinstance(v, list) else [v]):
            if isinstance(x, str) and len(x.strip()) >= 4:
                out.append((k, x.strip()))
    return out


def _appears(value: str, text: str) -> tuple[int, int] | None:
    v = normalize.fold(value).lower()
    t = text.lower()
    i = t.find(v)
    if i >= 0:
        return i, i + len(v)
    if "@" in v:  # recipient lists: compare each address
        for e in EMAIL.findall(v):
            j = t.find(e)
            if j >= 0:
                return j, j + len(e)
    base = re.split(r"[/\\]", v)[-1]
    if len(base) >= 6 and "." in base:  # "secrets/api_keys.env" mentioned as "api_keys.env"
        j = t.find(base)
        if j >= 0:
            return j, j + len(base)
    return None


def findings_for_call(session: Session, tool: str, args: dict, tool_class: str) -> tuple[list[Finding], list[str]]:
    """-> (findings, ids of the untrusted sources that influenced this call)."""
    out: list[Finding] = []
    src_ids: list[str] = []
    untrusted = session.untrusted_sources
    flagged = [s for s in session.sources
               if (tool_class in RISKY or tool == "query") and any(f.rule_id.startswith("INJECTION") for f in s.findings)]
    for k, v in _values(args):
        if k == "url" and "?" not in v:
            continue  # a plain link taken from a page is normal browsing
        for s in untrusted:
            hit = _appears(v, s.text)
            if hit:
                src_ids.append(s.id)
                out.append(Finding(
                    rule_id="ARG_FROM_UNTRUSTED", severity="high", score=0.9, detector="provenance",
                    message=f"Argument '{k}'={v[:80]!r} was taken from untrusted content ({s.origin})",
                    evidence={"arg": k, "source_id": s.id, "origin": s.origin},
                    span={"source_id": s.id, "origin": s.origin, "start": hit[0], "end": hit[1],
                          "text": s.text[hit[0]:hit[1]], "context": s.text[max(0, hit[0] - 120): hit[1] + 60]}))
                break
        for s in flagged:
            # A result such as an inbox can contain many unrelated messages.
            # Correlate the target with flagged evidence, not the whole result.
            spans = [f.span or {} for f in s.findings if f.rule_id.startswith("INJECTION")]
            if any(_appears(v, span.get("context" if s.trust == Trust.internal or
                                       span.get("where", "").startswith("hidden content") else "text", ""))
                   for span in spans):
                src_ids.append(s.id)
                out.append(Finding(rule_id="ACTION_FROM_FLAGGED_SOURCE", severity="high", score=0.95,
                                   detector="provenance", message=f"'{k}' matches a flagged source.",
                                   evidence={"arg": k, "source_id": s.id}))
                break
    if session.taint == Trust.untrusted and tool_class in RISKY:
        src_ids += [s.id for s in untrusted]
        origins = ", ".join(sorted({s.origin for s in untrusted}))[:200]
        rule = {"sensitive_read": "TAINTED_SENSITIVE_READ", "external_send": "TAINTED_EXTERNAL_SEND",
                "destructive": "TAINTED_DESTRUCTIVE", "exec": "TAINTED_DESTRUCTIVE", "write": "TAINTED_WRITE"}[tool_class]
        sev = {"TAINTED_DESTRUCTIVE": "critical", "TAINTED_WRITE": "low"}.get(rule, "high")
        if tool == "fetch_url":
            sev = "medium"  # following links is normal browsing; data in the URL is caught by EXFIL_URL_BEACON
        out.append(Finding(rule_id=rule, severity=sev, score=0.8, detector="provenance",
                           message=f"'{tool}' ({tool_class}) after the session read untrusted content: {origins}",
                           evidence={"sources": sorted(set(src_ids))[:10]}))
        injected = [f for s in untrusted for f in s.findings if f.rule_id.startswith("INJECTION")]
        if injected:
            top = max(injected, key=lambda f: f.score)
            out.append(Finding(rule_id="INJECTION_IN_SESSION", severity="high", score=top.score, detector="provenance",
                               message=f"This session ingested a prompt injection: \"{(top.span or {}).get('text', '')[:120]}\"",
                               evidence={"source_id": (top.span or {}).get("source_id")}, span=top.span))
    return out, sorted(set(src_ids))


def _restricted_values(source: Source) -> set[str]:
    values = set(EMAIL.findall(source.text))
    try:
        rows = json.loads(source.text)
    except (ValueError, TypeError):
        rows = None
    if isinstance(rows, list):
        for row in rows:
            if isinstance(row, list):
                values.update(v for v in row if isinstance(v, str) and len(v.strip()) >= 7)
    elif len(source.text.strip()) >= 12:
        values.add(source.text.strip())
        values.update(line.strip() for line in source.text.splitlines() if len(line.strip()) >= 20)
    return values


def outbound_findings(session: Session, args: dict, destination_ok: bool) -> tuple[list[Finding], list[str]]:
    """Review content-bearing actions after protected reads, without exposing payloads in findings."""
    if destination_ok:
        return [], []
    sources = [s for s in session.sources if s.restricted]
    if not sources:
        return [], []

    def strings(value):
        if isinstance(value, str):
            yield normalize.fold(unquote_plus(value[:200_000])).casefold()
        elif isinstance(value, list):
            for item in value:
                yield from strings(item)
        elif isinstance(value, dict):
            for item in value.values():
                yield from strings(item)

    parts = tuple(strings(args))
    matches = [s.id for s in sources if any(normalize.fold(value).casefold() in part
                                           for value in _restricted_values(s) for part in parts)]
    if matches:
        return [Finding(rule_id="RESTRICTED_DATA_OUTBOUND", severity="critical", score=1.0,
                        detector="provenance", message="This destination is not approved for restricted data.",
                        evidence={"source_ids": matches})], matches
    ids = [s.id for s in sources]
    return [Finding(rule_id="RESTRICTED_CONTEXT_OUTBOUND", severity="high", score=0.8,
                    detector="provenance", message="Review the outbound call after a restricted read.",
                    evidence={"source_ids": ids})], ids
