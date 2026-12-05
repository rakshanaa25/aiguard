# Shadow-Run · Intent Firewall build blueprint

> Team Akrasia · Clash of Commits · PS-CYB-02  
> Target: `harsshadmax/ai-guard-3.0`  
> Source snapshot: `harsshadmax/shadow93` at `e366847437ea6ab019db562bc1fa22e96208117f`

## Part A · Build instructions for Codex

```text
Read docs/blueprint.md and the repository instructions. Verify that the target
is harsshadmax/ai-guard-3.0. Use the complete tracked Shadow93 runtime snapshot
as the baseline. Keep Shadow93 read-only. Implement and verify Part C in order
if resuming from the baseline. If the code is already present, rerun Part D and
report actual results. Publish changes only to ai-guard-3.0.
```

Use the existing Python guard, policies, audit log, and simulated tools. Keep work in the new repository. Preserve the source snapshot's runtime behavior and the source repository's history. The jury demo uses fake files in a disposable workspace and a simulated test command. The demo requires neither Docker nor a model API key.

## Part B · Product behavior

The Intent Firewall gives the guard the authorization for the current task. It keeps routine work moving, and asks once when an eligible change goes beyond the scope.

| What the user asks | What runs automatically | When Shadow-Run asks |
|---|---|---|
| Investigate the login failure | Read the two demo login files and run the named simulated login test. | An eligible file edit needs approval. |
| Fix the login failure | Read and edit the two demo login files and run the named simulated login test. | Editing the exact shared authentication file needs approval once per task. |

The trusted host selects a structured scope and binds it to one task and session. A role or security policy block still applies. Unsupported actions, unknown files and inactive tasks stop before execution. The host reuses pending reviews for repeated proposals. Denial suppresses another prompt for the same file within that task. Approval grants that exact file for the remaining task and resumes the original pending call at most once, after rechecking policy. Closing the task or letting it expire invalidates pending approvals.

The CLI is the supported interface for the Intent Firewall MVP. The trusted in-process controller owns the task and the approval method. Its sessions are excluded from the general tool-call registry. Existing HTTP and MCP integrations retain their existing behavior and have no task-scope enrollment or approval endpoint. A call requiring both security-policy and scope review is held in this MVP. Production identity, free-text scope inference, and combined review are follow-up work.

## Part C · File-by-file build order

| Priority | Files | Implementation and exit check |
|---|---|---|
| 0 · Copy baseline | Complete tracked Shadow93 tree | Pin the source commit and verify the normal guard allows the demo shared-file edit. Retain the prior repo as read-only. |
| 1 · Scope | `guard/task_scope.py`, `guard/provenance.py` | Define Investigate and Fix presets, canonical path checks, task lifecycle, and a host-owned approval queue. Verify general agent routes cannot address the scoped session. |
| 2 · Enforcement | `guard/engine.py`, `shadowrun/audit.py` | Apply task restrictions alongside the existing policy before execution. Recheck policy when resuming an approved call. Append task review and decision events to the audit chain. |
| 3 · Demo | `guard/intent_demo.py`, `guard/cli.py`, `README.md` | Run the same shared-file edit with the ordinary guard and with task scope. Show the scope and accept one interactive decision. Provide deterministic approve and deny modes for testing. |
| 4 · Test | `tests/guard/test_task_scope.py`, existing `tests/guard/` | Verify approval, denial, retry deduplication, replay, closure, expiry, policy precedence, invalid actions, and backwards compatibility. |

## Part D · Test procedure and evidence

From the target repository root with its Python environment active:

```text
python -m pip install -e .
python -m pytest -q tests/guard
python -m guard.cli doctor
python -m guard.cli policy lint
python -m guard.cli intent-demo --review deny
python -m guard.cli intent-demo --review approve
python -m guard.cli intent-demo
python -m guard.cli verify-audit
```

| Check | Observed locally |
|---|---|
| Existing guard and new feature tests | **154 passed**, including eight Intent Firewall cases. |
| Python package build | **Passed.** Built the wheel locally. The demo setup uses an editable checkout for its project files. |
| Guard doctor and policy lint | **Passed.** |
| Original guard with the shared-file proposal | **ALLOW.** |
| Task-scoped routine fix | **Five allowed calls, zero extra prompts.** |
| Task-scoped shared edit submitted twice | **ASK, one distinct review.** File unchanged before review. |
| Deny reviewed edit | File unchanged. |
| Approve reviewed edit | Original held edit resumed and changed the file. |
| Repeated approvals, expired or closed tasks, and current policy blocks | No further execution. |
| Audit chain | Verified in both demo paths. The final local check verified 178 audit entries. |

These results describe the local simulator. Evaluate prompt counts and side effects separately from any earlier attack-blocking benchmark. The original 55% and the updated guard's 80% blocking and 10% false blocks do not measure this feature.

## Part E · Jury walkthrough

1. Run `python -m guard.cli intent-demo`.
2. Point to the routine steps and the single shared-file permission prompt.
3. Deny the request and show that the shared file stays unchanged.
4. Replay the demo, approve the request, and show that the original edit runs once.
5. Explain that the ordinary guard would have allowed that same edit under the developer role.
