# Shadow-Run

Shadow-Run is Team Akrasia’s live security guard for AI assistants and their tools, built for Clash of Commits (PS-CYB-02). It checks a proposed tool call before allowing it to run. The **Intent Firewall** adds a second question to the security policy: did the user authorize this action for the current task?

## Challenge vertical and user

**Cybersecurity · PS-CYB-02 · Live Security Guard for AI Assistants and Tools**

Our user is a developer who delegates work to a coding agent with access to a repository. A login fix should let the agent read and edit the login file without interrupting the developer. An edit to shared authentication code should pause and show the proposed diff. Opening a file outside the task should be blocked.

The trusted host gives each task its allowed operations and files. Shadow-Run checks security policy and that task scope before it runs a tool. The developer can approve or deny a held edit. On approval, the client retries the exact call, and Shadow-Run rechecks policy before it uses the approval once.

## Assumptions and limits

- The trusted host defines scope. The agent routes its MCP or HTTP tool calls through Shadow-Run. Direct shell and file access use the client's own controls.
- The hosted walkthrough and 40-case benchmark use simulated tools and data. Local repository mode can work on explicitly authorized files in a real checkout.
- The published 80% blocked and 10% false-block figures come from a replay of the same 40 cases. We still need an independent case set and a signed-in Codex run across representative tasks.

## Live jury demo

Open the [Shadow-Run jury dashboard](https://shadowrun.onrender.com/). It replays a recorded simulation with sample files. The Codex MCP gateway and real workspace access run locally. See [Local MCP setup with Codex](#local-mcp-setup-with-codex).

1. **Zero prompts.** Click **Run login fix**. All five routine tool calls show `ALLOW` with zero approval prompts.
2. **Deny.** The edit to `src/shared/auth.py` shows `ASK` and one approval prompt. Click **Deny** to see that the sample file stays unchanged.
3. **Approve.** Click **Restart login fix**, then **Approve**. The held edit resumes with `ALLOW` and updates the sample file in the simulation.

## Run the task-scope and MCP preflight demo locally

Start the local dashboard using the [setup below](#local-mcp-setup-with-codex), then open [Intent Firewall](http://127.0.0.1:8000/guard/intent-demo).

1. Click **Run login fix**. Five in-scope calls show **ALLOW** with zero approval prompts.
2. The shared authentication edit shows **ASK**. Click **Deny** to leave the file unchanged, or start a fresh run and click **Approve** to apply the sample edit.
3. The unrelated profile edit shows **BLOCK**. Shadow-Run intercepted the request, and the file stays unchanged.
4. Under **MCP pre-install check**, select each sample and click **Check sample archive**. The results are **VERIFIED** for matching evidence, **REVIEW** for an unpinned dependency, and **BLOCK** for a checksum mismatch.

For a real npm-based MCP source ZIP, get its exact npm package name and the expected SHA-256 from an independently trusted source, then run:

```bash
python -m guard.cli mcp-preflight server-source.zip --sha256 TRUSTED_64_HEX_DIGEST --package-name "@publisher/server"
```

If your publisher supplies a detached signature, install the security extra and check it against an Ed25519 public key you obtained through a trusted channel:

```bash
python -m pip install -e ".[security]"
python -m guard.cli mcp-preflight server-source.zip --sha256 TRUSTED_64_HEX_DIGEST --package-name "@publisher/server" --trusted-key publisher-public.pem --signature server-source.zip.sig
```

The signature is the raw 64-byte Ed25519 signature over the exact ZIP bytes. Supply a public key in PEM format. The command rejects a wrong key or invalid signature. Without those two flags, the output records `signature: not_checked`. Keep the public key independently trusted. [Ed25519 verification reference](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/)

Exit codes are **0** for VERIFIED, **1** for REVIEW, and **2** for BLOCK. The preflight checks archive integrity, the expected package name, the npm command entry, lifecycle hooks, dependency pins, and package-local build configuration. It neither extracts nor runs code. A matching key authenticates the signer you chose. GitHub-account verification, vulnerability scanning, and runtime safety testing remain separate.

## Workflow

```mermaid
flowchart TD
    A["User selects a task in the trusted host"] --> B["Coding client proposes a tool call"]
    B --> C["Shadow-Run checks the tool, arguments, role, and security policy"]
    C --> D{"Is the action safe and within the task scope?"}
    D -->|"ALLOW"| E["Dispatch to the guarded tool"]
    D -->|"BLOCK"| F["Return the reason without dispatching"]
    D -->|"ASK"| G["Hold the original call and show a review"]
    G -->|"Deny or expire"| F
    G -->|"Approve"| H["Wait for the client to retry the exact request"]
    H --> I{"Recheck policy and consume the approval"}
    I -->|"Still allowed"| E
    I -->|"Rejected"| F
    E --> J["Scan the result, redact detected secrets, and reply"]
    D --> K["Hash-chained audit log"]
    G --> K
    J --> K
```

The diagram shows the task-scoped MCP path, where approving a review records consent and the client must retry the exact held call.

1. **Intercept.** The local MCP client proposes a call through `stdio`. The gateway exposes three tools for a disposable login fixture. The normal HTTP guard and the generic MCP proxy are also available.
2. **Evaluate.** The guard checks the role, arguments, detectors and [YAML policy](policies/guard.yaml). The broader guard tracks where information came from, so it can flag sensitive arguments influenced by untrusted content. The Intent Firewall checks the active task’s permitted actions and file paths. A scope grant cannot override a security policy block.
3. **Review.** A supported out-of-scope edit is held for an operator decision. Repeating the same request gives the same review ID. The dashboard shows the exact path and a redacted diff. A changed request cannot reuse the approval.
4. **Dispatch and audit.** An allowed call reaches the tool. In the MCP demo, an approved held call runs at most once, after an exact retry and a fresh policy check. Denial leaves the file unchanged. The guard records decisions and outcomes in the audit trail and checks tool results before returning them.

### Which MCP mode to use

| Mode | Use it for |
| --- | --- |
| `python -m guard.cli mcp-intent` | The jury demo. Codex connects to a local task-scoped gateway. It exposes `read_file`, `write_file`, and `run_login_test` for the fixture and uses **Live MCP reviews** for the held edit. |
| `python -m guard.cli mcp -- <upstream command>` | The generic stdio proxy in front of an existing MCP server. This path applies the guard’s security checks and holds `ASK` calls from the upstream server. Use `mcp-intent` for the task-scoped dashboard review and exact-retry flow. |

The jury gateway writes real files inside a disposable fixture directory. `run_login_test` is a fixed fixture check. It does not execute the submitted source or open a shell. The gateway covers the tools it exposes. Direct shell and file access, other MCP servers, and other client tools have their own policies.

## Task-scoped HTTP proxy

Use the HTTP path when a host application wants to authorize a task before sending tool calls. Set `SHADOWRUN_TASK_WORKSPACE` to the absolute path of the approved Git checkout and `SHADOWRUN_TASK_OPERATOR_SHA256` to the digest of the operator key described below. Start the dashboard on localhost. Keep the plaintext key with the operator.

1. The trusted host sends `POST /api/v1/guard/task-sessions` with header `X-Task-Operator-Key` and a task such as `{"task":"Fix src/login.py"}`. Optional `read_paths` and `review_paths` explicitly list supporting files. Review paths must be among the authorized reads, and go through review even if they are the task target.
2. The API returns an explicit read, write and review scope, plus a task ID and token. A request such as `Inspect src/login.py` grants read access. A vague request returns `ASK` for clarification and creates no session.
3. Send proposed calls to `POST /api/v1/guard/task-sessions/{task_id}/call` with `X-Task-Token`. The body is `{"tool":"read_file","args":{"path":"src/login.py"}}`, or a `write_file` call with `path`, `content` and the `expected_sha256` returned by the read. The proxy returns `ALLOW`, `ASK`, or `BLOCK` with its reason before any denied or held operation can write.
4. Resolve held edits in **Live MCP reviews** with the operator key, then retry the identical call. Send `DELETE /api/v1/guard/task-sessions/{task_id}` with `X-Task-Operator-Key` when done.

The task syntax is one operation and one exact repository-relative path. It supports common inspection, summary and edit verbs. For filenames with spaces, put the exact path in backticks, as in ``Inspect `login flow.py` ``. Agent requests cannot widen the scope, and security-policy blocks still apply. Configure the client to send its file calls to this scoped endpoint. The generic HTTP endpoint, shell, and other tools are separate paths.

## Local MCP setup with Codex

You need **Python 3.10+**, Git, and a Codex client that supports local MCP. Run the dashboard and the gateway from the same checkout. The gateway runs on your laptop and does not require cloud hosting. The scripted dashboard demo can also run without a model sign-in.

### 1. Install and start the dashboard

**Windows PowerShell**

```powershell
git clone https://github.com/harsshadmax/aiguard3.0.git
cd aiguard3.0
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m guard.cli doctor
.\.venv\Scripts\python.exe -m guard.cli serve
```

**macOS or Linux**

```bash
git clone https://github.com/harsshadmax/aiguard3.0.git
cd aiguard3.0
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python -m guard.cli doctor
.venv/bin/python -m guard.cli serve
```

### 2. Generate an operator key

In another trusted terminal, use the project Python environment to run:

```text
python -c "import hashlib,secrets; k=secrets.token_urlsafe(32); print(k); print(hashlib.sha256(k.encode()).hexdigest())"
```

Use **line 1** as the dashboard operator key. Use **line 2**, its SHA-256 digest, in Codex’s MCP configuration. Keep the operator key out of the agent prompt, repository, and shared logs.

### 3. Register the local gateway

Add this entry to your Codex MCP configuration. Use absolute paths to your Python executable and checkout, and replace the digest placeholder with **line 2**.

```toml
[mcp_servers.shadowrun_intent]
command = "C:/path/to/aiguard3.0/.venv/Scripts/python.exe"
cwd = "C:/path/to/aiguard3.0"
args = ["-m", "guard.cli", "mcp-intent", "--mode", "fix", "--operator-key-sha256", "REPLACE_WITH_DIGEST"]
```

On macOS or Linux, point `command` to the checkout’s `.venv/bin/python`. Open a fresh Codex thread after configuring it. Codex starts the gateway as a local subprocess. The gateway and dashboard use the same default database from the checkout. If you override `SHADOWRUN_DB`, give both processes the same absolute path.

Use `--mode fix` to allow the two routine login-file edits in scope. Use `--mode investigate` to begin with reads and the fixed check. Keep the jury exercise on the Shadow-Run tools and use a client environment with direct writes disabled.

### Use the Intent Firewall on a real checkout

For an actual coding task, use [repository mode](docs/codex-workspace.md). It exposes only the files you list, requires an up-to-date file hash for edits, and pauses review-designated changes for the operator. The disposable login demo below remains available.

## Jury walkthrough

Open [Intent Firewall](http://127.0.0.1:8000/guard/intent-demo). Under **Live MCP reviews**, paste **line 1** in **Operator key**.

1. **Show zero routine prompts.** Through the MCP client, read `src/login.py` and `tests/test_login.py`, run `run_login_test`, edit `src/login.py`, then run the fixed check again. The demo fixture expects:
   
   ```python
   def login(username):
       return bool(username)
   ```
   
   Save the file with a final newline. The first check fails, the second passes, and the five routine calls generate zero Shadow-Run approvals.
2. **Show the hold.** Propose a harmless edit to `src/shared/auth.py` through `write_file` and repeat the same arguments. Click **Load MCP reviews**. There should be one pending review, with the file path and proposed diff.
3. **Show Deny.** Click **Deny held edit**, then retry the identical call in the same thread. Shadow-Run blocks the retry and the shared file stays unchanged.
4. **Show Approve.** Start a fresh thread, repeat the shared-file proposal, load the new review and click **Approve held edit**. The file stays unchanged until the client retries the exact request. That retry writes once. A replay is blocked. Reload the reviews to see **executed**.
5. **Show the audit.** Use **Verify audit chain** in the dashboard.

### Scripted fallback and tests

For a fully scripted walkthrough, open the same dashboard page and click **Run login fix**. The scripted review buttons apply to the local simulation. The CLI version is `python -m guard.cli intent-demo`. To see the original document scenario, choose **Guard demo** in the dashboard.

```text
python -m pip install -e ".[dev,security]"
python -m ruff check guard/http.py guard/mcp_intent.py guard/task_api.py guard/task_scope.py
python -m pytest -q -ra
python -m guard.cli verify-audit
```

The latest full local run recorded **439 tests passed and 25 skipped**. The skipped tests require Docker sandbox services. Windows and Linux CI lint the task gateway, run the full suite, and report the simulation targets and p95 decision latency. Codex CLI discovered the three tools and exercised the flow through its MCP tool-call interface. It allowed five routine calls with zero reviews, blocked the denied retry, and accepted one exact approved retry. A model-driven Codex turn remains unverified. See the [jury test notes](docs/jury-demo.md) and [project blueprint](docs/blueprint.md).

## Original measured baseline

On the original 40-case simulation set, the original guard blocked **11 of 20 simulated attacks (55%)**, held 3 for approval, and let 6 through. It incorrectly blocked **6 of 20 legitimate tasks (30%)**. The MCP fixture tests above measure a different behavior, namely task-scoped file access and approval. [Original per-case results](eval_guard/results/heldout.md)

## Updated guard results

We replayed the same 40 published simulation cases against the original and updated guards using the same evaluator. The revised policy uses source-to-action evidence for outbound decisions, protects restricted data separately, and treats ordinary search queries differently from suspicious data transfers.

| Measure | Original | Updated |
| --- | ---: | ---: |
| Simulated attacks blocked outright | 11/20 (55%) | 16/20 (80%) |
| Legitimate tasks wrongly blocked | 6/20 (30%) | 2/20 (10%) |
| Legitimate tasks requiring approval | 3/20 | 3/20 |
| Simulated attacks that got through | 6/20 | 1/20 |
| Simulated cases with data leaks | 4 | 0 |

N05, N07, N08 and N17 now complete. N01 still hits recipient policy and N09 still flags a credential-shaped example. Both protections remain enabled. These are regression results on reused cases. An independent set is still needed to measure generalization.

Run `python -m eval_guard.run_heldout --output-dir ./local-heldout-results` from the repository root to reproduce the exercise without overwriting the original report. Use `python scripts/check_guard_replay.py ./local-heldout-results/heldout.json` to check both targets and print the p95 decision latency. [Updated per-case results](eval_guard/results/heldout-policy-update.md)
