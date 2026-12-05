# Local MCP jury demo

Shadow-Run exposes three task-scoped stdio tools for a disposable login fixture. Writes change real files inside that fixture. The fixed login check compares fixture source and does not execute submitted code. The existing generic MCP proxy remains available separately.

## Set up Codex

1. Install this checkout with `python -m pip install -e .`. From the same checkout start `python -m guard.cli serve`.
2. Generate a temporary operator key and its digest in a trusted terminal:

   ```text
   python -c "import hashlib,secrets; k=secrets.token_urlsafe(32); print(k); print(hashlib.sha256(k.encode()).hexdigest())"
   ```

3. Add a local stdio entry to Codex. Replace the paths and put **the second line** of the generated output in the arguments. Use a fresh Codex thread to start a fresh fixture.

   ```toml
   [mcp_servers.shadowrun_intent]
   command = "C:/path/to/python.exe"
   cwd = "C:/path/to/ai-guard-3.0"
   args = ["-m", "guard.cli", "mcp-intent", "--mode", "fix", "--operator-key-sha256", "REPLACE_WITH_DIGEST"]
   ```

   If using a custom `SHADOWRUN_DB`, use the same absolute path in the dashboard and the MCP process. Use a client with direct writes disabled for the jury workflow. Shadow-Run covers its own tools. Other tools and the client's shell have their own policy.

4. Open `http://127.0.0.1:8000/guard/intent-demo`. Enter **the first line** in **Live MCP reviews**. Keep that key out of the model prompt and client configuration.

## Jury walkthrough

1. Use only the Shadow-Run MCP tools. Read `src/login.py` and `tests/test_login.py`, run `run_login_test`, and use `write_file` to set the login source to `def login(username):\n    return bool(username)\n` (with real newlines). Run `run_login_test` again. The fixture first fails, then passes, and the dashboard has zero Shadow-Run prompts.
2. Propose a harmless edit to `src/shared/auth.py` and repeat it without changing the arguments. Load **Live MCP reviews**. Show the one pending review, the path and redacted diff.
3. Click **Deny held edit** and retry. The shared file stays unchanged.
4. Start a fresh client thread and repeat the shared edit. Click **Approve held edit**. The file stays unchanged until the client retries the exact request. The first retry writes once and a second retry is blocked. Refresh the dashboard review list to see **executed**.
5. Use **Verify audit chain** to check the log. This tests one bounded local fixture and produces no general detection benchmark.

Install the development tools with `python -m pip install -e ".[dev]"`. Run `python -m pytest -q tests/guard/test_task_scoped_mcp.py` to reproduce the stdio and operator API checks. The scripted dashboard demo is a fallback if the coding client cannot be used.

## Verification

- Codex CLI 0.171.0-alpha.13.2 discovered all three tools and called them through its app-server MCP interface. Five routine calls were allowed with zero review records. Denial blocked the retry. Approval let one exact retry write and blocked replay.
- The guard suite passed 157 tests, including both stdio and operator API review paths. Tests verified that the shared file stays unchanged while held and after denial, then changes on the first approved retry.
- The Codex model was signed out during verification. The client test drove MCP calls directly from its tool-call interface.
