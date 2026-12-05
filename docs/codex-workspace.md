# Intent Firewall for a real local coding task

Use repository mode to let Codex read and edit explicitly authorized files in an existing Git checkout. The file changes persist in that checkout. Start with a disposable branch or worktree, and list only the files needed for the task.

## Start a guarded session

Install this checkout with `python -m pip install -e .`. Start the existing dashboard with `python -m guard.cli serve` from the Shadow-Run checkout. Use the same operator key and digest workflow described in the [README](../README.md). Set the gateway's working directory to Shadow-Run and use a separate checkout as the target.

```toml
[mcp_servers.shadowrun_workspace]
command = "C:/path/to/ai-guard-3.0/.venv/Scripts/python.exe"
cwd = "C:/path/to/ai-guard-3.0"
args = [
  "-m", "guard.cli", "mcp-intent", "--mode", "fix",
  "--operator-key-sha256", "REPLACE_WITH_DIGEST",
  "--workspace", "C:/path/to/target-worktree",
  "--read-path", "src/feature.py",
  "--read-path", "src/shared/auth.py",
  "--write-path", "src/feature.py",
  "--review-path", "src/shared/auth.py",
]
```

Use absolute launcher and workspace paths. On macOS or Linux use `.venv/bin/python`. If the dashboard uses a custom database, pass the same absolute path to the subprocess with `env = { SHADOWRUN_DB = "C:/path/to/guard.db" }`. Only the operator needs the plaintext key. The client sees the digest.

Edits and review targets must also appear in the read list. The two edit lists must be disjoint. Start a fresh session to change the approved file set. In `investigate` mode, omit routine write paths.

## Run a real change

1. Open a fresh Codex session with a read-only client sandbox. Ask it to use the three tools from `shadowrun_workspace` for the task.
2. `task_files` lists the allowed paths. `read_file` returns the file text and its SHA-256. `write_file` requires that hash as `expected_sha256` and supplies the full replacement text. A routine authorized edit is written without a scope prompt when policy allows it.
3. For a review path, `write_file` holds the edit. Open [Live MCP reviews](http://127.0.0.1:8000/guard/intent-demo) and load reviews with the operator key. Review the path and preview. **Deny** blocks the retry. **Approve** allows one exact retry in the same session, after rechecking policy and the file hash. Changes made in another editor after the read invalidate the old proposal.
4. Review `git diff` yourself. Repository mode exposes no shell or test runner. Run trusted tests as the operator.

Example Codex prompt: “Use only the Shadow-Run workspace MCP tools. List the authorized files, read the feature file, and make the requested change. Pass the exact SHA-256 returned by the read. If the tool reports a held edit, stop and tell me which file needs review.”

## Boundary and verification

This mode handles existing regular UTF-8 text files up to 16,000 bytes. It rejects repository metadata, linked files, and text matching the implemented secret detector. Edits use an atomic file replacement and check the expected content before saving. Use a trusted worktree under the operator's control. Other programs or tools with direct filesystem access have their own permissions. The proxy only governs its MCP operations.

A real local Codex app-server session discovered the three tools, made an actual Git worktree edit with zero prompts, and blocked an outside read. The same client verified denial, one exact approved retry, and replay rejection. The model-driven status is separate from this tool-interface test.
