---
name: valkyrie-triage
description: Triage, reproduce, and fix ValkyrieDbg debugger fault bundles (%LocalAppData%\ValkyrieDbg\issues\VDI-*) inside the ValkyrieDbg repository.
---

# ValkyrieDbg Issue Triage & Fix Workflow (§7.8)

Run this workflow **inside the ValkyrieDbg repository** when triaging issue bundles created by `valkyrie_mcp.py`.

## 1. Inspect the Bundle
1. List open issues via `list_debugger_issues(status="open")` or inspect `%LocalAppData%\ValkyrieDbg\issues\VDI-*`.
2. Read `<bundle>/issue.md`, `<bundle>/launch.json`, `<bundle>/stop.json`, and `<bundle>/tool_calls.jsonl`.
3. Run the flight-recorder analyzer on the bundle:
   ```powershell
   python tools\analyze_log.py --json <bundle>
   ```

## 2. Re-Classify First
- If the failure was actually an **environment** issue (stale PDB, missing `adb forward`, busy agent) that was misfiled as `debugger_bug`, improve the classifier message in `tools/valkyrie_mcp.py` so future runs report it directly to the user without filing a bundle.
- If it is a `limitation` (missing feature), either implement it or mark `status` as `triaged`.

## 3. Reproduce Deterministically
1. Try replaying the recorded DAP stream against a fresh adapter first (when the target is local):
   ```powershell
   python tools\replay_dap.py <bundle>\dap.jsonl --port 47991
   ```
2. Reduce the repro to ValkyrieDbg's own targets (`test_harness/test_host.cpp` and `test_harness/fake_d3d12.cpp`, adding a mode if needed). Only fall back to the external target (e.g. Android Winlator) when the bug is environment-specific.

## 4. Write Regression First, Then Fix
- Adapter / decoder / symbol / unwinder / mock-agent logic -> add a unit test in `tests/unit_tests.cpp`.
- End-to-end live debugger behavior -> add a case in `tools/tests_extended.py` (and wire into the Wine tier if Wine-specific).
- Implement the fix, assign the next **B number** (`B48+`) in `HANDOFF.md` and `CLAUDE.md`, verify `unit_tests.exe` and `python tools\run_all_tests.py --tier core --jobs 8`.
- Update `<bundle>/status` to `fixed <commit> B<n>` (or `wontfix <reason>` / `dup <id>`).
