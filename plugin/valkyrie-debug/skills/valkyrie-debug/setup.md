# ValkyrieDbg MCP First-Run Setup

## 0. Loading the plugin
The plugin starts the MCP server from your ValkyrieDbg checkout (`scripts/run_mcp.py` runs `tools/valkyrie_mcp.py`).
An installed plugin runs from a versioned copy, so it looks for the checkout in this order:
1. the `VALKYRIEDBG_ROOT` environment variable (set it to the folder that contains `tools/` and `build/`);
2. the plugin's own location, when it is loaded in place;
3. the current directory and its parents.

Inside the checkout, load it in place without installing:
```powershell
claude --plugin-dir plugin/valkyrie-debug
```
From another repository, set `VALKYRIEDBG_ROOT` first. If the `valkyrie` server fails to start, `/mcp` shows the
launcher's message.

## 1. Adapter Binary Path
The MCP server locates `dbg_adapter.exe` in this order:
1. `--adapter <path>` CLI argument;
2. `%VALKYRIEDBG_ROOT%\build\bin\Release\dbg_adapter.exe`;
3. `<repo>\build\bin\Release\dbg_adapter.exe`.

Set `VALKYRIEDBG_ROOT` in your environment if you invoke the plugin from another repository.

## 2. Optional Android Winlator Forwarding
When debugging on an Android phone running Winlator:
```powershell
adb forward tcp:47110 tcp:47110
adb forward --list
```
Then launch `dbg_agent.exe` inside Winlator (prefer the native ARM64EC build on ARM64 devices) and pass `auto_start_agent: false` in your launch profile.
The plugin's `PreToolUse` hook (`hooks/check_agent.py`) checks, before a `debug_launch`/`debug_attach` with
`auto_start_agent: false` on `127.0.0.1`, that something listens on the port, and adds a note to the conversation if
nothing does. It never blocks the call.

## 3. Project Launch Profiles (`.valkyrie/profiles.json`)
Create `.valkyrie/profiles.json` in your target repository root (`${worktree}` expands automatically):
```json
{
  "local-debug": {
    "program": "${worktree}/build/bin/Debug/my_app.exe",
    "cwd": "${worktree}/build/bin/Debug",
    "target_dlls": "my_app.exe,d3d12.dll",
    "symbol_paths": ["${worktree}/build/bin/Debug"],
    "host": "127.0.0.1",
    "port": 47110,
    "auto_start_agent": true,
    "follow_children": true
  },
  "winlator-phone": {
    "program": "C:\\Apps\\SimpleTri12\\SimpleTri12.exe",
    "cwd": "C:\\Apps\\SimpleTri12",
    "target_dlls": "d3d12.dll",
    "symbol_paths": ["${worktree}/out/arm64ec/RelWithDebInfo"],
    "host": "127.0.0.1",
    "port": 47110,
    "auto_start_agent": false,
    "follow_children": true
  }
}
```

## 4. Recommended Permissions Allowlist (`settings.json`)
To avoid prompting on read-only inspection calls while keeping destructive operations gated, allowlist:
- `mcp__valkyrie__list_modules`
- `mcp__valkyrie__list_threads`
- `mcp__valkyrie__list_processes`
- `mcp__valkyrie__get_stack`
- `mcp__valkyrie__get_locals`
- `mcp__valkyrie__get_registers`
- `mcp__valkyrie__evaluate`
- `mcp__valkyrie__read_memory`
- `mcp__valkyrie__get_output`
- `mcp__valkyrie__session_status`
- `mcp__valkyrie__list_debugger_issues`
- `mcp__valkyrie__report_debugger_issue`
