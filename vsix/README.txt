ValkyrieDbg 1.0.10 - DLL debugger for Windows, Wine (WSL2) and Winlator (Android)
==============================================================================

INSTALL
  Double-click ValkyrieDbg.vsix (VS 2022 or VS 18). Then:
  Debug > ValkyrieDbg: Launch / Configure...   (Ctrl+Shift+Alt+V)

THE AGENT
  dbg_agent.exe runs next to the program being debugged. The VSIX contains it:
  rename ValkyrieDbg.vsix to .zip and take it from Native\ :
    Native\dbg_agent.exe           x64 agent (Windows, WSL2 Wine)
    Native\ARM64EC\dbg_agent.exe   native ARM64EC agent (Winlator; much faster there)

LOCAL WINDOWS
  Preset "Local Windows". Nothing else to do; the agent starts automatically.

WSL2 WINE
  1. Copy Native\dbg_agent.exe into WSL and run:
       WINEDEBUG=-all wine dbg_agent.exe --console --port 47110
     (--console: no window, log in the terminal. Without it the agent opens its window.)
  2. Preset "WSL2 Wine". Paths are as Wine sees them (Z:\mnt\c\...).

ANDROID / WINLATOR
  1. Phone connected over adb. On the PC run:
       adb forward tcp:47110 tcp:47110
  2. Copy Native\ARM64EC\dbg_agent.exe into the container's C: drive
     (e.g. C:\valkyrie\dbg_agent.exe). Not /sdcard: the app often can't read it.
  3. Start it FROM INSIDE WINLATOR: double-click it in the file manager (or run
     C:\valkyrie\dbg_agent.exe in Winlator's cmd). It opens the agent window.
     It stops when Winlator is closed or killed; start it again before each session.
  4. Preset "Android ARM64EC (adb forward)". Paths are as Winlator sees them.

THE AGENT WINDOW
  Shows the port it listens on, the connected debugger, this machine's addresses,
  the debugged processes and a log. Select a process and click Kill process
  (or right-click it) to end just that one; Detach all / Kill all end the session.
  Tools > Options        change the port (saved in dbg_agent.ini next to the exe)
  Tools > Copy connection info   host:port and the adb forward command
  Closing it while processes are debugged asks whether to detach or kill them.
  dbg_agent.exe --console runs it without a window (scripts).

LAUNCH SETTINGS
  Target DLLs   e.g. d3d12.dll,dxgi.dll   (blank = all)
  Symbol paths  folders holding the .pdb files on this PC
  Arguments     the program's own arguments only

NOTES
  - DLLs built as Debug import the debug CRT (vcruntime140d, vcruntime140_1d,
    msvcp140d, ucrtbased). Put them next to the EXE (ARM64X builds for ARM64EC),
    or the program exits with 0xC0000135 (DLL not found).
  - The Debug Output window shows which agent is connected, e.g.
    "ARM64EC build (native) on Wine 9.0 (Linux, ARM64 host)".
  - "Ping Agent" in the dialog checks the connection before launching.

PROBLEMS
  Use "Export Diagnostics" in the launch dialog and send the .zip.
  Logs: %LocalAppData%\ValkyrieDbg\logs\
