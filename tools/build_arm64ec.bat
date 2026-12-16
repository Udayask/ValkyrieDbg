@echo off
rem Builds the ARM64EC flavour into build-arm64ec\ (x64-hosted cross toolchain, VS 2022 / VS 18):
rem   bin\Release\dbg_agent.exe                      native agent for Wine ARM64EC on Android (VALK_ANDROID_AGENT=arm64ec)
rem   bin\Debug\fake_d3d12.dll, fake_dxgi.dll         ARM64EC debuggee DLLs (VALK_WINE_HARNESS=arm64ec)
rem   bin\RelWithDebInfo\fake_d3d12_opt.dll           /O2 ARM64EC debuggee
rem The adapter, VSIX and test_host/test_launcher stay x64 (build\ via the normal CMake build).
setlocal
set "ROOT=%~dp0.."
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -prerelease -products * -requires Microsoft.VisualStudio.Component.VC.Tools.ARM64EC -property installationPath`) do set "VSROOT=%%i"
if not defined VSROOT (
  echo error: no Visual Studio with the "MSVC ARM64EC build tools" component found
  exit /b 1
)
call "%VSROOT%\VC\Auxiliary\Build\vcvarsamd64_arm64.bat" >nul || exit /b 1
cd /d "%ROOT%" || exit /b 1
if not exist build-arm64ec\build.ninja (
  cmake -S . -B build-arm64ec -G "Ninja Multi-Config" -DCMAKE_C_FLAGS=/arm64EC "-DCMAKE_CXX_FLAGS=/arm64EC /EHsc" ^
        -DCMAKE_EXE_LINKER_FLAGS=/MACHINE:ARM64EC -DCMAKE_SHARED_LINKER_FLAGS=/MACHINE:ARM64EC || exit /b 1
)
cmake --build build-arm64ec --config Release --target dbg_agent || exit /b 1
cmake --build build-arm64ec --config Debug --target fake_d3d12 fake_dxgi || exit /b 1
cmake --build build-arm64ec --config RelWithDebInfo --target fake_d3d12_opt || exit /b 1
echo ARM64EC build OK: %ROOT%\build-arm64ec\bin
