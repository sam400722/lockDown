@echo off
rem Starts the lockDown desktop app. Double-click it, or from a terminal:
rem   run.bat          open the app (dev build; run it again after changing the interface files)
rem   run.bat build    build the Windows installer into target\release\bundle\nsis\
rem   run.bat test     run all the tests (core, app, and the end-to-end test of the real window)
setlocal
cd /d "%~dp0"
set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"

where cargo >nul 2>nul || (
    echo Rust isn't installed ^(no cargo^). Install it from https://rustup.rs
    pause & exit /b 1
)
cargo tauri --version >nul 2>nul || (
    echo The Tauri CLI is missing. Install it with: cargo install tauri-cli --version "^2" --locked
    pause & exit /b 1
)

set "MODE=%~1"
if "%MODE%"=="" set "MODE=run"

if /i "%MODE%"=="run" (
    rem The page is built into the app, as in the installed one. Tauri's dev server isn't used: on this
    rem computer it serves the page so slowly that the window opens without its styles. Touching the config makes
    rem the build take in the interface files as they are now.
    copy /b app\src-tauri\tauri.conf.json +,, app\src-tauri\tauri.conf.json >nul
    cd app\src-tauri
    cargo tauri dev --no-dev-server
    goto :end
)
if /i "%MODE%"=="build" (
    rem File paths built into the binary name your user folder, and so your user name: shown as ~ and . instead.
    rem Skipped if the folder name has a space (RUSTFLAGS splits on spaces).
    if "%USERPROFILE: =%"=="%USERPROFILE%" set "RUSTFLAGS=--remap-path-prefix=%USERPROFILE%=~ --remap-path-prefix=%CD%=."
    pushd app\src-tauri
    cargo tauri build -- --locked
    popd
    dir /b target\release\bundle\nsis\*.exe
    goto :end
)
if /i "%MODE%"=="test" (
    cargo test --release --locked -p lockdown-core || goto :fail
    cargo test --release --locked -p lockdown || goto :fail
    rem Dev mode builds a window that loads from a dev server; touching the config makes this build embed the page again
    copy /b app\src-tauri\tauri.conf.json +,, app\src-tauri\tauri.conf.json >nul
    cargo build --locked -p lockdown || goto :fail
    python tests\e2e_desktop.py || goto :fail
    goto :end
)
echo usage: run.bat [run^|build^|test]
exit /b 2

:fail
echo.
echo Something failed, see above.
pause
exit /b 1

:end
endlocal
