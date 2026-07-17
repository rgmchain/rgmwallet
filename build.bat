@echo off
:: ─────────────────────────────────────────────────────────────────
::  build.bat — RGM Wallet Windows build script
::  Run from the rgm-wallet\ folder:
::      build.bat
::
::  Output: dist\RGMWallet.exe
:: ─────────────────────────────────────────────────────────────────

title RGM Wallet — Build

echo.
echo  ╔═══════════════════════════════════════╗
echo  ║       RGM Wallet — Windows Build      ║
echo  ╚═══════════════════════════════════════╝
echo.

:: ── 1. Check Python ────────────────────────
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python not found. Download from https://python.org
    pause
    exit /b 1
)
echo [OK] Python found:
python --version

:: ── 2. Install / upgrade dependencies ─────
echo.
echo [STEP 1/4] Installing dependencies...
echo.

pip install --upgrade pip -q

pip install PyQt5 ^
    pycryptodome ^
    coincurve ^
    mnemonic ^
    qrcode ^
    pillow ^
    pyinstaller ^
    -q

if errorlevel 1 (
    echo [ERROR] Failed to install core dependencies.
    pause
    exit /b 1
)
echo [OK] Core dependencies installed.

:: ── 3. Try to install liboqs (optional) ───
echo.
echo [STEP 2/4] Installing liboqs-python (Post-Quantum support)...
echo            This may take a few minutes on first install.
echo.
pip install liboqs-python -q
if errorlevel 1 (
    echo [WARN] liboqs-python installation failed.
    echo        PQ addresses (rgm1z...) will not be available.
    echo        Wallet will work normally for Legacy and SegWit addresses.
    echo.
) else (
    echo [OK] liboqs-python installed. PQ addresses enabled.
)

:: ── 4. Clean previous build ────────────────
echo.
echo [STEP 3/4] Cleaning previous build...
if exist dist\RGMWallet.exe del /f /q dist\RGMWallet.exe
if exist build rmdir /s /q build
echo [OK] Clean done.

:: ── 5. Build .exe ─────────────────────────
echo.
echo [STEP 4/4] Building RGMWallet.exe...
echo            (this takes 1-3 minutes)
echo.

pyinstaller RGMWallet.spec --noconfirm

if errorlevel 1 (
    echo.
    echo [ERROR] Build failed. Check output above for errors.
    pause
    exit /b 1
)

:: ── 6. Done ───────────────────────────────
echo.
if exist dist\RGMWallet.exe (
    echo ════════════════════════════════════════
    echo  BUILD SUCCESSFUL!
    echo  Output: dist\RGMWallet.exe
    for %%A in (dist\RGMWallet.exe) do (
        echo  Size:   %%~zA bytes
    )
    echo ════════════════════════════════════════
    echo.
    echo  Copy dist\RGMWallet.exe to users.
    echo  It runs standalone — no Python needed.
    echo.
) else (
    echo [ERROR] RGMWallet.exe not found after build.
)

pause
