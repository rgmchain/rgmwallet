# -*- mode: python ; coding: utf-8 -*-
#
# RGMWallet.spec — PyInstaller build spec for Windows .exe
#
# Usage:
#   pyinstaller RGMWallet.spec
#
# Output: dist\RGMWallet.exe  (single file, no console window)

import sys
import os
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

block_cipher = None

# ─────────────────────────────────────────────
#  Collect liboqs.dll if present on this machine
#  (needed for Post-Quantum address generation)
# ─────────────────────────────────────────────
binaries = []

# Common locations where liboqs.dll might live on Windows
_oqs_dll_candidates = [
    os.path.join(sys.prefix, 'liboqs.dll'),
    os.path.join(sys.prefix, 'Library', 'bin', 'liboqs.dll'),
    r'C:\Program Files\liboqs\bin\liboqs.dll',
    r'C:\liboqs\bin\liboqs.dll',
    r'C:\Windows\System32\liboqs.dll',
]
# Also check liboqs-python package directory
try:
    import oqs
    _oqs_dir = os.path.dirname(oqs.__file__)
    _oqs_dll_candidates.insert(0, os.path.join(_oqs_dir, 'liboqs.dll'))
    _oqs_dll_candidates.insert(0, os.path.join(_oqs_dir, '..', 'liboqs.dll'))
    # Search recursively in the oqs package dir
    for root, dirs, files in os.walk(_oqs_dir):
        for f in files:
            if f.lower() in ('liboqs.dll', 'oqs.dll'):
                _oqs_dll_candidates.insert(0, os.path.join(root, f))
except ImportError:
    pass

for dll_path in _oqs_dll_candidates:
    if os.path.isfile(dll_path):
        print(f'[RGMWallet.spec] Found liboqs.dll: {dll_path}')
        binaries.append((dll_path, '.'))
        break
else:
    print('[RGMWallet.spec] liboqs.dll not found — PQ addresses will be unavailable.')
    print('  Install: pip install liboqs-python  (or conda install -c conda-forge liboqs)')

# ─────────────────────────────────────────────
#  Hidden imports — packages PyInstaller misses
# ─────────────────────────────────────────────
hiddenimports = [
    # Crypto
    'Crypto.Cipher.AES',
    'Crypto.Protocol.KDF',
    'Crypto.Random',
    # Coincurve / secp256k1
    'coincurve',
    'coincurve._libsecp256k1',
    'coincurve._cffi_backend',
    'coincurve.context',
    'coincurve.keys',
    'coincurve.utils',
    'cffi',
    '_cffi_backend',
    # Mnemonic (BIP39)
    'mnemonic',
    # QR code
    'qrcode',
    'qrcode.image.base',
    'qrcode.image.pure',
    'PIL',
    'PIL.Image',
    'PIL.ImageDraw',
    # PyQt5 extras
    'PyQt5.QtPrintSupport',
    # liboqs (optional)
    'oqs',
    'ctypes',
]

# ─────────────────────────────────────────────
#  Data files: mnemonic word lists, PyQt5 plugins
# ─────────────────────────────────────────────
datas = []

# BIP39 word list bundled with mnemonic package
try:
    datas += collect_data_files('mnemonic')
except Exception:
    pass

# qrcode
try:
    datas += collect_data_files('qrcode')
except Exception:
    pass

# Logo / icon assets (gui/assets/logo.png, gui/assets/icon.ico)
# Bundled into the onefile exe; at runtime get_asset_path() in main.py
# resolves them via sys._MEIPASS.
_assets_dir = os.path.join('gui', 'assets')
if os.path.isdir(_assets_dir):
    for _f in os.listdir(_assets_dir):
        datas.append((os.path.join(_assets_dir, _f), 'assets'))
    print(f'[RGMWallet.spec] Bundled assets: {os.listdir(_assets_dir)}')
else:
    print(f'[RGMWallet.spec] WARNING: {_assets_dir} not found — no logo will be bundled.')

# ─────────────────────────────────────────────
#  Collect coincurve native libraries (.pyd / .dll)
# ─────────────────────────────────────────────
import glob, sysconfig
_ext_suffix = sysconfig.get_config_var('EXT_SUFFIX') or '.pyd'
_py_dir = os.path.dirname(sys.executable)
_site   = os.path.join(_py_dir, 'Lib', 'site-packages')

for _dll in glob.glob(os.path.join(_site, 'coincurve', '*' + _ext_suffix)):
    binaries.append((_dll, 'coincurve'))
for _dll in glob.glob(os.path.join(_site, 'coincurve', '*.dll')):
    binaries.append((_dll, 'coincurve'))
for _dll in glob.glob(os.path.join(_site, '_cffi_backend*')):
    binaries.append((_dll, '.'))

print(f'[RGMWallet.spec] coincurve/cffi binaries: {[b[0] for b in binaries if "coincurve" in b[0] or "cffi" in b[0]]}')
a = Analysis(
    ['gui\\main.py'],          # Entry point
    pathex=['.'],              # Add project root so "from core.xxx" works
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        'tkinter', 'matplotlib', 'numpy', 'scipy',
        'IPython', 'jupyter', 'notebook',
    ],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

# ─────────────────────────────────────────────
#  Single-file executable
# ─────────────────────────────────────────────
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='RGMWallet',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,           # compress with UPX if available (smaller exe)
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,       # no black console window
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon='gui\\assets\\icon.ico',
)
