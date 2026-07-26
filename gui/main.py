"""
RGM Wallet — gui/main.py
PyQt5 wallet interface
"""

import sys
import os

# ── HiDPI support: AUTO scaling per monitor (как в RGM Solo Miner) ──
# Обязательно ДО импорта PyQt5 — Qt читает переменную при инициализации.
# НЕ задаём QT_SCALE_FACTOR вручную — пусть Qt сам определяет DPI монитора,
# тогда одинаково корректно и на 4K, и на обычном экране.
os.environ['QT_AUTO_SCREEN_SCALE_FACTOR'] = '1'

import asyncio
import threading
import webbrowser
from datetime import datetime
from typing import Optional, Dict, List

from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QLineEdit, QPushButton, QTextEdit, QGroupBox, QGridLayout,
    QFrame, QTabWidget, QTableWidget, QTableWidgetItem, QHeaderView,
    QDialog, QDialogButtonBox, QMessageBox, QFileDialog, QSizePolicy,
    QStackedWidget, QSplitter, QComboBox, QMenu, QSlider, QSpinBox
)
from PyQt5.QtCore import Qt, QTimer, pyqtSignal, QObject, QThread, QSize
from PyQt5.QtGui import QFont, QTextCursor, QColor, QPixmap, QPainter, QIcon, QImage

import warnings
warnings.filterwarnings("ignore", category=DeprecationWarning)

# Add parent to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.crypto import NETWORK, RGM_MAINNET, is_pq_available
from core.wallet import RGMWallet
from core.network import NetworkManager, script_to_scripthash
from core.transaction import TxBuilder, TX_OVERHEAD, P2PKH_OUTPUT_SIZE

COIN = 100_000_000


# ─────────────────────────────────────────────
#  App paths (works both as script and as PyInstaller .exe)
# ─────────────────────────────────────────────
def get_app_root() -> str:
    """Return the directory the program lives in."""
    if getattr(sys, 'frozen', False):
        # Running as a PyInstaller-built .exe
        return os.path.dirname(sys.executable)
    # Running as a script: gui/main.py -> project root is one level up
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


APP_ROOT    = get_app_root()
WALLETS_DIR = os.path.join(APP_ROOT, "wallets")
os.makedirs(WALLETS_DIR, exist_ok=True)


def get_asset_path(filename: str) -> str:
    """Resolve a bundled asset (e.g. logo.png) in both dev and frozen mode.

    PyInstaller onefile builds extract bundled data files to a temporary
    directory at runtime (sys._MEIPASS), NOT next to the .exe — so assets
    must be looked up there first when frozen.
    """
    if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
        candidate = os.path.join(sys._MEIPASS, 'assets', filename)
        if os.path.isfile(candidate):
            return candidate
    # Dev mode: gui/assets/<filename>
    candidate = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'assets', filename)
    if os.path.isfile(candidate):
        return candidate
    return ''  # not found — caller should handle gracefully


def get_logo_pixmap(size: int = 32) -> Optional[QPixmap]:
    """Load the RGM logo as a QPixmap scaled to `size`, or None if missing."""
    path = get_asset_path('logo.png')
    if not path:
        return None
    pix = QPixmap(path)
    if pix.isNull():
        return None
    return pix.scaled(size, size, Qt.KeepAspectRatio, Qt.SmoothTransformation)


def format_unconfirmed(unconf: int) -> str:
    """Format unconfirmed balance with the correct sign.

    `unconf` (in satoshis) can be negative — e.g. right after sending,
    when your spent outputs are pending but the change hasn't confirmed yet.
    """
    if unconf == 0:
        return ""
    sign = "+" if unconf > 0 else "-"
    return f"{sign}{abs(unconf) / COIN:.8f} unconfirmed"


# ─────────────────────────────────────────────
#  QR code helper
# ─────────────────────────────────────────────
# ─────────────────────────────────────────────
#  Password field helper (with show/hide toggle)
# ─────────────────────────────────────────────
def make_password_row(placeholder: str = "Password",
                      parent_layout=None) -> tuple:
    """Create a QLineEdit (password mode) + 👁 toggle button in an HBoxLayout.

    Returns (QLineEdit, QHBoxLayout) so callers can add the layout to their
    own layout and keep a reference to the field.

    Usage:
        edit, row = make_password_row("Password (min 10 chars)")
        parent_layout.addLayout(row)
        # later: edit.text()
    """
    row = QHBoxLayout()
    row.setSpacing(4)

    edit = QLineEdit()
    edit.setEchoMode(QLineEdit.Password)
    edit.setPlaceholderText(placeholder)
    row.addWidget(edit)

    toggle = QPushButton("👁")
    toggle.setObjectName("pwToggle")
    toggle.setFixedWidth(34)
    toggle.setCheckable(True)
    toggle.setToolTip("Show / hide password")
    toggle.setCursor(Qt.PointingHandCursor)

    def _on_toggle(checked):
        edit.setEchoMode(QLineEdit.Normal if checked else QLineEdit.Password)

    toggle.toggled.connect(_on_toggle)
    row.addWidget(toggle)

    return edit, row


def make_qr_pixmap(data: str, size: int = 220) -> Optional[QPixmap]:
    """Render `data` as a QR code QPixmap, or None if the qrcode/Pillow
    libraries are not installed (caller should show a fallback message)."""
    try:
        import qrcode
        qr = qrcode.QRCode(border=2, box_size=10,
                            error_correction=qrcode.constants.ERROR_CORRECT_M)
        qr.add_data(data)
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white").convert("RGB")

        w, h = img.size
        raw  = img.tobytes("raw", "RGB")
        qimg = QImage(raw, w, h, w * 3, QImage.Format_RGB888).copy()
        pix  = QPixmap.fromImage(qimg)
        return pix.scaled(size, size, Qt.KeepAspectRatio, Qt.SmoothTransformation)
    except Exception:
        return None


# ─────────────────────────────────────────────
#  Async bridge (run asyncio in background thread)
# ─────────────────────────────────────────────
class AsyncBridge(QObject):
    """Run asyncio event loop in background thread, emit Qt signals"""
    connected_sig    = pyqtSignal(str)
    disconnected_sig = pyqtSignal(str)   # reason
    balance_sig      = pyqtSignal(int, int)   # confirmed, unconfirmed
    block_sig        = pyqtSignal(int)         # new block height
    status_sig       = pyqtSignal(str)
    error_sig        = pyqtSignal(str)
    tx_sent_sig      = pyqtSignal(str)         # txid
    tx_info_sig      = pyqtSignal(str, dict)   # txid, verbose tx info

    def __init__(self):
        super().__init__()
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self.net  = NetworkManager()
        self.wallet: Optional[RGMWallet] = None
        self._thread: Optional[threading.Thread] = None

    def start(self, servers=None):
        self._thread = threading.Thread(target=self._run, args=(servers,), daemon=True)
        self._thread.start()

    def _run(self, servers):
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)

        self.net.on_connected    = lambda v: self.connected_sig.emit(str(v))
        self.net.on_disconnected = lambda r='': self.disconnected_sig.emit(r or '')
        self.net.on_new_block    = lambda h: self.block_sig.emit(h)

        try:
            self.loop.run_until_complete(
                self.net.start(servers))
        except Exception as e:
            self.error_sig.emit(str(e))

    def sync_wallet(self):
        if self.loop and self.wallet:
            asyncio.run_coroutine_threadsafe(
                self._do_sync(), self.loop)

    async def _do_sync(self):
        if not self.wallet:
            self.status_sig.emit("Sync skipped: wallet not ready")
            return
        # Не допускаем параллельных синков (connect + таймер + новый блок)
        if not hasattr(self, '_sync_lock'):
            self._sync_lock = asyncio.Lock()
        if self._sync_lock.locked():
            return  # sync уже идёт — этот запрос лишний
        async with self._sync_lock:
            await self._do_sync_inner()

    async def _do_sync_inner(self):
        self.wallet.on_balance_updated = self._on_balance
        self.wallet.on_sync_status     = lambda s: self.status_sig.emit(s)
        try:
            n_addr = len(self.wallet.get_all_addresses())
            self.status_sig.emit(f"Syncing {n_addr} address(es)...")
            await self.wallet.sync(self.net)
            # Без суммы баланса: скриншот консоли часто уходит в публичные
            # чаты при просьбах о помощи — баланс там светить не нужно
            self.status_sig.emit(
                f"Sync done: {n_addr} address(es), "
                f"{len(self.wallet.utxos)} UTXO(s)")
        except Exception as e:
            self.error_sig.emit(f"Sync failed: {e}")

    def _on_balance(self):
        if self.wallet:
            self.balance_sig.emit(
                self.wallet.balance_confirmed,
                self.wallet.balance_unconfirmed)

    def send_tx(self, to_address: str, amount_rgm: float, fee_rate: int = None, coin_type: str = None):
        if self.loop and self.wallet:
            asyncio.run_coroutine_threadsafe(
                self._do_send(to_address, amount_rgm, fee_rate, coin_type), self.loop)

    async def _do_send(self, to_address: str, amount_rgm: float, fee_rate: int = None, coin_type: str = None):
        try:
            builder = TxBuilder(self.wallet.network)
            height  = getattr(self.net, 'height', 0) or 0
            tx      = builder.build_from_wallet(self.wallet, to_address, amount_rgm,
                                                fee_rate=fee_rate,
                                                current_height=height,
                                                coin_type=coin_type)
            local_txid = tx.txid()
            result     = await self.net.broadcast(tx.hex())
            # Сервер должен вернуть чистый txid (64 hex-символа).
            # Всё остальное (баннеры, предупреждения) — отбрасываем.
            if (isinstance(result, str) and len(result.strip()) == 64
                    and all(c in '0123456789abcdefABCDEF' for c in result.strip())):
                txid = result.strip()
            else:
                txid = local_txid
            self.tx_sent_sig.emit(txid)
            # Resync after send
            await asyncio.sleep(2)
            await self._do_sync()
        except Exception as e:
            self.error_sig.emit(str(e))

    def fetch_tx_info(self, txid: str):
        """Fetch full (verbose) transaction details from the network."""
        if self.loop:
            asyncio.run_coroutine_threadsafe(
                self._do_fetch_tx_info(txid), self.loop)

    async def _do_fetch_tx_info(self, txid: str):
        try:
            info = await self.net.get_transaction(txid, True)
            if not isinstance(info, dict):
                info = {}
            self.tx_info_sig.emit(txid, info)
        except Exception as e:
            self.error_sig.emit(f"Failed to load transaction {txid[:16]}...: {e}")
            self.tx_info_sig.emit(txid, {})


# ─────────────────────────────────────────────
#  Dialogs
# ─────────────────────────────────────────────
class NewWalletDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Create New Wallet")
        self.setMinimumWidth(500)
        self._wallet = None
        self._mnemonic = None
        self._setup_ui()
        self._apply_theme()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(12)

        layout.addWidget(QLabel("Choose a strong password to encrypt your wallet:"))

        self.pass1, row1 = make_password_row("Password (min 10 chars)")
        layout.addLayout(row1)

        self.pass2, row2 = make_password_row("Confirm password")
        layout.addLayout(row2)

        self.buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        self.buttons.accepted.connect(self._on_ok)
        self.buttons.rejected.connect(self.reject)
        layout.addWidget(self.buttons)

    def _on_ok(self):
        p1 = self.pass1.text()
        p2 = self.pass2.text()
        if not p1:
            QMessageBox.warning(self, "Error", "Password cannot be empty")
            return
        if p1 != p2:
            QMessageBox.warning(self, "Error", "Passwords do not match")
            return
        if len(p1) < 10:
            QMessageBox.warning(self, "Error", "Password must be at least 10 characters")
            return

        wallet, mnemonic = RGMWallet.create_new()
        self._wallet   = wallet
        self._mnemonic = mnemonic
        self._password = p1

        # Show mnemonic
        msg = QMessageBox(self)
        msg.setWindowTitle("Your Recovery Phrase")
        msg.setText(
            "<b>Write down these 12 words in order and store them safely.</b><br>"
            "Anyone with these words can access your funds.<br><br>"
            f"<tt style='font-size:14px;color:#f6c90e'>{mnemonic}</tt>"
        )
        msg.setStandardButtons(QMessageBox.Ok)
        msg.exec_()
        self.accept()

    def get_result(self):
        return self._wallet, self._mnemonic, getattr(self, '_password', '')

    def _apply_theme(self):
        self.setStyleSheet("""
            QDialog { background: #0e1117; color: #e2e8f0; }
            QLabel  { color: #94a3b8; }
            QLineEdit {
                background: #1a202c; border: 1px solid #2d3748;
                border-radius: 5px; padding: 6px 10px; color: #e2e8f0;
            }
            QLineEdit:focus { border-color: #f6c90e; }
            QPushButton {
                background: #2d3748; border: 1px solid #4a5568;
                border-radius: 5px; padding: 6px 16px; color: #e2e8f0;
            }
            QPushButton:hover { background: #3d4f68; border-color: #f6c90e; color: #ffffff; }
        """)


class RestoreWalletDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Restore Wallet")
        self.setMinimumWidth(500)
        self._wallet = None
        self._setup_ui()
        self._apply_theme()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        layout.addWidget(QLabel("Enter your 12-word recovery phrase:"))
        self.seed_edit = QTextEdit()
        self.seed_edit.setMaximumHeight(80)
        self.seed_edit.setPlaceholderText("word1 word2 word3 ...")
        layout.addWidget(self.seed_edit)

        layout.addWidget(QLabel("Password for this wallet:"))
        self.pass_edit, pw_row = make_password_row("Password (min 10 chars)")
        layout.addLayout(pw_row)

        self.buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        self.buttons.accepted.connect(self._on_ok)
        self.buttons.rejected.connect(self.reject)
        layout.addWidget(self.buttons)

    def _on_ok(self):
        mnemonic = self.seed_edit.toPlainText().strip()
        password = self.pass_edit.text()
        if len(password) < 10:
            QMessageBox.warning(self, "Error", "Password must be at least 10 characters")
            return
        try:
            self._wallet   = RGMWallet.from_mnemonic(mnemonic)
            self._password = password
            self.accept()
        except ValueError as e:
            QMessageBox.critical(self, "Error", f"Invalid mnemonic: {e}")

    def get_result(self):
        return self._wallet, getattr(self, '_password', '')

    def _apply_theme(self):
        self.setStyleSheet("""
            QDialog  { background: #0e1117; color: #e2e8f0; }
            QLabel   { color: #94a3b8; }
            QTextEdit, QLineEdit {
                background: #1a202c; border: 1px solid #2d3748;
                border-radius: 5px; padding: 6px 10px; color: #e2e8f0;
            }
            QTextEdit:focus, QLineEdit:focus { border-color: #f6c90e; }
            QPushButton {
                background: #2d3748; border: 1px solid #4a5568;
                border-radius: 5px; padding: 6px 16px; color: #e2e8f0;
            }
        """)


class SendDialog(QDialog):
    # Fee is expressed as a multiplier of the recommended minimum fee rate
    # (TxBuilder.FEE_RATE, sat/kB internally — never shown to the user).
    # 1x = recommended/minimum, up to 200x for maximum priority.
    FEE_MIN_MULTIPLIER = 1
    FEE_MAX_MULTIPLIER = 200
    FEE_DEFAULT_MULTIPLIER = 1

    def __init__(self, wallet: 'RGMWallet', parent=None, coin_type=None):
        super().__init__(parent)
        self._preselect = coin_type   # тип, выбранный фильтром в главном окне
        self.setWindowTitle("Send RGM")
        self.setMinimumWidth(480)
        self.wallet   = wallet
        # Реально доступно сейчас: подтверждённые − незрелые − уходящие
        h = getattr(getattr(getattr(parent, 'bridge', None), 'net', None), 'height', 0) or 0
        self._height  = h
        if coin_type:
            # тратим только выбранный тип — и лимит показываем по нему
            self._balance = wallet.balance_by_type(h)[coin_type]
        else:
            self._balance = (wallet.balance_spendable(h)
                             + min(0, wallet.balance_unconfirmed))
        self._builder = TxBuilder(wallet.network)
        self._result  = None
        self._setup_ui()
        self._apply_theme()
        self._update_fee_display()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        bal_label = QLabel(f"Available: {self._balance / COIN:.8f} RGM")
        bal_label.setObjectName("balLabel")
        layout.addWidget(bal_label)

        grid = QGridLayout()
        grid.addWidget(QLabel("To address:"), 0, 0)
        self.addr_edit = QLineEdit()
        self.addr_edit.setPlaceholderText("R... address")
        grid.addWidget(self.addr_edit, 0, 1)

        grid.addWidget(QLabel("Amount (RGM):"), 1, 0)
        amt_row = QHBoxLayout()
        self.amt_edit = QLineEdit()
        self.amt_edit.setPlaceholderText("0.00000000")
        self.amt_edit.textChanged.connect(self._update_fee_display)
        amt_row.addWidget(self.amt_edit)
        self.max_btn = QPushButton("MAX")
        self.max_btn.setFixedWidth(50)
        self.max_btn.clicked.connect(self._set_max)
        amt_row.addWidget(self.max_btn)
        grid.addLayout(amt_row, 1, 1)

        layout.addLayout(grid)

        # ── Network fee ──────────────────────
        fee_header = QHBoxLayout()
        fee_title = QLabel("Network fee:")
        fee_header.addWidget(fee_title)
        fee_header.addStretch()

        self.fee_spin = QSpinBox()
        self.fee_spin.setRange(self.FEE_MIN_MULTIPLIER, self.FEE_MAX_MULTIPLIER)
        self.fee_spin.setSuffix("×")
        self.fee_spin.setFixedWidth(90)
        fee_header.addWidget(self.fee_spin)

        self.fee_value_label = QLabel("")
        self.fee_value_label.setObjectName("feeValueLabel")
        fee_header.addWidget(self.fee_value_label)
        layout.addLayout(fee_header)

        self.fee_slider = QSlider(Qt.Horizontal)
        self.fee_slider.setMinimum(self.FEE_MIN_MULTIPLIER)
        self.fee_slider.setMaximum(self.FEE_MAX_MULTIPLIER)
        self.fee_slider.setTickPosition(QSlider.TicksBelow)
        self.fee_slider.setTickInterval(20)
        layout.addWidget(self.fee_slider)

        # Set initial values before wiring up the sync signals
        self.fee_spin.setValue(self.FEE_DEFAULT_MULTIPLIER)
        self.fee_slider.setValue(self.FEE_DEFAULT_MULTIPLIER)
        self.fee_slider.valueChanged.connect(self._on_fee_slider_changed)
        self.fee_spin.valueChanged.connect(self._on_fee_spin_changed)

        scale_row = QHBoxLayout()
        slow_label = QLabel("Slower / cheaper")
        scale_row.addWidget(slow_label)
        scale_row.addStretch()
        self.fee_total_label = QLabel("")
        self.fee_total_label.setObjectName("feeTotalLabel")
        scale_row.addWidget(self.fee_total_label)
        scale_row.addStretch()
        fast_label = QLabel("Faster / pricier")
        scale_row.addWidget(fast_label)
        layout.addLayout(scale_row)

        reset_row = QHBoxLayout()
        reset_row.addStretch()
        reset_btn = QPushButton("↺ Reset to recommended")
        reset_btn.setObjectName("btnSecondary")
        reset_btn.clicked.connect(self._reset_fee)
        reset_row.addWidget(reset_btn)
        layout.addLayout(reset_row)

        # ── Источник монет ──
        src_row = QHBoxLayout()
        src_row.addWidget(QLabel("Pay from:"))
        self.coin_combo = QComboBox()
        bt = self.wallet.balance_by_type(self._height)
        self.coin_combo.addItem(
            f"Auto — cheapest first ({(bt['p2pkh']+bt['p2wpkh']+bt['p2pq'])/COIN:.4f} RGM)", None)
        self.coin_combo.addItem(f"Legacy R…  ({bt['p2pkh']/COIN:.4f} RGM)", 'p2pkh')
        self.coin_combo.addItem(f"SegWit rgm1q…  ({bt['p2wpkh']/COIN:.4f} RGM)", 'p2wpkh')
        self.coin_combo.addItem(f"PQ rgm1z…  ({bt['p2pq']/COIN:.4f} RGM)", 'p2pq')
        # Тип уже выбран фильтром главного окна — не спрашиваем повторно,
        # просто показываем и блокируем комбо (в режиме All — даём выбор).
        if self._preselect:
            idx = self.coin_combo.findData(self._preselect)
            if idx >= 0:
                self.coin_combo.setCurrentIndex(idx)
            self.coin_combo.setEnabled(False)
        src_row.addWidget(self.coin_combo, 1)
        layout.addLayout(src_row)

        self.coin_hint = QLabel("")
        self.coin_hint.setWordWrap(True)
        self.coin_hint.setStyleSheet("color: #a0aec0; font-size: 11px;")
        layout.addWidget(self.coin_hint)
        # сигнал подключаем только теперь: setCurrentIndex() выше сработал бы
        # раньше, чем существует coin_hint (AttributeError)
        self.coin_combo.currentIndexChanged.connect(self._on_coin_type_changed)
        self._on_coin_type_changed()   # показать пояснение сразу

        self.buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        send_btn   = self.buttons.button(QDialogButtonBox.Ok)
        cancel_btn = self.buttons.button(QDialogButtonBox.Cancel)
        send_btn.setText("↑ Send")
        send_btn.setStyleSheet("""
            QPushButton {
                background: #276749; color: #f0fff4;
                border: 1px solid #38a169; border-radius: 6px;
                padding: 8px 26px; font-weight: bold; font-size: 13px;
            }
            QPushButton:hover  { background: #2f855a; }
            QPushButton:pressed{ background: #22543d; }
        """)
        cancel_btn.setStyleSheet("""
            QPushButton {
                background: #2d3748; color: #e2e8f0;
                border: 1px solid #4a5568; border-radius: 6px;
                padding: 8px 22px; font-size: 13px;
            }
            QPushButton:hover { background: #3d4f68; border-color: #f6c90e; color: #ffffff; }
        """)
        self.buttons.accepted.connect(self._on_ok)
        self.buttons.rejected.connect(self.reject)
        layout.addWidget(self.buttons)

    def _on_coin_type_changed(self):
        if not hasattr(self, 'coin_hint'):
            return          # UI ещё строится
        t = self.coin_combo.currentData()
        if t == 'p2pq':
            self.coin_hint.setText(
                "⚠ Post-quantum inputs carry a ~2.4 KB signature: the fee is "
                "roughly 17× higher than for Legacy coins (≈0.011 RGM per input). "
                "Change returns to a PQ address.")
        elif t == 'p2wpkh':
            self.coin_hint.setText("SegWit inputs are the cheapest to spend. "
                                   "Change returns to a SegWit address.")
        elif t == 'p2pkh':
            self.coin_hint.setText("Legacy inputs. Change returns to a Legacy address.")
        else:
            self.coin_hint.setText("Spends cheapest coins first (Legacy → SegWit → PQ), "
                                   "keeping quantum-safe coins untouched when possible.")
        self._update_fee_display()   # комиссия зависит от типа входов

    def coin_type(self):
        return self.coin_combo.currentData()

    # ── Fee helpers ───────────────────────────
    def _on_fee_slider_changed(self, value: int):
        self.fee_spin.blockSignals(True)
        self.fee_spin.setValue(value)
        self.fee_spin.blockSignals(False)
        self._update_fee_display()

    def _on_fee_spin_changed(self, value: int):
        self.fee_slider.blockSignals(True)
        self.fee_slider.setValue(min(value, self.FEE_MAX_MULTIPLIER))
        self.fee_slider.blockSignals(False)
        self._update_fee_display()

    def _fee_rate_sat_kb(self) -> int:
        """Internal fee rate in sat/kB, derived from the user-facing multiplier."""
        return self.fee_spin.value() * TxBuilder.FEE_RATE

    def _selected_coin_type(self):
        """Тип источника из комбо «Pay from» (None = авто)."""
        if hasattr(self, 'coin_combo'):
            return self.coin_combo.currentData()
        return self._preselect

    def _spendable_utxos(self, ctype=None):
        """Зрелые подтверждённые UTXO (опционально — только заданного типа).
        Тот же фильтр, что в balance_by_type / get_utxos_for_amount."""
        out = []
        for u in self.wallet.utxos:
            if u.height <= 0:
                continue
            if u.is_coinbase and self._height > 0:
                if self._height - u.height + 1 < self.wallet.COINBASE_MATURITY:
                    continue
            if ctype and self.wallet.utxo_type(u) != ctype:
                continue
            out.append(u)
        return out

    def _fee_for(self, utxos, ctype, n_outputs: int, fee_rate: int) -> int:
        """Комиссия по фактическим типам входов; без UTXO — гипотетический
        один вход выбранного типа (для PQ это уже 975 vbytes, не 150!)."""
        if utxos:
            return self._builder.estimate_fee_typed(utxos, n_outputs, fee_rate)
        vsize = TxBuilder.INPUT_VSIZE.get(ctype or 'p2pkh',
                                          TxBuilder.INPUT_VSIZE['p2pkh'])
        size = TX_OVERHEAD + vsize + n_outputs * P2PKH_OUTPUT_SIZE
        return max(1000, (size * fee_rate) // 1000)

    def _estimated_fee_sat(self) -> int:
        """Estimate the fee in satoshis for the currently entered amount,
        based on real coin selection with per-type input sizes."""
        fee_rate = self._fee_rate_sat_kb()
        ctype    = self._selected_coin_type()

        try:
            amt = float(self.amt_edit.text())
        except ValueError:
            amt = 0
        amount_sat = int(amt * COIN) if amt > 0 else 0

        # Стартовая оценка: 1 вход выбранного типа, 2 выхода (получатель+сдача)
        fee = self._fee_for([], ctype, 2, fee_rate)
        if amount_sat > 0:
            # Итерация: комиссия ↔ подбор входов, пока не сойдётся.
            # Критично для PQ: рост комиссии может потребовать ещё один
            # вход, а каждый PQ-вход добавляет ~0.000975 RGM при 1×.
            for _ in range(4):
                utxos = self.wallet.get_utxos_for_amount(
                    amount_sat, fee, self._height, coin_type=ctype)
                new_fee = self._fee_for(utxos, ctype, 2, fee_rate)
                if new_fee == fee:
                    break
                fee = new_fee
        return fee

    def _update_fee_display(self):
        rate = self.fee_spin.value()
        fee  = self._estimated_fee_sat()

        if rate == self.FEE_DEFAULT_MULTIPLIER:
            tag = "Recommended"
        elif rate > self.FEE_MAX_MULTIPLIER:
            tag = "Custom (very high priority)"
        else:
            tag = "Higher priority"

        self.fee_value_label.setText(tag)
        self.fee_total_label.setText(f"≈ {fee / COIN:.8f} RGM")

    def _reset_fee(self):
        self.fee_spin.setValue(self.FEE_DEFAULT_MULTIPLIER)

    # ── Actions ───────────────────────────────
    def _set_max(self):
        fee_rate = self._fee_rate_sat_kb()
        ctype    = self._selected_coin_type()
        # MAX тратит все зрелые UTXO выбранного типа (те же, что в _balance)
        utxos    = self._spendable_utxos(ctype)
        # MAX send has no change output -> 1 output
        fee = self._fee_for(utxos, ctype, 1, fee_rate)
        max_amt = max(0, self._balance - fee) / COIN
        self.amt_edit.setText(f"{max_amt:.8f}")

    def _on_ok(self):
        addr = self.addr_edit.text().strip()
        if not addr:
            QMessageBox.warning(self, "Error", "Enter recipient address")
            return
        try:
            amt = float(self.amt_edit.text())
            if amt <= 0:
                raise ValueError()
        except ValueError:
            QMessageBox.warning(self, "Error", "Enter valid amount")
            return
        if amt * COIN > self._balance:
            QMessageBox.warning(self, "Error", "Insufficient balance")
            return
        self._result = (addr, amt, self._fee_rate_sat_kb())
        self.accept()

    def get_result(self):
        return self._result

    def _apply_theme(self):
        self.setStyleSheet("""
            QDialog  { background: #0e1117; color: #e2e8f0; }
            QLabel   { color: #94a3b8; }
            QLabel#balLabel { color: #68d391; font-size: 14px; font-weight: bold; }
            QLabel#feeValueLabel { color: #f6c90e; font-weight: bold; }
            QLabel#feeTotalLabel { color: #a0aec0; font-size: 11px; }
            QLineEdit {
                background: #1a202c; border: 1px solid #2d3748;
                border-radius: 5px; padding: 6px 10px; color: #e2e8f0;
            }
            QLineEdit:focus { border-color: #f6c90e; }
            QSpinBox {
                background: #1a202c; border: 1px solid #2d3748;
                border-radius: 5px; padding: 4px 8px; color: #f6c90e;
                font-weight: bold;
            }
            QSpinBox:focus { border-color: #f6c90e; }
            QPushButton {
                background: #2d3748; border: 1px solid #4a5568;
                border-radius: 5px; padding: 5px 10px; color: #e2e8f0;
            }
            QPushButton:hover { background: #3d4f68; border-color: #f6c90e; color: #ffffff; }
            QPushButton#btnSecondary { color: #a0aec0; font-size: 11px; padding: 3px 8px; }
            QSlider::groove:horizontal {
                height: 4px;
                background: #2d3748;
                border-radius: 2px;
            }
            QSlider::handle:horizontal {
                background: #f6c90e;
                border: none;
                width: 14px;
                height: 14px;
                margin: -5px 0;
                border-radius: 7px;
            }
            QSlider::sub-page:horizontal {
                background: #f6ad55;
                border-radius: 2px;
            }
        """)


# ─────────────────────────────────────────────
#  Receive dialog (address picker + QR code + copy)
# ─────────────────────────────────────────────
class ReceiveDialog(QDialog):
    def __init__(self, address: str, wallet: 'RGMWallet', parent=None):
        super().__init__(parent)
        self.wallet = wallet
        self.setWindowTitle("Receive RGM")
        self.setMinimumWidth(380)
        self._setup_ui(address)
        self._apply_theme()

    def _setup_ui(self, address: str):
        layout = QVBoxLayout(self)
        layout.setSpacing(12)

        # Address picker — all "Receive" type addresses
        receive_addrs = [a for a, info in self.wallet._addresses.items()
                          if not info.is_change]
        if not receive_addrs:
            receive_addrs = [address]

        layout.addWidget(QLabel("Receive address:"))
        self.addr_combo = QComboBox()
        self.addr_combo.addItems(receive_addrs)
        if address in receive_addrs:
            self.addr_combo.setCurrentIndex(receive_addrs.index(address))
        self.addr_combo.currentTextChanged.connect(self._update_qr)
        layout.addWidget(self.addr_combo)

        # QR code
        self.qr_label = QLabel()
        self.qr_label.setAlignment(Qt.AlignCenter)
        self.qr_label.setMinimumHeight(220)
        self.qr_label.setObjectName("qrLabel")
        layout.addWidget(self.qr_label)

        # Address text + copy button
        row = QHBoxLayout()
        self.addr_edit = QLineEdit(address)
        self.addr_edit.setReadOnly(True)
        self.addr_edit.setObjectName("addrEdit")
        row.addWidget(self.addr_edit)
        self.copy_btn = QPushButton("Copy")
        self.copy_btn.clicked.connect(self._copy)
        row.addWidget(self.copy_btn)
        layout.addLayout(row)

        self.hint_label = QLabel("")
        self.hint_label.setObjectName("hintLabel")
        self.hint_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.hint_label)

        close_btn = QPushButton("Close")
        close_btn.setObjectName("btnSecondary")
        close_btn.clicked.connect(self.accept)
        layout.addWidget(close_btn)

        self._update_qr(address)

    def _update_qr(self, address: str):
        self.addr_edit.setText(address)
        pix = make_qr_pixmap(address, size=220)
        if pix is not None:
            self.qr_label.setPixmap(pix)
            self.qr_label.setText("")
        else:
            self.qr_label.setPixmap(QPixmap())
            self.qr_label.setText(
                "QR code unavailable.\nInstall with:\npip install qrcode pillow")

    def _copy(self):
        QApplication.clipboard().setText(self.addr_edit.text())
        self.hint_label.setText("✓ Address copied to clipboard")
        QTimer.singleShot(2000, lambda: self.hint_label.setText(""))

    def _apply_theme(self):
        self.setStyleSheet("""
            QDialog  { background: #0e1117; color: #e2e8f0; }
            QLabel   { color: #94a3b8; }
            QLabel#qrLabel {
                background: #ffffff; border-radius: 8px; color: #718096;
                font-size: 12px;
            }
            QLabel#hintLabel { color: #68d391; font-weight: bold; min-height: 18px; }
            QComboBox, QLineEdit#addrEdit {
                background: #1a202c; border: 1px solid #2d3748;
                border-radius: 5px; padding: 6px 10px; color: #f6c90e;
                font-family: 'Consolas', monospace; font-size: 12px;
            }
            QComboBox::drop-down {
                subcontrol-origin: padding;
                subcontrol-position: center right;
                width: 26px;
                border-left: 1px solid #2d3748;
            }
            QComboBox::down-arrow {
                width: 0; height: 0;
                border-left: 5px solid transparent;
                border-right: 5px solid transparent;
                border-top: 6px solid #f6c90e;
            }
            QComboBox QAbstractItemView {
                background: #1a202c; color: #f6c90e;
                border: 1px solid #2d3748;
                selection-background-color: #2d3748;
                font-family: 'Consolas', monospace; font-size: 12px;
            }
            QPushButton {
                background: #2d3748; border: 1px solid #4a5568;
                border-radius: 5px; padding: 6px 16px; color: #e2e8f0;
            }
            QPushButton:hover { background: #3d4f68; border-color: #f6c90e; color: #ffffff; }
            QPushButton#btnSecondary { color: #a0aec0; }
        """)


# ─────────────────────────────────────────────
#  Transaction details dialog (for UTXO double-click)
# ─────────────────────────────────────────────
class TxDetailsDialog(QDialog):
    """Shows decoded transaction info fetched live from the network,
    with a link to view the full transaction in the block explorer."""

    def __init__(self, txid: str, info: dict, utxo, wallet: 'RGMWallet', parent=None):
        super().__init__(parent)
        self.txid   = txid
        self.info   = info or {}
        self.utxo   = utxo
        self.wallet = wallet
        self.setWindowTitle("Transaction Details")
        self.setMinimumWidth(540)
        self._setup_ui()
        self._apply_theme()

    # ── UI ────────────────────────────────────
    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        # TXID
        layout.addWidget(QLabel("Transaction ID:"))
        row = QHBoxLayout()
        self.txid_edit = QLineEdit(self.txid)
        self.txid_edit.setReadOnly(True)
        self.txid_edit.setObjectName("monoEdit")
        row.addWidget(self.txid_edit)
        copy_btn = QPushButton("Copy")
        copy_btn.clicked.connect(lambda: QApplication.clipboard().setText(self.txid))
        row.addWidget(copy_btn)
        layout.addLayout(row)

        has_details = bool(self.info.get('vout'))

        if has_details:
            layout.addLayout(self._build_summary_grid())
            layout.addWidget(self._build_inputs_box())
            layout.addWidget(self._build_outputs_box())
        else:
            note = QLabel(
                "Detailed breakdown is not available from the connected "
                "server.\nOpen this transaction in the block explorer for "
                "full details.")
            note.setWordWrap(True)
            note.setObjectName("noteLabel")
            layout.addWidget(note)

        # Buttons
        btn_row = QHBoxLayout()
        explorer_btn = QPushButton("🌐 Open in Explorer")
        explorer_btn.setObjectName("btnSecondary")
        explorer_btn.clicked.connect(self._open_explorer)
        btn_row.addWidget(explorer_btn)
        btn_row.addStretch()
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)

    def _build_summary_grid(self) -> QGridLayout:
        grid = QGridLayout()

        confirmations = self.info.get('confirmations', 0) or 0
        if confirmations > 0:
            status_text, status_color = f"{confirmations:,} confirmation(s)", "#68d391"
        else:
            status_text, status_color = "Unconfirmed (in mempool)", "#f6ad55"

        height = None
        if self.utxo is not None and self.utxo.height > 0:
            height = self.utxo.height
        elif isinstance(self.info.get('height'), int):
            height = self.info['height']

        ts = self.info.get('blocktime') or self.info.get('time')
        time_str = datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S') if ts else "Pending"

        size = self.info.get('size') or self.info.get('vsize')

        fields = [
            ("Status:",       status_text, status_color),
            ("Block height:", f"{height:,}" if height else "—", None),
            ("Time:",         time_str, None),
            ("Size:",         f"{size} bytes" if size else "—", None),
        ]
        for r, (label, value, color) in enumerate(fields):
            l = QLabel(label)
            l.setObjectName("fieldLabel")
            grid.addWidget(l, r, 0)
            v = QLabel(str(value))
            v.setObjectName("fieldValue")
            if color:
                v.setStyleSheet(f"color: {color}; font-weight: bold; background: transparent;")
            grid.addWidget(v, r, 1)
        return grid

    def _build_inputs_box(self) -> QTextEdit:
        vins = self.info.get('vin', [])
        box = QTextEdit()
        box.setReadOnly(True)
        box.setObjectName("txList")
        box.setMaximumHeight(80)

        if vins and 'coinbase' in vins[0]:
            box.setPlainText("⛏  Coinbase — newly generated coins (block reward)")
        elif vins:
            lines = []
            for vin in vins:
                ptx = vin.get('txid', '?')
                pv  = vin.get('vout', '?')
                short = f"{ptx[:16]}...{ptx[-8:]}" if len(ptx) > 28 else ptx
                lines.append(f"{short}:{pv}")
            box.setPlainText("\n".join(lines))
        else:
            box.setPlainText("—")

        n = len(vins)
        return self._with_header(f"Inputs ({n}):", box)

    def _build_outputs_box(self) -> QWidget:
        vouts = self.info.get('vout', [])
        total = sum(o.get('value', 0) for o in vouts)

        box = QTextEdit()
        box.setReadOnly(True)
        box.setObjectName("txList")
        box.setMaximumHeight(110)

        lines = []
        for o in vouts:
            spk   = o.get('scriptPubKey', {})
            addrs = spk.get('addresses') or ([spk['address']] if spk.get('address') else [])
            addr_str = ", ".join(addrs) if addrs else "(non-standard / unspendable)"
            mine = any(self.wallet.is_mine(a) for a in addrs)
            mark = "🟢" if mine else "  "
            value = o.get('value', 0)
            lines.append(f"{mark} #{o.get('n', '?')}  {value:.8f} RGM  →  {addr_str}")
        box.setPlainText("\n".join(lines) if lines else "—")

        return self._with_header(f"Outputs ({len(vouts)}) — total {total:.8f} RGM:", box)

    def _with_header(self, header_text: str, widget: QWidget) -> QWidget:
        container = QWidget()
        v = QVBoxLayout(container)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(4)
        header = QLabel(header_text)
        header.setObjectName("fieldLabel")
        v.addWidget(header)
        v.addWidget(widget)
        return container

    # ── Actions ───────────────────────────────
    def _open_explorer(self):
        net_name = self.wallet.network.get('name', 'mainnet') if self.wallet else 'mainnet'
        url = f"https://{net_name}.rgmchain.net/tx/{self.txid}"
        webbrowser.open(url)

    # ── Theme ─────────────────────────────────
    def _apply_theme(self):
        self.setStyleSheet("""
            QDialog  { background: #0e1117; color: #e2e8f0; }
            QLabel   { color: #94a3b8; }
            QLabel#fieldLabel { color: #718096; font-size: 11px; text-transform: uppercase; }
            QLabel#fieldValue { color: #e2e8f0; }
            QLabel#noteLabel  { color: #a0aec0; }
            QLineEdit#monoEdit {
                background: #1a202c; border: 1px solid #2d3748;
                border-radius: 5px; padding: 6px 10px; color: #f6c90e;
                font-family: 'Consolas', monospace; font-size: 12px;
            }
            QTextEdit#txList {
                background: #1a202c; border: 1px solid #2d3748;
                border-radius: 5px; padding: 6px; color: #a0aec0;
                font-family: 'Consolas', monospace; font-size: 12px;
            }
            QPushButton {
                background: #2d3748; border: 1px solid #4a5568;
                border-radius: 5px; padding: 6px 16px; color: #e2e8f0;
            }
            QPushButton:hover { background: #3d4f68; border-color: #f6c90e; color: #ffffff; }
            QPushButton#btnSecondary { color: #a0aec0; }
        """)


# ─────────────────────────────────────────────
#  Main Window
# ─────────────────────────────────────────────
class RGMWalletWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.wallet:   Optional[RGMWallet] = None
        self.bridge    = AsyncBridge()
        self.wallet_path: Optional[str]  = None
        self.wallet_pass: Optional[str]  = None

        # Address table: row index -> address string (for selection / context menu)
        self._addr_rows = []

        # UTXO table: row index -> UTXO object (for double-click details)
        self._utxo_rows = []
        self._tx_cache: Dict[str, dict] = {}   # txid -> verbose tx info (session cache)
        self._pending_utxo = None              # UTXO awaiting tx info from network

        self._setup_signals()
        self._setup_ui()
        self._apply_theme()
        self._show_welcome()

    def _setup_signals(self):
        self.bridge.connected_sig.connect(self._on_connected)
        self.bridge.disconnected_sig.connect(self._on_disconnected)
        self.bridge.balance_sig.connect(self._on_balance)
        self.bridge.block_sig.connect(self._on_new_block)
        self.bridge.status_sig.connect(self._on_status)
        self.bridge.error_sig.connect(self._on_error)
        self.bridge.tx_sent_sig.connect(self._on_tx_sent)
        self.bridge.tx_info_sig.connect(self._on_tx_info)

    def _setup_ui(self):
        self.setWindowTitle("RGM Wallet")
        self.setMinimumSize(900, 650)
        self.resize(1000, 720)

        icon_path = get_asset_path('icon.ico') or get_asset_path('logo.png')
        if icon_path:
            self.setWindowIcon(QIcon(icon_path))

        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # ── Top bar ──────────────────────────
        topbar = QWidget()
        topbar.setObjectName("topbar")
        topbar.setFixedHeight(60)
        tl = QHBoxLayout(topbar)
        tl.setContentsMargins(20, 0, 20, 0)

        logo_pix = get_logo_pixmap(32)
        if logo_pix is not None:
            logo_icon = QLabel()
            logo_icon.setPixmap(logo_pix)
            logo_icon.setObjectName("logoIcon")
            tl.addWidget(logo_icon)

        logo = QLabel("RGM Wallet")
        logo.setObjectName("logo")
        tl.addWidget(logo)
        tl.addStretch()

        self.conn_label = QLabel("● Disconnected")
        self.conn_label.setObjectName("connRed")
        tl.addWidget(self.conn_label)

        self.block_label = QLabel("Block: —")
        self.block_label.setObjectName("blockLabel")
        tl.addWidget(self.block_label)

        root.addWidget(topbar)

        # ── Stacked: welcome or wallet ───────
        self.stack = QStackedWidget()
        root.addWidget(self.stack, 1)

        # Page 0: Welcome
        self.welcome_page = self._build_welcome_page()
        self.stack.addWidget(self.welcome_page)

        # Page 1: Wallet
        self.wallet_page = self._build_wallet_page()
        self.stack.addWidget(self.wallet_page)

        # ── Status bar ───────────────────────
        self.status_label = QLabel("Ready")
        self.statusBar().addWidget(self.status_label)

    def _build_welcome_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setAlignment(Qt.AlignCenter)
        layout.setSpacing(20)

        big_logo = get_logo_pixmap(96)
        if big_logo is not None:
            logo_lbl = QLabel()
            logo_lbl.setPixmap(big_logo)
            logo_lbl.setAlignment(Qt.AlignCenter)
            logo_lbl.setObjectName("welcomeLogo")
            layout.addWidget(logo_lbl)

        title = QLabel("RGM Wallet")
        title.setObjectName("welcomeTitle")
        title.setAlignment(Qt.AlignCenter)
        layout.addWidget(title)

        sub = QLabel("Post-Quantum Cryptocurrency Wallet")
        sub.setObjectName("welcomeSub")
        sub.setAlignment(Qt.AlignCenter)
        layout.addWidget(sub)

        layout.addSpacing(30)

        btn_new = QPushButton("+ Create New Wallet")
        btn_new.setObjectName("btnPrimary")
        btn_new.setFixedWidth(220)
        btn_new.clicked.connect(self._create_wallet)
        layout.addWidget(btn_new, alignment=Qt.AlignCenter)

        btn_restore = QPushButton("↩ Restore from Seed")
        btn_restore.setObjectName("btnSecondary")
        btn_restore.setFixedWidth(220)
        btn_restore.clicked.connect(self._restore_wallet)
        layout.addWidget(btn_restore, alignment=Qt.AlignCenter)

        btn_open = QPushButton("📂 Open Wallet File")
        btn_open.setObjectName("btnSecondary")
        btn_open.setFixedWidth(220)
        btn_open.clicked.connect(self._open_wallet)
        layout.addWidget(btn_open, alignment=Qt.AlignCenter)

        layout.addSpacing(20)
        info = QLabel("ML-DSA-44 Post-Quantum Signatures · SPV · Fulcrum")
        info.setObjectName("welcomeInfo")
        info.setAlignment(Qt.AlignCenter)
        layout.addWidget(info)

        return page

    def _build_wallet_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)

        # ── Balance card ─────────────────────
        bal_card = QFrame()
        bal_card.setObjectName("balCard")
        bl = QHBoxLayout(bal_card)
        bl.setContentsMargins(24, 16, 24, 16)

        bal_left = QVBoxLayout()
        self.bal_label = QLabel("0.00000000 RGM")
        self.bal_label.setObjectName("balAmount")
        bal_left.addWidget(self.bal_label)
        self.unconf_label = QLabel("")
        self.unconf_label.setObjectName("unconfLabel")
        bal_left.addWidget(self.unconf_label)
        self.immature_label = QLabel("")
        self.immature_label.setObjectName("immatureLabel")
        bal_left.addWidget(self.immature_label)
        bl.addLayout(bal_left)
        bl.addStretch()

        btn_row = QHBoxLayout()
        self.send_btn = QPushButton("↑ Send")
        self.send_btn.setObjectName("btnSend")
        self.send_btn.clicked.connect(self._send)
        self.recv_btn = QPushButton("↓ Receive")
        self.recv_btn.setObjectName("btnRecv")
        self.recv_btn.clicked.connect(self._receive)
        btn_row.addWidget(self.send_btn)
        btn_row.addWidget(self.recv_btn)
        bl.addLayout(btn_row)

        layout.addWidget(bal_card)

        # ── Tabs ─────────────────────────────
        tabs = QTabWidget()
        tabs.setObjectName("walletTabs")

        # Addresses tab
        addr_widget = QWidget()
        al = QVBoxLayout(addr_widget)

        # Фильтр по типу адреса: показывает только выбранные,
        # рядом — доступный баланс этого типа
        self._addr_filter = None          # None = все
        filt_row = QHBoxLayout()
        filt_row.setSpacing(6)

        # Компактная кнопка создания адреса (верхний левый угол).
        # В вкладке Legacy/SegWit/PQ создаёт адрес текущего типа,
        # в All — открывает меню выбора типа.
        self.btn_new_addr = QPushButton("+")
        self.btn_new_addr.setObjectName("btnNewAddr")
        self.btn_new_addr.setFixedSize(30, 27)
        self.btn_new_addr.setCursor(Qt.PointingHandCursor)
        self.btn_new_addr.setToolTip("Create new address")
        self.btn_new_addr.clicked.connect(self._on_new_addr_clicked)
        filt_row.addWidget(self.btn_new_addr)

        # Кнопка удаления выбранного адреса. Удалять можно ТОЛЬКО чистый
        # адрес (нулевой баланс И нулевая история) — иначе потеря монет,
        # а для PQ ключ невосстановим (не из seed).
        self.btn_del_addr = QPushButton("−")
        self.btn_del_addr.setObjectName("btnDelAddr")
        self.btn_del_addr.setFixedSize(30, 27)
        self.btn_del_addr.setCursor(Qt.PointingHandCursor)
        self.btn_del_addr.setToolTip("Delete selected address (unused only)")
        self.btn_del_addr.clicked.connect(self._on_del_addr_clicked)
        filt_row.addWidget(self.btn_del_addr)

        self._filter_btns = {}
        for label, ftype in (("All", None), ("Legacy", 'p2pkh'),
                             ("SegWit", 'p2wpkh'), ("PQ", 'p2pq')):
            b = QPushButton(label)
            b.setCheckable(True)
            b.setChecked(ftype is None)
            b.setCursor(Qt.PointingHandCursor)
            b.clicked.connect(lambda _, t=ftype: self._set_addr_filter(t))
            b.setStyleSheet("""
                QPushButton { background: #2d3748; color: #e2e8f0;
                    border: 1px solid #2d3748; border-radius: 5px;
                    padding: 4px 14px; font-size: 12px; }
                QPushButton:hover { border-color: #4a5568; color: #e2e8f0; }
                QPushButton:checked { background: #2d3748; color: #f6c90e;
                    border-color: #f6c90e; font-weight: bold; }
            """)
            self._filter_btns[ftype] = b
            filt_row.addWidget(b)
        filt_row.addStretch()
        self._filter_balance = QLabel("")
        self._filter_balance.setStyleSheet("color: #a0aec0; font-size: 12px;")
        filt_row.addWidget(self._filter_balance)
        al.addLayout(filt_row)

        self.addr_table = QTableWidget(0, 3)
        self.addr_table.setHorizontalHeaderLabels(['Address', 'Wallet', 'Balance'])
        self.addr_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.addr_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.addr_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.addr_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.addr_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.addr_table.setObjectName("dataTable")
        self.addr_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.addr_table.customContextMenuRequested.connect(self._show_addr_context_menu)
        al.addWidget(self.addr_table)

        # Hint below the table
        self.addr_hint = QLabel("🔒 SegWit and PQ addresses unlock at block 50,000")
        self.addr_hint.setObjectName("hintText")
        al.addWidget(self.addr_hint)

        tabs.addTab(addr_widget, "Addresses")

        # UTXOs tab
        utxo_widget = QWidget()
        ul = QVBoxLayout(utxo_widget)
        self.utxo_table = QTableWidget(0, 4)
        self.utxo_table.setHorizontalHeaderLabels(['TXID', 'Vout', 'Amount', 'Height'])
        self.utxo_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.utxo_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.utxo_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.utxo_table.setObjectName("dataTable")
        self.utxo_table.cellDoubleClicked.connect(self._on_utxo_double_click)
        ul.addWidget(self.utxo_table)
        utxo_hint = QLabel("💡 Double-click a row to view transaction details")
        utxo_hint.setObjectName("hintText")
        ul.addWidget(utxo_hint)
        tabs.addTab(utxo_widget, "UTXOs")

        # Console tab
        console_widget = QWidget()
        cl = QVBoxLayout(console_widget)
        self.console = QTextEdit()
        self.console.setReadOnly(True)
        self.console.setObjectName("console")
        cl.addWidget(self.console)
        tabs.addTab(console_widget, "Console")

        layout.addWidget(tabs, 1)
        return page

    # ── Wallet operations ────────────────────
    def _show_welcome(self):
        self.stack.setCurrentIndex(0)

    def _show_wallet(self):
        self.stack.setCurrentIndex(1)
        self._refresh_ui()
        # Start network
        self.bridge.wallet = self.wallet
        self.bridge.start()
        self._log("Connecting to RGM network...")

    def _create_wallet(self):
        dlg = NewWalletDialog(self)
        if dlg.exec_() == QDialog.Accepted:
            wallet, mnemonic, password = dlg.get_result()
            path = QFileDialog.getSaveFileName(
                self, "Save Wallet", os.path.join(WALLETS_DIR, "rgm_wallet.rgmw"),
                "RGM Wallet (*.rgmw)")[0]
            if path:
                wallet.save(path, password)
                self.wallet      = wallet
                self.wallet_path = path
                self.wallet_pass = password
                self._show_wallet()

    def _restore_wallet(self):
        dlg = RestoreWalletDialog(self)
        if dlg.exec_() == QDialog.Accepted:
            wallet, password = dlg.get_result()
            path = QFileDialog.getSaveFileName(
                self, "Save Wallet", os.path.join(WALLETS_DIR, "rgm_wallet.rgmw"),
                "RGM Wallet (*.rgmw)")[0]
            if path:
                wallet.save(path, password)
                self.wallet      = wallet
                self.wallet_path = path
                self.wallet_pass = password
                self._show_wallet()

    def _open_wallet(self):
        path = QFileDialog.getOpenFileName(
            self, "Open Wallet", WALLETS_DIR,
            "RGM Wallet (*.rgmw)")[0]
        if not path:
            return
        password, ok = self._ask_password("Enter wallet password:")
        if not ok:
            return
        try:
            wallet = RGMWallet.load(path, password)
            self.wallet      = wallet
            self.wallet_path = path
            self.wallet_pass = password
            self._show_wallet()
        except ValueError as e:
            QMessageBox.critical(self, "Error", str(e))

    def _ask_password(self, prompt: str):
        dlg = QDialog(self)
        dlg.setWindowTitle("Password")
        dlg.setStyleSheet("""
            QDialog  { background: #0e1117; color: #e2e8f0; }
            QLabel   { color: #94a3b8; }
            QLineEdit {
                background: #1a202c; border: 1px solid #2d3748;
                border-radius: 5px; padding: 6px; color: #e2e8f0;
            }
            QPushButton {
                background: #2d3748; border: 1px solid #4a5568;
                border-radius: 5px; padding: 5px 14px; color: #e2e8f0;
            }
            QPushButton#pwToggle {
                background: #1a202c; border: 1px solid #2d3748;
                border-radius: 5px; padding: 4px; color: #718096;
                font-size: 14px;
            }
            QPushButton#pwToggle:checked { color: #f6c90e; }
        """)
        layout = QVBoxLayout(dlg)
        layout.addWidget(QLabel(prompt))
        edit, pw_row = make_password_row("Password")
        layout.addLayout(pw_row)
        btns = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        btns.accepted.connect(dlg.accept)
        btns.rejected.connect(dlg.reject)
        layout.addWidget(btns)
        ok = dlg.exec_() == QDialog.Accepted
        return edit.text(), ok

    def _send(self):
        if not self.wallet:
            return
        dlg = SendDialog(self.wallet, self, coin_type=getattr(self, '_addr_filter', None))
        if dlg.exec_() == QDialog.Accepted:
            result = dlg.get_result()
            if result:
                addr, amt, fee_rate = result
                coin_type = dlg.coin_type()
                multiplier = fee_rate // TxBuilder.FEE_RATE
                self._log(f"Sending {amt:.8f} RGM to {addr} "
                          f"(fee priority: {multiplier}×)...")
                self.bridge.send_tx(addr, amt, fee_rate, coin_type)

    def _receive(self):
        if not self.wallet:
            return
        addr = None
        selected = self.addr_table.selectionModel().selectedRows()
        if selected:
            row = selected[0].row()
            if 0 <= row < len(self._addr_rows):
                addr = self._addr_rows[row]
        if not addr:
            addr = self.wallet.get_receive_address()
        dlg = ReceiveDialog(addr, self.wallet, self)
        dlg.exec_()

    # ── UI refresh ───────────────────────────
    def _refresh_ui(self):
        if not self.wallet:
            return

        # Balance
        current_height = self.bridge.net.height if self.bridge.net else 0
        conf      = self.wallet.balance_confirmed
        unconf    = self.wallet.balance_unconfirmed
        spendable = self.wallet.balance_spendable(current_height)
        immature  = self.wallet.balance_immature(current_height)

        # Главная цифра — то, что можно потратить ПРЯМО СЕЙЧАС:
        # подтверждённые − незрелые − уходящие неподтверждённые
        available = spendable + min(0, unconf)
        self.bal_label.setText(f"{available / COIN:.8f} RGM")

        # Человекочитаемые строки о «деньгах в движении»
        if unconf < 0:
            self.unconf_label.setText(
                f"⏳ {abs(unconf) / COIN:.8f} RGM on the way — "
                f"confirms with the next block (~1–2 min)")
        elif unconf > 0:
            self.unconf_label.setText(
                f"⏳ {unconf / COIN:.8f} RGM incoming — awaiting confirmation")
        else:
            self.unconf_label.setText("")

        # Immature coinbase label
        if immature > 0:
            imm_utxos = self.wallet.immature_utxos(current_height)
            # Show worst case (least confirmations)
            min_confs = min(c for _, c in imm_utxos) if imm_utxos else 0
            maturity  = self.wallet.COINBASE_MATURITY
            blocks_left = max(1, maturity - min_confs)
            self.immature_label.setText(
                f"⛏ {immature / COIN:.8f} RGM mining rewards — "
                f"unlocks within {blocks_left} block(s) (~{blocks_left} min)")
        else:
            self.immature_label.setText("")

        # Buttons state — lock SegWit/PQ until block 50,000
        pq_height = 50_000
        pq_unlocked = current_height >= pq_height
        remaining   = max(0, pq_height - current_height)
        pq_lib_ok   = is_pq_available()

        # Состояние для кнопки «+» (используется в _on_new_addr_clicked)
        self._pq_unlocked  = pq_unlocked
        self._pq_lib_ok    = pq_lib_ok
        self._pq_remaining = remaining

        if pq_unlocked:
            if pq_lib_ok:
                self.btn_new_addr.setToolTip("Create new address")
                self.addr_hint.setText("✅ All address types are active")
                self.addr_hint.setStyleSheet("color: #68d391; background: transparent;")
            else:
                self.btn_new_addr.setToolTip(
                    "Create new address\n(PQ needs liboqs-python: pip install liboqs-python)")
                self.addr_hint.setText(
                    "⚠️ PQ addresses need liboqs-python  —  pip install liboqs-python")
                self.addr_hint.setStyleSheet("color: #f6ad55; background: transparent;")
        else:
            self.btn_new_addr.setToolTip(
                f"Create new address\n(SegWit/PQ unlock at block 50,000 — "
                f"{remaining:,} blocks remaining)")
            self.addr_hint.setText(
                f"🔒 SegWit and PQ addresses unlock at block 50,000"
                f"  ({remaining:,} blocks remaining)")
            self.addr_hint.setStyleSheet("color: #4a5568; background: transparent;")

        # Таблицы: перестраиваем ТОЛЬКО если данные реально изменились —
        # новый блок без движения средств не должен трогать 1000+ ячеек
        utxos_now = self.wallet.utxos
        fp = (len(self.wallet._addresses), len(utxos_now), conf, unconf,
              getattr(self, '_addr_filter', None))
        if getattr(self, '_tables_fp', None) == fp:
            return
        self._tables_fp = fp

        # На время заполнения: выключаем отрисовку и авторастяжение колонок
        # (ResizeToContents пересчитывает ширину по всем строкам на КАЖДУЮ
        # вставку — на сотнях строк это квадратичный фриз в секунды)
        addr_hdr = self.addr_table.horizontalHeader()
        self.addr_table.setUpdatesEnabled(False)
        self.utxo_table.setUpdatesEnabled(False)
        addr_hdr.setSectionResizeMode(1, QHeaderView.Interactive)
        addr_hdr.setSectionResizeMode(2, QHeaderView.Interactive)

        # Addresses table
        WALLET_LABELS = {
            'p2pkh':  ('Legacy',  '#a0aec0'),
            'p2wpkh': ('SegWit',  '#63b3ed'),
            'p2pq':   ('PQ',      '#f6c90e'),
        }
        all_addrs = list(self.wallet._addresses.items())
        f = getattr(self, '_addr_filter', None)
        if f:
            all_addrs = [(a, i) for a, i in all_addrs if i.addr_type == f]
        # баланс выбранного типа (или общий)
        try:
            bt = self.wallet.balance_by_type(current_height)
            if f:
                names = {'p2pkh': 'Legacy', 'p2wpkh': 'SegWit', 'p2pq': 'PQ'}
                self._filter_balance.setText(
                    f"{names[f]}: {bt[f]/COIN:.8f} RGM  ·  {len(all_addrs)} address(es)")
            else:
                self._filter_balance.setText(
                    f"Legacy {bt['p2pkh']/COIN:.4f}  ·  "
                    f"SegWit {bt['p2wpkh']/COIN:.4f}  ·  PQ {bt['p2pq']/COIN:.4f}")
        except Exception:
            pass
        self.addr_table.setRowCount(len(all_addrs))
        self._addr_rows = []
        for i, (addr, info) in enumerate(all_addrs):
            sh  = info.scripthash
            bal = self.wallet._balances.get(sh, {})
            confirmed = bal.get('confirmed', 0)

            self.addr_table.setItem(i, 0, QTableWidgetItem(addr))
            self._addr_rows.append(addr)

            # Wallet type column: "Legacy", "SegWit", "PQ" + change marker
            w_label, w_color = WALLET_LABELS.get(info.addr_type, ('?', '#718096'))
            suffix = " ·chg" if info.is_change else ""
            type_item = QTableWidgetItem(w_label + suffix)
            type_item.setForeground(QColor(w_color))
            self.addr_table.setItem(i, 1, type_item)

            bal_item = QTableWidgetItem(f"{confirmed / COIN:.8f}" if confirmed else "0")
            if confirmed > 0:
                bal_item.setForeground(QColor("#f6c90e"))
            self.addr_table.setItem(i, 2, bal_item)

        # UTXOs
        utxos = utxos_now
        self.utxo_table.setRowCount(len(utxos))
        self._utxo_rows = list(utxos)
        for i, u in enumerate(utxos):
            self.utxo_table.setItem(i, 0, QTableWidgetItem(u.txid[:20] + "..."))
            self.utxo_table.setItem(i, 1, QTableWidgetItem(str(u.vout)))
            self.utxo_table.setItem(i, 2, QTableWidgetItem(f"{u.value / COIN:.8f}"))
            self.utxo_table.setItem(i, 3, QTableWidgetItem(str(u.height)))

        # Возвращаем отрисовку и авторастяжение (один финальный пересчёт)
        addr_hdr.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        addr_hdr.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.addr_table.setUpdatesEnabled(True)
        self.utxo_table.setUpdatesEnabled(True)

    def _log(self, msg: str, color: str = "#a0aec0"):
        import time as t
        ts   = t.strftime("%H:%M:%S")
        html = f'<span style="color:#4a5568">[{ts}]</span> <span style="color:{color}">{msg}</span>'
        self.console.append(html)
        self.console.moveCursor(QTextCursor.End)

    # ── Address table: right-click to copy ───
    def _show_addr_context_menu(self, pos):
        index = self.addr_table.indexAt(pos)
        row = index.row()
        if row < 0 or row >= len(self._addr_rows):
            return
        # Left-click already selects the row; make sure the right-clicked
        # row is selected too, like keyboard up/down navigation would.
        self.addr_table.selectRow(row)
        addr = self._addr_rows[row]

        menu = QMenu(self)
        copy_action = menu.addAction("📋  Copy Address")
        action = menu.exec_(self.addr_table.viewport().mapToGlobal(pos))
        if action == copy_action:
            self._copy_address(addr)

    def _copy_address(self, address: str):
        QApplication.clipboard().setText(address)
        self.status_label.setText(f"Copied: {address}")
        QTimer.singleShot(2500, lambda: self.status_label.setText("Ready"))

    # ── UTXO table: double-click for tx details ──
    def _on_utxo_double_click(self, row: int, column: int):
        if row < 0 or row >= len(self._utxo_rows):
            return
        utxo = self._utxo_rows[row]

        cached = self._tx_cache.get(utxo.txid)
        if cached is not None:
            self._show_tx_details(utxo.txid, cached, utxo)
            return

        self._pending_utxo = utxo
        self.status_label.setText("Loading transaction details...")
        self.bridge.fetch_tx_info(utxo.txid)

    def _on_tx_info(self, txid: str, info: dict):
        self.status_label.setText("Ready")
        if not info:
            QMessageBox.warning(
                self, "Transaction",
                "Could not load transaction details from the server.\n"
                "You can still open it in the block explorer.")
            utxo = self._pending_utxo if (self._pending_utxo and self._pending_utxo.txid == txid) else None
            self._show_tx_details(txid, {}, utxo)
            return

        self._tx_cache[txid] = info
        utxo = self._pending_utxo if (self._pending_utxo and self._pending_utxo.txid == txid) else \
            next((u for u in self._utxo_rows if u.txid == txid), None)
        self._show_tx_details(txid, info, utxo)

    def _show_tx_details(self, txid: str, info: dict, utxo):
        dlg = TxDetailsDialog(txid, info, utxo, self.wallet, self)
        dlg.exec_()

    # ── Signal handlers ──────────────────────
    def _on_connected(self, ver: str):
        self.conn_label.setText("● Connected")
        self.conn_label.setObjectName("connGreen")
        self.conn_label.setStyleSheet("color: #68d391; font-weight: bold; background: transparent;")
        self._log(f"Connected: {ver}", "#68d391")
        self.bridge.sync_wallet()
        # Страховка от гонки на старте: повторный sync через 3 сек
        QTimer.singleShot(3000, self.bridge.sync_wallet)

    def _on_disconnected(self, reason: str = ""):
        self.conn_label.setText("● Disconnected")
        self.conn_label.setStyleSheet("color: #fc8181; background: transparent;")
        self._log(f"Disconnected ({reason})" if reason else "Disconnected", "#fc8181")

    def _on_balance(self, confirmed: int, unconfirmed: int):
        # Дебаунс: при подтверждении блока уведомления приходят по каждому
        # затронутому адресу; полная перерисовка на каждое = секунды фриза.
        # Сливаем всплеск событий в одну перерисовку через 200 мс тишины.
        if not hasattr(self, '_refresh_timer'):
            self._refresh_timer = QTimer(self)
            self._refresh_timer.setSingleShot(True)
            self._refresh_timer.timeout.connect(self._refresh_ui)
        self._refresh_timer.start(200)

    def _on_new_block(self, height: int):
        self.block_label.setText(f"Block: {height:,}")
        self._log(f"New block: {height}", "#f6ad55")
        if self.wallet:
            self.bridge.sync_wallet()

    def _on_status(self, status: str):
        self.status_label.setText(status)
        if status.startswith(("Sync", "Synced")):
            color = "#fc8181" if ("error" in status.lower() or "failed" in status.lower()) else "#94a3b8"
            self._log(status, color)

    def _on_error(self, error: str):
        self._log(f"Error: {error}", "#fc8181")

    def _on_tx_sent(self, txid: str):
        self._log(f"✅ TX sent: {txid}", "#68d391")
        QMessageBox.information(self, "Sent",
            f"Transaction broadcast successfully!\n\nTXID:\n{txid}\n\n"
            f"The coins will leave your balance once the network "
            f"confirms the transaction (usually 1–2 minutes).")
        self._save_wallet_async()

    def _save_wallet_async(self):
        """Сохранение кошелька в фоне: scrypt-KDF (N=65536, ~1-2 сек CPU)
        не должен вешать интерфейс — окно уходило в «Не отвечает»."""
        if not (self.wallet and self.wallet_path):
            return
        wallet, path, pwd = self.wallet, self.wallet_path, self.wallet_pass
        def _job():
            try:
                wallet.save(path, pwd)
            except Exception:
                pass  # следующая попытка — при следующем событии
        threading.Thread(target=_job, daemon=True).start()

    def _set_addr_filter(self, ftype):
        """Показать только адреса выбранного типа (None = все)."""
        self._addr_filter = ftype
        for t, b in self._filter_btns.items():
            b.setChecked(t == ftype)
        self._tables_fp = None      # сбросить кэш, форсировать перерисовку
        self._refresh_ui()

    def _on_new_addr_clicked(self):
        """Кнопка «+»: в вкладке типа создаёт адрес этого типа,
        в All — показывает меню выбора типа."""
        if self._addr_filter is not None:
            self._try_new_address(self._addr_filter)
            return

        pq_unlocked = getattr(self, '_pq_unlocked', False)
        pq_lib_ok   = getattr(self, '_pq_lib_ok', False)
        remaining   = getattr(self, '_pq_remaining', 0)

        menu = QMenu(self)
        a_leg = menu.addAction("+ Legacy  R...")
        a_leg.setToolTip("Classic address — fast, lightweight transactions")

        a_sw = menu.addAction("+ SegWit  rgm1q...")
        a_sw.setEnabled(pq_unlocked)
        a_sw.setToolTip("SegWit address — active" if pq_unlocked else
                        f"Unlocks at block 50,000 ({remaining:,} blocks remaining)")

        a_pq = menu.addAction("+ PQ  rgm1z...")
        a_pq.setEnabled(pq_unlocked and pq_lib_ok)
        if not pq_unlocked:
            a_pq.setToolTip(f"Unlocks at block 50,000 ({remaining:,} blocks remaining)")
        elif not pq_lib_ok:
            a_pq.setToolTip("liboqs-python not installed.\nRun: pip install liboqs-python")
        else:
            a_pq.setToolTip("Post-Quantum address (ML-DSA-44) — quantum-resistant savings")
        menu.setToolTipsVisible(True)

        a_leg.triggered.connect(lambda: self._new_address('p2pkh'))
        a_sw.triggered.connect(lambda: self._new_address('p2wpkh'))
        a_pq.triggered.connect(lambda: self._new_address('p2pq'))
        menu.exec_(self.btn_new_addr.mapToGlobal(
            self.btn_new_addr.rect().bottomLeft()))

    def _try_new_address(self, addr_type: str):
        """Создание адреса текущего типа с проверкой блокировок."""
        if addr_type in ('p2wpkh', 'p2pq') and not getattr(self, '_pq_unlocked', False):
            remaining = getattr(self, '_pq_remaining', 0)
            QMessageBox.information(
                self, "Not yet available",
                f"SegWit and PQ addresses unlock at block 50,000\n"
                f"({remaining:,} blocks remaining)")
            return
        if addr_type == 'p2pq' and not getattr(self, '_pq_lib_ok', False):
            QMessageBox.information(
                self, "liboqs-python required",
                "PQ addresses need liboqs-python.\nRun: pip install liboqs-python")
            return
        self._new_address(addr_type)

    def _new_address(self, addr_type: str = 'p2pkh'):
        if not self.wallet:
            return
        try:
            addr = self.wallet.new_address(addr_type, change=False)
            label = {'p2pkh': 'Legacy', 'p2wpkh': 'SegWit', 'p2pq': 'PQ'}.get(addr_type, addr_type)
            self._log(f"New {label} address: {addr}", "#68d391")
            # Сохраняем СРАЗУ: PQ-ключи не выводятся из seed, а SegWit-адрес
            # без записи индекса не восстановится — при закрытии программы
            # новый адрес (и монеты на нём!) пропал бы навсегда.
            self._save_wallet_async()
            self._refresh_ui()
        except NotImplementedError as e:
            QMessageBox.information(self, "Not yet available", str(e))
        except Exception as e:
            QMessageBox.warning(self, "Error", str(e))

    def _on_del_addr_clicked(self):
        """Удалить выбранный в таблице адрес — только если он чистый
        (нулевой баланс И нет UTXO/истории). Для любого типа."""
        if not self.wallet:
            return
        sel = self.addr_table.selectionModel().selectedRows()
        if not sel:
            QMessageBox.information(self, "No selection",
                                    "Select an address in the list to delete.")
            return
        row = sel[0].row()
        if row >= len(getattr(self, '_addr_rows', [])):
            return
        addr = self._addr_rows[row]
        info = self.wallet._addresses.get(addr)
        if not info:
            return

        # Проверка чистоты: баланс 0 И нет UTXO на этом адресе.
        sh  = info.scripthash
        bal = self.wallet._balances.get(sh, {})
        confirmed   = bal.get('confirmed', 0)
        unconfirmed = bal.get('unconfirmed', 0)
        has_utxo = any(u.address == addr for u in self.wallet._utxos)

        if confirmed or unconfirmed or has_utxo:
            total = (confirmed + unconfirmed) / COIN
            QMessageBox.warning(
                self, "Cannot delete",
                f"This address holds funds or has transaction history "
                f"({total:.8f} RGM).\n\n"
                f"Only unused addresses (zero balance and no history) can be "
                f"deleted, to prevent loss of coins.")
            return

        # Не даём удалить последний адрес этого типа не-сдачи — иначе
        # у пользователя не останется адреса для получения.
        same_type = [a for a, i in self.wallet._addresses.items()
                     if i.addr_type == info.addr_type and not i.is_change]
        if not info.is_change and len(same_type) <= 1:
            QMessageBox.warning(
                self, "Cannot delete",
                "This is the only receiving address of its type.\n"
                "Create another one first if you want to remove this.")
            return

        label = {'p2pkh': 'Legacy', 'p2wpkh': 'SegWit',
                 'p2pq': 'PQ'}.get(info.addr_type, info.addr_type)
        warn_extra = ""
        if info.addr_type == 'p2pq':
            warn_extra = ("\n\n⚠ The post-quantum private key will be erased "
                          "permanently — it cannot be recovered from the seed.")
        reply = QMessageBox.question(
            self, "Delete address",
            f"Delete this {label} address?\n\n{addr}{warn_extra}",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if reply != QMessageBox.Yes:
            return

        try:
            self.wallet.remove_address(addr)
            self._log(f"Deleted {label} address: {addr}", "#f6ad55")
            self._save_wallet_async()
            self._refresh_ui()
        except Exception as e:
            QMessageBox.warning(self, "Error", str(e))
    
    # ── Theme ────────────────────────────────
    def _apply_theme(self):
        self.setStyleSheet("""
            QMessageBox QPushButton {
                background: #2d3748; color: #e2e8f0;
                border: 1px solid #4a5568; border-radius: 6px;
                padding: 6px 22px; min-width: 72px; font-size: 13px;
            }
            QMessageBox QPushButton:hover  { background: #4a5568; border-color: #f6c90e; }
            QMessageBox QPushButton:default { border-color: #f6c90e; }
            QMainWindow, QWidget {
                background: #0e1117;
                color: #e2e8f0;
                font-family: 'Segoe UI', sans-serif;
                font-size: 13px;
            }
            QWidget#topbar {
                background: #0a0d12;
                border-bottom: 1px solid #1a202c;
            }
            QLabel#logo {
                font-size: 18px;
                font-weight: bold;
                color: #f6c90e;
                letter-spacing: 1px;
                background: transparent;
            }
            QLabel#logoIcon {
                background: transparent;
                margin-right: 4px;
            }
            QLabel#welcomeLogo {
                background: transparent;
                margin-bottom: 4px;
            }
            QLabel#connRed   { color: #fc8181; font-weight: bold; margin-right: 16px; background: transparent; }
            QLabel#connGreen { color: #68d391; font-weight: bold; margin-right: 16px; background: transparent; }
            QLabel#blockLabel { color: #718096; margin-right: 8px; background: transparent; }
            QPushButton#pwToggle {
                background: #1a202c;
                border: 1px solid #2d3748;
                border-radius: 5px;
                padding: 4px 6px;
                color: #4a5568;
                font-size: 14px;
            }
            QPushButton#pwToggle:checked { color: #f6c90e; border-color: #f6c90e; }
            QPushButton#pwToggle:hover   { color: #a0aec0; }
            QPushButton#btnNewAddr {
                background: #1a202c; border: 1px solid #2d3748;
                border-radius: 5px; padding: 0px;
                color: #f6c90e; font-size: 16px; font-weight: bold;
            }
            QPushButton#btnNewAddr:hover { background: #2d3748; border-color: #f6c90e; }
            QPushButton#btnDelAddr {
                background: #1a202c; border: 1px solid #2d3748;
                border-radius: 5px; padding: 0px;
                color: #fc8181; font-size: 18px; font-weight: bold;
            }
            QPushButton#btnDelAddr:hover { background: #2d3748; border-color: #fc8181; }
            QLabel#welcomeTitle {
                font-size: 36px;
                font-weight: bold;
                color: #f6c90e;
            }
            QLabel#welcomeSub {
                font-size: 14px;
                color: #718096;
            }
            QLabel#welcomeInfo {
                font-size: 11px;
                color: #4a5568;
            }
            QFrame#balCard {
                background: #1a202c;
                border: 1px solid #2d3748;
                border-radius: 10px;
            }
            QLabel#balAmount {
                font-size: 28px;
                font-weight: bold;
                color: #f6c90e;
                background: transparent;
            }
            QLabel#unconfLabel {
                color: #f6ad55;
                font-size: 12px;
                background: transparent;
            }
            QLabel#immatureLabel {
                color: #718096;
                font-size: 11px;
                background: transparent;
            }
            QPushButton#btnPrimary {
                background: #1a4731;
                border: 1px solid #276749;
                border-radius: 8px;
                padding: 10px 20px;
                color: #68d391;
                font-size: 14px;
                font-weight: bold;
            }
            QPushButton#btnPrimary:hover { background: #276749; }
            QPushButton#btnSecondary {
                background: #1a202c;
                border: 1px solid #2d3748;
                border-radius: 8px;
                padding: 10px 20px;
                color: #a0aec0;
                font-size: 14px;
            }
            QPushButton#btnSecondary:hover { background: #2d3748; color: #e2e8f0; }
            QPushButton#btnSend {
                background: #4a1a1a;
                border: 1px solid #742a2a;
                border-radius: 6px;
                padding: 8px 20px;
                color: #fc8181;
                font-weight: bold;
            }
            QPushButton#btnSend:hover { background: #742a2a; }
            QPushButton#btnRecv {
                background: #1a3a2a;
                border: 1px solid #276749;
                border-radius: 6px;
                padding: 8px 20px;
                color: #68d391;
                font-weight: bold;
            }
            QPushButton#btnRecv:hover { background: #276749; }
            QTabWidget#walletTabs::pane {
                border: 1px solid #2d3748;
                border-radius: 6px;
                background: #0e1117;
            }
            QTabBar::tab {
                background: #1a202c;
                color: #718096;
                border: 1px solid #2d3748;
                border-bottom: none;
                padding: 6px 16px;
                margin-right: 2px;
            }
            QTabBar::tab:selected {
                background: #0e1117;
                color: #f6c90e;
                border-bottom: 2px solid #f6c90e;
            }
            QTableWidget#dataTable {
                background: #0e1117;
                border: none;
                color: #a0aec0;
                gridline-color: #1a202c;
            }
            QTableWidget#dataTable::item:selected {
                background: #1a3040;
                color: #e2e8f0;
            }
            QMenu {
                background: #1a202c;
                color: #e2e8f0;
                border: 1px solid #2d3748;
                padding: 4px;
            }
            QMenu::item {
                padding: 6px 24px 6px 12px;
                border-radius: 4px;
            }
            QMenu::item:selected {
                background: #2d3748;
                color: #f6c90e;
            }
            QLabel#hintText {
                color: #4a5568;
                font-size: 11px;
                background: transparent;
                padding: 2px 4px;
            }
            QHeaderView::section {
                background: #1a202c;
                color: #718096;
                border: none;
                padding: 6px;
                font-size: 11px;
                text-transform: uppercase;
            }
            QTableCornerButton::section {
                background: #1a202c;
                border: none;
            }
            QTextEdit#console {
                background: #0a0e14;
                border: none;
                color: #a0aec0;
                font-family: 'Consolas', monospace;
                font-size: 12px;
            }
            QStatusBar { color: #718096; font-size: 11px; background: #0a0d12; }
        """)


# ─────────────────────────────────────────────
#  Entry point
# ─────────────────────────────────────────────
GLOBAL_QSS = """
/* Глобальный стиль ВСЕХ кнопок: выразительный hover, видимый Cancel */
QPushButton {
    background: #2d3748; color: #e2e8f0;
    border: 1px solid #4a5568; border-radius: 6px;
    padding: 6px 18px; min-width: 72px; font-size: 13px;
}
QPushButton:hover {
    background: #3d4f68; border-color: #f6c90e; color: #ffffff;
}
QPushButton:pressed { background: #1a202c; }
QPushButton:disabled {
    background: #161b22; color: #4a5568; border-color: #21262d;
}
QPushButton:default {
    background: #f6c90e; color: #1a202c; border: 1px solid #f6c90e;
    font-weight: bold;
}
QPushButton:default:hover { background: #ffd91a; border-color: #ffffff; }
QPushButton:default:pressed { background: #d4a908; }
QDialog, QMessageBox { background: #0e1117; }
QMessageBox QLabel { color: #e2e8f0; }
"""


def main():
    # ── HiDPI scaling for 4K monitors (как в RGM Solo Miner) ──
    QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
    QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)

    app = QApplication(sys.argv)
    app.setStyleSheet(GLOBAL_QSS)
    app.setApplicationName("RGM Wallet")
    icon_path = get_asset_path('icon.ico') or get_asset_path('logo.png')
    if icon_path:
        app.setWindowIcon(QIcon(icon_path))
    win = RGMWalletWindow()
    win.show()
    sys.exit(app.exec_())

if __name__ == '__main__':
    main()
