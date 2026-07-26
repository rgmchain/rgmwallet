"""
RGM Wallet — core/wallet.py
Wallet: keys, addresses, balance, UTXO management
"""

import asyncio
import json
import os
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .crypto import (
    generate_mnemonic, mnemonic_to_seed, validate_mnemonic,
    HDKey, privkey_to_pubkey, pubkey_to_p2pkh_address,
    pubkey_to_p2wpkh_address, address_to_script,
    encrypt_data, decrypt_data, NETWORK, RGM_MAINNET,
    CURRENT_WALLET_VERSION,
    generate_pq_keypair, pubkey_to_pq_address, sign_pq, is_pq_available
)
from .network import NetworkManager, script_to_scripthash

# ─────────────────────────────────────────────
#  Data classes
# ─────────────────────────────────────────────
@dataclass
class AddressInfo:
    address:     str
    script:      bytes
    scripthash:  str
    privkey:     bytes
    pubkey:      bytes
    path:        str          # BIP32 derivation path
    addr_type:   str          # 'p2pkh' or 'p2wpkh'
    is_change:   bool = False
    index:       int  = 0

@dataclass
class UTXO:
    txid:    str
    vout:    int
    value:   int          # in satoshis
    address: str
    script:  bytes
    height:  int = 0
    confirmations: int = 0
    is_coinbase: bool = False

@dataclass
class TxRecord:
    txid:      str
    height:    int
    timestamp: int
    value:     int        # positive = received, negative = sent (in satoshis)
    fee:       int = 0
    confirmed: bool = False


# ─────────────────────────────────────────────
#  Wallet
# ─────────────────────────────────────────────
class RGMWallet:
    GAP_LIMIT         = 20   # BIP44 gap limit
    COIN              = 100_000_000  # 1 RGM = 100M satoshis
    COINBASE_MATURITY = 30   # blocks before coinbase can be spent (mainnet/testnet)

    def __init__(self, network: dict = None):
        self.network  = network or RGM_MAINNET
        self._hd_root: Optional[HDKey]  = None
        self._mnemonic: Optional[str]   = None

        # Address maps
        self._addresses:  Dict[str, AddressInfo] = {}   # address → AddressInfo
        self._scripthash_to_addr: Dict[str, str] = {}   # scripthash → address

        # Balance & UTXOs
        self._utxos:   List[UTXO]     = []
        self._history: List[TxRecord] = []
        self._balances: Dict[str, dict] = {}  # scripthash → {confirmed, unconfirmed}

        # Indices
        self._receive_index = 0
        self._change_index  = 0

        # Network
        self.net_manager: Optional[NetworkManager] = None
        self._subscribed_scripthashes = set()
        self._state_lock = None   # asyncio.Lock, создаётся лениво в event loop
        self._coinbase_cache: Dict[str, bool] = {}  # txid → is_coinbase

        # Callbacks for GUI
        self.on_balance_updated: Optional[callable] = None
        self.on_new_tx:          Optional[callable] = None
        self.on_sync_status:     Optional[callable] = None

    # ── Creation & Loading ───────────────────
    @classmethod
    def create_new(cls, network: dict = None) -> Tuple['RGMWallet', str]:
        """Create new wallet, returns (wallet, mnemonic)"""
        wallet = cls(network)
        mnemonic = generate_mnemonic(128)  # 12 words
        wallet._init_from_mnemonic(mnemonic)
        return wallet, mnemonic

    @classmethod
    def from_mnemonic(cls, mnemonic: str, network: dict = None) -> 'RGMWallet':
        """Restore wallet from mnemonic"""
        if not validate_mnemonic(mnemonic):
            raise ValueError('Invalid mnemonic')
        wallet = cls(network)
        wallet._init_from_mnemonic(mnemonic)
        return wallet

    def _init_from_mnemonic(self, mnemonic: str):
        self._mnemonic = mnemonic
        seed = mnemonic_to_seed(mnemonic)
        self._hd_root = HDKey.from_seed(seed)
        # Pre-generate initial addresses
        self._generate_addresses(count=10, change=False)
        self._generate_addresses(count=3, change=True)

    def _generate_addresses(self, count: int = 1, change: bool = False):
        """Generate next N addresses (legacy P2PKH)"""
        coin    = self.network['bip44_coin']
        chain   = 1 if change else 0
        start   = self._change_index if change else self._receive_index

        for i in range(start, start + count):
            path  = f"m/44'/{coin}'/0'/{chain}/{i}"
            child = self._hd_root.derive(path)
            addr  = pubkey_to_p2pkh_address(child.pubkey, self.network)
            script = address_to_script(addr, self.network)
            sh    = script_to_scripthash(script)

            info = AddressInfo(
                address    = addr,
                script     = script,
                scripthash = sh,
                privkey    = child.privkey,
                pubkey     = child.pubkey,
                path       = path,
                addr_type  = 'p2pkh',
                is_change  = change,
                index      = i,
            )
            self._addresses[addr] = info
            self._scripthash_to_addr[sh] = addr

        if change:
            self._change_index = start + count
        else:
            self._receive_index = start + count

    def _generate_segwit_addresses(self, count: int = 1, change: bool = False):
        """Generate SegWit P2WPKH addresses (rgm1q...) — for use after block 50000"""
        coin  = self.network['bip44_coin']
        chain = 1 if change else 0
        start = self._change_index if change else self._receive_index

        for i in range(start, start + count):
            path  = f"m/84'/{coin}'/0'/{chain}/{i}"
            child = self._hd_root.derive(path)
            addr  = pubkey_to_p2wpkh_address(child.pubkey, self.network)
            script = address_to_script(addr, self.network)
            sh    = script_to_scripthash(script)

            info = AddressInfo(
                address    = addr,
                script     = script,
                scripthash = sh,
                privkey    = child.privkey,
                pubkey     = child.pubkey,
                path       = path,
                addr_type  = 'p2wpkh',
                is_change  = change,
                index      = i,
            )
            self._addresses[addr] = info
            self._scripthash_to_addr[sh] = addr

        if change:
            self._change_index = start + count
        else:
            self._receive_index = start + count

    def _generate_pq_addresses(self, count: int = 1, change: bool = False):
        """Generate Post-Quantum ML-DSA-44 addresses (rgm1z...).

        PQ keys are NOT derived from the HD seed — ML-DSA-44 uses its own
        internal key generation (liboqs). Each PQ key pair is independent
        and stored directly in the wallet file alongside the mnemonic.
        This is the same model used by the C++ node wallet.
        """
        if not is_pq_available():
            raise ImportError(
                "liboqs-python is not installed.\n"
                "Run: pip install liboqs-python")

        for _ in range(count):
            privkey, pubkey = generate_pq_keypair()
            addr   = pubkey_to_pq_address(pubkey, self.network)
            script = address_to_script(addr, self.network)
            sh     = script_to_scripthash(script)

            info = AddressInfo(
                address   = addr,
                script    = script,
                scripthash = sh,
                privkey   = privkey,
                pubkey    = pubkey,
                path      = 'pq/independent',   # not HD-derived
                addr_type = 'p2pq',
                is_change = change,
                index     = 0,
            )
            self._addresses[addr] = info
            self._scripthash_to_addr[sh] = addr
    def get_receive_address(self) -> str:
        """Get current unused receive address"""
        for addr, info in self._addresses.items():
            if not info.is_change:
                sh = info.scripthash
                bal = self._balances.get(sh, {})
                hist = self._get_history_for_sh(sh)
                if not hist and bal.get('confirmed', 0) == 0 and bal.get('unconfirmed', 0) == 0:
                    return addr
        # All used — generate more
        self._generate_addresses(count=5, change=False)
        return self.get_receive_address()

    def get_change_address(self, addr_type: str = 'p2pkh') -> str:
        """Get unused change address of the given type.

        ВАЖНО: сдача возвращается на тот же тип, с которого тратим.
        Иначе трата с PQ-адреса перекладывала бы остаток на квантово
        уязвимый legacy — теряя весь смысл постквантовой защиты.

        Выданный адрес помечается занятым до конца сессии: история
        в Fulcrum обновляется с задержкой, и без этой пометки две
        транзакции подряд могли получить один и тот же адрес сдачи
        (переиспользование адреса — плохо для приватности).
        """
        pending = getattr(self, '_pending_change', None)
        if pending is None:
            pending = self._pending_change = set()
        for addr, info in self._addresses.items():
            if info.is_change and info.addr_type == addr_type and addr not in pending:
                if not self._get_history_for_sh(info.scripthash):
                    pending.add(addr)
                    return addr
        # нет свободного — создаём новый нужного типа
        addr = self.new_address(addr_type, change=True)
        pending.add(addr)
        return addr

    def get_all_addresses(self) -> List[str]:
        return [a for a, i in self._addresses.items() if not i.is_change]

    def get_address_info(self, address: str) -> Optional[AddressInfo]:
        return self._addresses.get(address)

    def remove_address(self, address: str):
        """Полностью удалить адрес из кошелька (ключ включительно).
        ВНИМАНИЕ: вызывающий код обязан заранее убедиться, что адрес
        чистый (нулевой баланс, нет UTXO/истории) — иначе потеря монет,
        а для PQ ключ невосстановим. Метод сам по себе защиту не делает."""
        info = self._addresses.get(address)
        if not info:
            raise ValueError("Address not found in wallet")
        # Страховка на уровне данных: не удаляем при наличии UTXO
        if any(u.address == address for u in self._utxos):
            raise ValueError("Address has UTXOs — refusing to delete")
        sh = info.scripthash
        self._addresses.pop(address, None)
        self._scripthash_to_addr.pop(sh, None)
        self._balances.pop(sh, None)

    def is_mine(self, address: str) -> bool:
        return address in self._addresses

    def new_address(self, addr_type: str = 'p2pkh', change: bool = False) -> str:
        """Generate and return one new address of the requested type.

        addr_type: 'p2pkh'  → Legacy  R...
                   'p2wpkh' → SegWit  rgm1q...
                   'p2pq'   → PQ      rgm1z...
        """
        if addr_type == 'p2wpkh':
            # первый вызов создаёт рабочий набор: 5 адресов получения + 2 сдачи
            has_any = any(i.addr_type == 'p2wpkh' for i in self._addresses.values())
            if not has_any and not change:
                self._generate_segwit_addresses(count=5, change=False)
                self._generate_segwit_addresses(count=2, change=True)
                for a, i in reversed(list(self._addresses.items())):
                    if i.addr_type == 'p2wpkh' and not i.is_change:
                        return a
            self._generate_segwit_addresses(count=1, change=change)
            for addr, info in reversed(list(self._addresses.items())):
                if info.addr_type == 'p2wpkh' and info.is_change == change:
                    return addr
        elif addr_type == 'p2pq':
            has_any = any(i.addr_type == 'p2pq' for i in self._addresses.values())
            if not has_any and not change:
                self._generate_pq_addresses(count=5, change=False)
                self._generate_pq_addresses(count=2, change=True)
                for a, i in reversed(list(self._addresses.items())):
                    if i.addr_type == 'p2pq' and not i.is_change:
                        return a
            self._generate_pq_addresses(count=1, change=change)
            for addr, info in reversed(list(self._addresses.items())):
                if info.addr_type == 'p2pq' and info.is_change == change:
                    return addr
        else:
            self._generate_addresses(count=1, change=change)
            for addr, info in reversed(list(self._addresses.items())):
                if info.addr_type == 'p2pkh' and info.is_change == change:
                    return addr
        return self.get_receive_address()  # fallback

    def _get_history_for_sh(self, scripthash: str) -> list:
        return [tx for tx in self._history
                if hasattr(tx, 'scripthash') and tx.scripthash == scripthash]

    # ── Balance ──────────────────────────────
    @property
    def balance_confirmed(self) -> int:
        """Total confirmed balance in satoshis"""
        total = 0
        for sh, bal in self._balances.items():
            total += bal.get('confirmed', 0)
        return total

    @property
    def balance_unconfirmed(self) -> int:
        """Total unconfirmed balance in satoshis"""
        total = 0
        for sh, bal in self._balances.items():
            total += bal.get('unconfirmed', 0)
        return total

    @property
    def balance_total(self) -> int:
        return self.balance_confirmed + self.balance_unconfirmed

    def balance_immature(self, current_height: int) -> int:
        """Sum of coinbase UTXOs not yet mature (< COINBASE_MATURITY confirmations)"""
        total = 0
        for utxo in self._utxos:
            if utxo.is_coinbase and utxo.height > 0:
                confs = current_height - utxo.height + 1
                if confs < self.COINBASE_MATURITY:
                    total += utxo.value
        return total

    def balance_spendable(self, current_height: int) -> int:
        """Confirmed balance excluding immature coinbase UTXOs"""
        return self.balance_confirmed - self.balance_immature(current_height)

    def immature_utxos(self, current_height: int) -> list:
        """List of (utxo, confirmations) for immature coinbase UTXOs"""
        result = []
        for utxo in self._utxos:
            if utxo.is_coinbase and utxo.height > 0:
                confs = current_height - utxo.height + 1
                if confs < self.COINBASE_MATURITY:
                    result.append((utxo, confs))
        return result

    def format_amount(self, satoshis: int) -> str:
        return f"{satoshis / self.COIN:.8f} RGM"

    # ── UTXOs ────────────────────────────────
    @property
    def utxos(self) -> List[UTXO]:
        return self._utxos

    # Порядок трат в авто-режиме: от дешёвых входов к дорогим.
    # PQ-вход стоит ~3700 байт против 148 у legacy — комиссия в 17 раз выше,
    # поэтому квантово-стойкие монеты тратим последними.
    _TYPE_COST_ORDER = {'p2pkh': 0, 'p2wpkh': 1, 'p2pq': 2}

    def utxo_type(self, utxo: UTXO) -> str:
        """Тип UTXO по его scriptPubKey."""
        spk = utxo.script
        if spk[:2] == b'\x00\x14':
            return 'p2wpkh'
        if spk[:2] == b'\x52\x14':
            return 'p2pq'
        return 'p2pkh'

    def balance_by_type(self, current_height: int = 0) -> Dict[str, int]:
        """Доступный (зрелый, подтверждённый) баланс по каждому типу адреса."""
        out = {'p2pkh': 0, 'p2wpkh': 0, 'p2pq': 0}
        for u in self._utxos:
            if u.height <= 0:
                continue
            if u.is_coinbase and current_height > 0:
                if current_height - u.height + 1 < self.COINBASE_MATURITY:
                    continue
            out[self.utxo_type(u)] += u.value
        return out

    def get_utxos_for_amount(self, amount: int, fee: int = 0,
                             current_height: int = 0,
                             coin_type: str = None) -> List[UTXO]:
        """Select UTXOs to cover amount + fee.
        Excludes immature coinbase UTXOs (< COINBASE_MATURITY confirmations).

        coin_type: None → авто (сначала legacy, потом segwit, потом PQ —
                          от дешёвой комиссии к дорогой);
                   'p2pkh'/'p2wpkh'/'p2pq' → тратить ТОЛЬКО этот тип.
        """
        target = amount + fee
        selected = []
        total = 0

        candidates = []
        for utxo in self._utxos:
            if utxo.height <= 0:
                continue  # unconfirmed
            if utxo.is_coinbase and current_height > 0:
                confs = current_height - utxo.height + 1
                if confs < self.COINBASE_MATURITY:
                    continue  # immature coinbase — skip
            t = self.utxo_type(utxo)
            if coin_type and t != coin_type:
                continue  # пользователь выбрал конкретный тип
            candidates.append((self._TYPE_COST_ORDER[t], -utxo.value, utxo))

        # сначала дешёвый тип, внутри типа — крупные выходы
        candidates.sort(key=lambda x: (x[0], x[1]))
        for _, _, utxo in candidates:
            selected.append(utxo)
            total += utxo.value
            if total >= target:
                break
        return selected if total >= target else []

    # ── Sync ─────────────────────────────────
    def _lock(self):
        if self._state_lock is None:
            self._state_lock = asyncio.Lock()
        return self._state_lock

    def _dedup_utxos(self):
        seen, unique = set(), []
        for u in self._utxos:
            key = (u.txid, u.vout)
            if key not in seen:
                seen.add(key)
                unique.append(u)
        self._utxos = unique


    async def _is_coinbase(self, net_manager: NetworkManager,
                           txid: str, height: int) -> bool:
        """Верно определяет coinbase, делая сетевой запрос ТОЛЬКО когда это
        имеет значение. UTXO глубже COINBASE_MATURITY блоков зрелый в любом
        случае — независимо от происхождения — и в проверке не нуждается.
        Поэтому время синка не растёт с размером кошелька."""
        tip = getattr(net_manager, 'height', 0) or 0
        if height > 0 and tip > 0:
            confs = tip - height + 1
            if confs >= self.COINBASE_MATURITY:
                return False  # зрелый — происхождение не важно
        if txid in self._coinbase_cache:
            return self._coinbase_cache[txid]
        is_cb = False
        try:
            tx = await net_manager.get_transaction(txid, verbose=True)
            if tx and tx.get('vin') and 'coinbase' in tx['vin'][0]:
                is_cb = True
        except Exception:
            return False  # не кэшируем неудачу — перепроверим в след. синк
        self._coinbase_cache[txid] = is_cb
        return is_cb

    async def _sync_scripthash(self, net_manager: NetworkManager, sh: str) -> bool:
        """Sync one scripthash. Returns True if address has history (used)."""
        # Get balance
        bal = await net_manager.get_balance(sh)
        self._balances[sh] = bal

        # Get UTXOs
        utxos = await net_manager.get_utxos(sh)
        addr  = self._scripthash_to_addr.get(sh, '')

        # Update UTXOs for this address
        self._utxos = [u for u in self._utxos if u.address != addr]
        for u in utxos:
            info  = self._addresses.get(addr)
            is_cb = await self._is_coinbase(net_manager, u['tx_hash'],
                                            u.get('height', 0))
            self._utxos.append(UTXO(
                txid        = u['tx_hash'],
                vout        = u['tx_pos'],
                value       = u['value'],
                address     = addr,
                script      = info.script if info else b'',
                height      = u.get('height', 0),
                is_coinbase = is_cb,
            ))

        # Get history
        hist = await net_manager.get_history(sh)

        # Subscribe to updates — ALWAYS: подписка живёт в рамках соединения,
        # после реконнекта её нужно оформлять заново (сервер дедуплицирует сам)
        await net_manager.subscribe_scripthash(sh)
        self._subscribed_scripthashes.add(sh)

        return bool(hist)

    async def sync(self, net_manager: NetworkManager):
        """Sync wallet with Fulcrum — fetch balances and UTXOs"""
        self.net_manager = net_manager
        net_manager.on_tx_update = self._on_tx_update

        if self.on_sync_status:
            self.on_sync_status('Syncing...')

        all_scripthashes = list(self._scripthash_to_addr.keys())
        any_used = False
        failed   = []

        async with self._lock():
          # Параллельный опрос: Electrum-протокол конвейерный (ответы
          # маршрутизируются по id), поэтому адреса опрашиваем пачками.
          # 325 адресов × 4 запроса последовательно = ~25 сек; параллельно — ~2.
          sem = asyncio.Semaphore(12)

          async def _sync_one(sh):
              async with sem:
                  try:
                      used = await self._sync_scripthash(net_manager, sh)
                      return sh, used, None
                  except Exception as e:
                      return sh, False, e

          results = await asyncio.gather(
              *(_sync_one(sh) for sh in all_scripthashes))
          for sh, used, err in results:
              if err is not None:
                  failed.append(sh)
              elif used:
                  any_used = True

          # Повторная попытка для упавших адресов (гонка сразу после connect,
          # разовый таймаут и т.п.) — одна, с паузой, последовательно
          if failed:
            await asyncio.sleep(2)
            still_failed = []
            for sh in failed:
                try:
                    if await self._sync_scripthash(net_manager, sh):
                        any_used = True
                except Exception:
                    still_failed.append(sh)
            failed = still_failed

          self._dedup_utxos()

        # Gap limit: if any address used, generate more

        if self.on_balance_updated:
            self.on_balance_updated()

        if self.on_sync_status:
            if failed:
                self.on_sync_status(
                    f'Synced with errors: {len(failed)} address(es) failed — retrying on next block')
            else:
                self.on_sync_status('Synced')

    async def _on_tx_update(self, scripthash: str, status: str):
        """Called when address status changes (new tx)"""
        if scripthash not in self._scripthash_to_addr:
            return
        async with self._lock():
            await self._on_tx_update_inner(scripthash, status)

    async def _on_tx_update_inner(self, scripthash: str, status: str):
        try:
            bal = await self.net_manager.get_balance(scripthash)
            self._balances[scripthash] = bal

            utxos = await self.net_manager.get_utxos(scripthash)
            addr  = self._scripthash_to_addr[scripthash]
            self._utxos = [u for u in self._utxos if u.address != addr]
            info = self._addresses.get(addr)
            for u in utxos:
                is_cb = await self._is_coinbase(self.net_manager, u['tx_hash'],
                                                u.get('height', 0))
                self._utxos.append(UTXO(
                    txid        = u['tx_hash'],
                    vout        = u['tx_pos'],
                    value       = u['value'],
                    address     = addr,
                    script      = info.script if info else b'',
                    height      = u.get('height', 0),
                    is_coinbase = is_cb,
                ))

            if self.on_balance_updated:
                self.on_balance_updated()
            if self.on_new_tx:
                self.on_new_tx(scripthash)
        except Exception:
            pass

    # ── Save & Load ──────────────────────────
    # File header: b'RGMWallet' (9 bytes) + 1 byte = scrypt KDF version
    # (see crypto.SCRYPT_PARAMS). This is independent of the JSON
    # 'version' field below, which describes the wallet data schema.
    MAGIC = b'RGMWallet'

    def save(self, filepath: str, password: str):
        """Save encrypted wallet to file (always using the current,
        strongest scrypt parameters)."""
        # Все адреса теперь сохраняются ЯВНЫМ списком (legacy тоже) — иначе
        # удаление legacy-адреса не переживало перезапуск: load() регенерил
        # весь диапазон 0..receive_index и воскрешал удалённый адрес.
        # SegWit — восстановим по индексу деривации (ключи выводятся из seed);
        # PQ — ключи независимы от seed (liboqs), сохраняем ЦЕЛИКОМ, иначе
        # монеты на PQ-адресах теряются навсегда после закрытия кошелька.
        legacy_addrs = []
        segwit_addrs = []
        pq_addrs     = []
        for addr, info in self._addresses.items():
            if info.addr_type == 'p2pkh':
                legacy_addrs.append({
                    'index':     info.index,
                    'is_change': info.is_change,
                })
            elif info.addr_type == 'p2wpkh':
                segwit_addrs.append({
                    'index':     info.index,
                    'is_change': info.is_change,
                })
            elif info.addr_type == 'p2pq':
                pq_addrs.append({
                    'privkey':   info.privkey.hex(),
                    'pubkey':    info.pubkey.hex(),
                    'is_change': info.is_change,
                })

        data = {
            'version':  3,   # schema bump: legacy_addrs added (explicit list)
            'mnemonic': self._mnemonic,
            'network':  self.network['name'],
            'receive_index': self._receive_index,
            'change_index':  self._change_index,
            'legacy_addrs':  legacy_addrs,
            'segwit_addrs':  segwit_addrs,
            'pq_addrs':      pq_addrs,
        }
        plaintext = json.dumps(data).encode()
        encrypted = encrypt_data(plaintext, password, version=CURRENT_WALLET_VERSION)

        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        with open(filepath, 'wb') as f:
            # Magic header: 'RGMWallet' + KDF version byte
            f.write(self.MAGIC + bytes([CURRENT_WALLET_VERSION]))
            f.write(encrypted)

    @classmethod
    def load(cls, filepath: str, password: str, network: dict = None) -> 'RGMWallet':
        """Load wallet from encrypted file. Files saved with an older,
        weaker scrypt setting (KDF version 1) are still readable —
        they're simply re-saved with the stronger parameters next time
        save() is called."""
        with open(filepath, 'rb') as f:
            header = f.read(10)
            if len(header) != 10 or header[:9] != cls.MAGIC:
                raise ValueError('Not a valid RGM wallet file')
            kdf_version = header[9]
            encrypted = f.read()

        try:
            plaintext = decrypt_data(encrypted, password, version=kdf_version)
        except Exception:
            raise ValueError('Wrong password')

        data = json.loads(plaintext.decode())
        wallet = cls.from_mnemonic(data['mnemonic'], network)

        saved_r = int(data.get('receive_index', wallet._receive_index))
        saved_c = int(data.get('change_index',  wallet._change_index))

        if 'legacy_addrs' in data:
            # Новый формат (schema v3): legacy хранятся ЯВНЫМ списком, как
            # SegWit/PQ, поэтому удаления сохраняются между запусками.
            # from_mnemonic() уже создал стартовый набор legacy-адресов —
            # сносим его и восстанавливаем РОВНО то, что было сохранено.
            for a, i in list(wallet._addresses.items()):
                if i.addr_type == 'p2pkh':
                    wallet._scripthash_to_addr.pop(i.scripthash, None)
                    wallet._addresses.pop(a, None)
            # High-water метки берём из файла: новые адреса продолжатся с
            # правильного индекса и не коллидируют с восстановленными.
            wallet._receive_index = saved_r
            wallet._change_index  = saved_c
            for entry in data['legacy_addrs']:
                wallet._restore_legacy_address(
                    int(entry['index']), bool(entry['is_change']))
        else:
            # Старый формат (schema v2) без явного списка legacy —
            # прежнее поведение: догенерируем адреса ОТ текущего фактического
            # индекса ДО сохранённого. Индексы НЕ перезаписываем заранее:
            # _generate_addresses стартует от текущего индекса и сам его
            # продвигает. (В таких файлах удаления legacy по-прежнему не
            # сохранятся — до первого save() в новом формате.)
            wallet._generate_addresses(
                count=max(0, saved_r - wallet._receive_index), change=False)
            wallet._generate_addresses(
                count=max(0, saved_c - wallet._change_index),  change=True)

        # SegWit-адреса восстанавливаем по сохранённым индексам деривации
        # (ключи HD, выводятся из mnemonic — храним только индекс+ветку).
        for entry in data.get('segwit_addrs', []):
            wallet._restore_segwit_address(
                int(entry['index']), bool(entry['is_change']))

        # PQ-адреса восстанавливаем из сохранённых ключей (из seed невыводимы).
        for entry in data.get('pq_addrs', []):
            wallet._restore_pq_address(
                bytes.fromhex(entry['privkey']),
                bytes.fromhex(entry['pubkey']),
                bool(entry['is_change']))
        return wallet

    def _restore_legacy_address(self, index: int, change: bool):
        """Восстановить один legacy P2PKH-адрес по индексу деривации.
        (Ключи HD — выводятся из mnemonic, храним только индекс+ветку.)"""
        coin  = self.network['bip44_coin']
        chain = 1 if change else 0
        path  = f"m/44'/{coin}'/0'/{chain}/{index}"
        child = self._hd_root.derive(path)
        addr  = pubkey_to_p2pkh_address(child.pubkey, self.network)
        script = address_to_script(addr, self.network)
        sh    = script_to_scripthash(script)
        if addr in self._addresses:
            return
        self._addresses[addr] = AddressInfo(
            address=addr, script=script, scripthash=sh,
            privkey=child.privkey, pubkey=child.pubkey,
            path=path, addr_type='p2pkh', is_change=change, index=index)
        self._scripthash_to_addr[sh] = addr

    def _restore_segwit_address(self, index: int, change: bool):
        """Восстановить один SegWit-адрес по индексу деривации."""
        coin  = self.network['bip44_coin']
        chain = 1 if change else 0
        path  = f"m/84'/{coin}'/0'/{chain}/{index}"
        child = self._hd_root.derive(path)
        addr  = pubkey_to_p2wpkh_address(child.pubkey, self.network)
        script = address_to_script(addr, self.network)
        sh    = script_to_scripthash(script)
        if addr in self._addresses:
            return
        self._addresses[addr] = AddressInfo(
            address=addr, script=script, scripthash=sh,
            privkey=child.privkey, pubkey=child.pubkey,
            path=path, addr_type='p2wpkh', is_change=change, index=index)
        self._scripthash_to_addr[sh] = addr

    def _restore_pq_address(self, privkey: bytes, pubkey: bytes, change: bool):
        """Восстановить один PQ-адрес из сохранённой пары ключей."""
        addr   = pubkey_to_pq_address(pubkey, self.network)
        script = address_to_script(addr, self.network)
        sh     = script_to_scripthash(script)
        if addr in self._addresses:
            return
        self._addresses[addr] = AddressInfo(
            address=addr, script=script, scripthash=sh,
            privkey=privkey, pubkey=pubkey,
            path='pq/independent', addr_type='p2pq', is_change=change, index=0)
        self._scripthash_to_addr[sh] = addr


# ─────────────────────────────────────────────
#  Quick test
# ─────────────────────────────────────────────
if __name__ == '__main__':
    import tempfile

    print("=== RGM Wallet Test ===")

    # Create wallet
    wallet, mnemonic = RGMWallet.create_new()
    print(f"Mnemonic: {mnemonic}")
    print(f"Receive addr: {wallet.get_receive_address()}")
    print(f"Change addr:  {wallet.get_change_address()}")
    print(f"All addresses ({len(wallet.get_all_addresses())}):")
    for addr in wallet.get_all_addresses()[:3]:
        print(f"  {addr}")

    # Test save/load
    with tempfile.NamedTemporaryFile(suffix='.rgmw', delete=False) as f:
        path = f.name

    wallet.save(path, 'testpassword')
    print(f"\nSaved to {path}")

    wallet2 = RGMWallet.load(path, 'testpassword')
    print(f"Loaded receive addr: {wallet2.get_receive_address()}")
    print(f"Same address: {wallet.get_receive_address() == wallet2.get_receive_address()}")

    # Test wrong password
    try:
        RGMWallet.load(path, 'wrongpassword')
        print("ERROR: should have failed!")
    except ValueError as e:
        print(f"Wrong password rejected: OK ({e})")

    # Test legacy deletion persists across reload
    w3, _ = RGMWallet.create_new()
    victim = w3.new_address('p2pkh')          # создаём лишний legacy-адрес
    before = len(w3.get_all_addresses())
    w3.remove_address(victim)                 # удаляем
    with tempfile.NamedTemporaryFile(suffix='.rgmw', delete=False) as f:
        p3 = f.name
    w3.save(p3, 'testpassword')
    w4 = RGMWallet.load(p3, 'testpassword')
    assert victim not in w4._addresses, "Удалённый legacy-адрес воскрес после перезагрузки!"
    print(f"Legacy deletion persists: OK (was {before}, victim stays deleted)")
    os.unlink(p3)

    os.unlink(path)
    print("\nAll wallet tests passed!")