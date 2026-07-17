"""
RGM Wallet — core/transaction.py
Transaction building, signing and broadcasting
"""

import struct
import hashlib
from typing import List, Optional, Tuple

from .crypto import (
    dsha256, sign_transaction, address_to_script,
    hash160, sign_pq,
    NETWORK, RGM_MAINNET
)
from .wallet import UTXO

# ─────────────────────────────────────────────
#  Constants
# ─────────────────────────────────────────────
SIGHASH_ALL = 0x01
COIN        = 100_000_000  # satoshis per RGM

# Порог пыли сети (Dogecoin-семейство): выходы меньше 0.01 RGM
# нода отвергает с ошибкой "64: dust". НЕ биткоиновские 546 сат!
DUST_THRESHOLD = 1_000_000  # 0.01 RGM

# Typical tx sizes for fee estimation
# Вход оцениваем с запасом: DER-подпись бывает 71–73 байта, а наша ставка 1×
# равна relayfee сети впритык — недооценка размера даже на байт уронит
# фактическую ставку ниже порога ретрансляции. Переплата ~0.000002 RGM/вход.
P2PKH_INPUT_SIZE  = 150  # bytes (реальный: 147–149)
P2PKH_OUTPUT_SIZE = 34   # bytes
TX_OVERHEAD       = 12   # version + locktime + varints (с запасом)


# ─────────────────────────────────────────────
#  Varint encoding
# ─────────────────────────────────────────────
def varint(n: int) -> bytes:
    if n < 0xfd:
        return bytes([n])
    elif n <= 0xffff:
        return b'\xfd' + struct.pack('<H', n)
    elif n <= 0xffffffff:
        return b'\xfe' + struct.pack('<I', n)
    else:
        return b'\xff' + struct.pack('<Q', n)


# ─────────────────────────────────────────────
#  Transaction Input
# ─────────────────────────────────────────────
class TxInput:
    def __init__(self, txid: str, vout: int, script: bytes = b'',
                 sequence: int = 0xffffffff):
        self.txid     = txid
        self.vout     = vout
        self.script   = script    # scriptSig (empty before signing)
        self.sequence = sequence

        # For signing
        self.utxo: Optional[UTXO] = None

    def serialize(self) -> bytes:
        result  = bytes.fromhex(self.txid)[::-1]          # txid (LE)
        result += struct.pack('<I', self.vout)              # vout
        result += varint(len(self.script)) + self.script   # scriptSig
        result += struct.pack('<I', self.sequence)          # sequence
        return result

    def serialize_for_signing(self, subscript: bytes) -> bytes:
        """Serialize input with subscript for signing"""
        result  = bytes.fromhex(self.txid)[::-1]
        result += struct.pack('<I', self.vout)
        result += varint(len(subscript)) + subscript
        result += struct.pack('<I', self.sequence)
        return result


# ─────────────────────────────────────────────
#  Transaction Output
# ─────────────────────────────────────────────
class TxOutput:
    def __init__(self, value: int, script: bytes):
        self.value  = value   # satoshis
        self.script = script

    @classmethod
    def to_address(cls, value: int, address: str, network: dict = None) -> 'TxOutput':
        script = address_to_script(address, network or NETWORK)
        return cls(value, script)

    def serialize(self) -> bytes:
        result  = struct.pack('<q', self.value)
        result += varint(len(self.script)) + self.script
        return result


# ─────────────────────────────────────────────
#  Transaction
# ─────────────────────────────────────────────
class Transaction:
    def __init__(self, version: int = 1, locktime: int = 0):
        self.version  = version
        self.locktime = locktime
        self.inputs:  List[TxInput]  = []
        self.outputs: List[TxOutput] = []
        # witness-стек по каждому входу; пустой список = legacy-вход без witness.
        # Заполняется при подписи SegWit/PQ входов.
        self.witnesses: List[List[bytes]] = []
        # суммы входов (нужны для BIP143 sighash), выставляются при подписи
        self._input_amounts: List[int] = []

    def add_input(self, txin: TxInput):
        self.inputs.append(txin)
        self.witnesses.append([])      # по умолчанию — без witness (legacy)
        self._input_amounts.append(0)

    def add_output(self, txout: TxOutput):
        self.outputs.append(txout)

    def _has_witness(self) -> bool:
        return any(w for w in self.witnesses)

    def serialize(self, force_witness: bool = None) -> bytes:
        """Сериализация транзакции.
        force_witness=None → авто (witness-формат, если есть witness-входы);
        force_witness=False → legacy-формат (для расчёта txid)."""
        use_witness = self._has_witness() if force_witness is None else force_witness

        result  = struct.pack('<I', self.version)
        if use_witness:
            result += b'\x00\x01'          # SegWit marker + flag
        result += varint(len(self.inputs))
        for txin in self.inputs:
            result += txin.serialize()
        result += varint(len(self.outputs))
        for txout in self.outputs:
            result += txout.serialize()
        if use_witness:
            # witness-стек по каждому входу
            for i in range(len(self.inputs)):
                stack = self.witnesses[i] if i < len(self.witnesses) else []
                result += varint(len(stack))
                for item in stack:
                    result += varint(len(item)) + item
        result += struct.pack('<I', self.locktime)
        return result

    def txid(self) -> str:
        # txid считается ВСЕГДА по legacy-сериализации (без witness) — BIP141
        return dsha256(self.serialize(force_witness=False))[::-1].hex()

    def wtxid(self) -> str:
        return dsha256(self.serialize(force_witness=True))[::-1].hex()

    def hex(self) -> str:
        return self.serialize().hex()

    # ── BIP143 (SegWit v0 и PQ v2 используют одинаковый sighash) ──
    def _hash_prevouts(self) -> bytes:
        data = b''.join(bytes.fromhex(i.txid)[::-1] + struct.pack('<I', i.vout)
                        for i in self.inputs)
        return dsha256(data)

    def _hash_sequence(self) -> bytes:
        data = b''.join(struct.pack('<I', i.sequence) for i in self.inputs)
        return dsha256(data)

    def _hash_outputs(self) -> bytes:
        data = b''.join(o.serialize() for o in self.outputs)
        return dsha256(data)

    def _sighash_bip143(self, input_idx: int, script_code: bytes,
                        amount: int) -> bytes:
        """BIP143 sighash — точная копия SignatureHash(SIGVERSION_WITNESS_V0)
        из ноды (interpreter.cpp). Один и тот же для SegWit v0 и PQ v2."""
        txin = self.inputs[input_idx]
        preimage  = struct.pack('<I', self.version)
        preimage += self._hash_prevouts()
        preimage += self._hash_sequence()
        preimage += bytes.fromhex(txin.txid)[::-1] + struct.pack('<I', txin.vout)
        preimage += varint(len(script_code)) + script_code
        preimage += struct.pack('<q', amount)
        preimage += struct.pack('<I', txin.sequence)
        preimage += self._hash_outputs()
        preimage += struct.pack('<I', self.locktime)
        preimage += struct.pack('<I', SIGHASH_ALL)
        return dsha256(preimage)

    def _sighash_legacy(self, input_idx: int, subscript: bytes) -> bytes:
        """Compute sighash for legacy P2PKH input"""
        # Serialize with subscript for this input
        result = struct.pack('<I', self.version)
        result += varint(len(self.inputs))
        for i, txin in enumerate(self.inputs):
            if i == input_idx:
                result += txin.serialize_for_signing(subscript)
            else:
                result += txin.serialize_for_signing(b'')
        result += varint(len(self.outputs))
        for txout in self.outputs:
            result += txout.serialize()
        result += struct.pack('<I', self.locktime)
        result += struct.pack('<I', SIGHASH_ALL)
        return dsha256(result)

    def sign_input_p2pkh(self, input_idx: int, privkey: bytes,
                         pubkey: bytes, utxo_script: bytes):
        """Sign a P2PKH input"""
        sighash = self._sighash_legacy(input_idx, utxo_script)
        sig     = sign_transaction(sighash, privkey)

        # Build scriptSig: <sig> <pubkey>
        script_sig  = varint(len(sig)) + sig
        script_sig += varint(len(pubkey)) + pubkey

        self.inputs[input_idx].script = script_sig

    def sign_input_p2wpkh(self, input_idx: int, privkey: bytes,
                          pubkey: bytes, amount: int):
        """Sign a native SegWit P2WPKH input (BIP143).
        scriptSig остаётся пустым, подпись уходит в witness."""
        # scriptCode для P2WPKH = стандартный P2PKH-скрипт от hash160(pubkey)
        h160 = hash160(pubkey)
        script_code = bytes([0x76, 0xa9, 0x14]) + h160 + bytes([0x88, 0xac])
        sighash = self._sighash_bip143(input_idx, script_code, amount)
        sig = sign_transaction(sighash, privkey)      # ECDSA (DER + hashtype)
        # witness: [<sig>, <pubkey>]. sign_transaction УЖЕ приклеивает
        # SIGHASH_ALL — второй байт даёт "Non-canonical DER signature".
        self.inputs[input_idx].script = b''           # scriptSig пустой
        self.witnesses[input_idx] = [sig, pubkey]
        self._input_amounts[input_idx] = amount

    def sign_input_pq(self, input_idx: int, pq_privkey: bytes,
                      pq_pubkey: bytes, amount: int):
        """Sign a Post-Quantum witness-v2 input (ML-DSA-44).
        Тот же BIP143 sighash, что у SegWit — подтверждено кодом ноды
        (checker.GetSigHash() → SIGVERSION_WITNESS_V0)."""
        h160 = hash160(pq_pubkey)
        # Самопроверка: HASH160(pubkey) обязан совпасть с witness-программой
        spk = self.inputs[input_idx].utxo.script
        if len(spk) == 22 and spk[:2] == b'\x52\x14':
            expected = spk[2:]
            if h160 != expected:
                raise ValueError(
                    f"PQ pubkey не соответствует адресу входа #{input_idx}: "
                    f"HASH160(pubkey)={h160.hex()} но программа выхода={expected.hex()}.")
        # КРИТИЧНО: нода считает PQ-sighash с ПУСТЫМ scriptCode
        # (interpreter.cpp: GetSigHash() → CScript scriptCode; пустой).
        # Не P2PKH-форма, как у SegWit! Иначе pqpub.Verify не сойдётся.
        script_code = b''
        sighash = self._sighash_bip143(input_idx, script_code, amount)
        sig = sign_pq(sighash, pq_privkey)            # ML-DSA-44, 2420 байт
        # witness: [<pq_sig>, <pq_pubkey>] — БЕЗ hashtype-байта (нода не ждёт)
        self.inputs[input_idx].script = b''
        self.witnesses[input_idx] = [sig, pq_pubkey]
        self._input_amounts[input_idx] = amount

    def estimate_size(self) -> int:
        """Estimate transaction size in bytes"""
        n_in  = len(self.inputs)
        n_out = len(self.outputs)
        return TX_OVERHEAD + n_in * P2PKH_INPUT_SIZE + n_out * P2PKH_OUTPUT_SIZE


# ─────────────────────────────────────────────
#  Transaction Builder
# ─────────────────────────────────────────────
class TxBuilder:
    # Базовая ставка = minrelaytxfee сети (0.001 RGM/КБ, наследие Dogecoin 1.14).
    # Ниже этого порога другие ноды НЕ ретранслируют транзакцию: она попадёт
    # в блок только через мемпул нашего узла, а до остальных дойдёт лишь
    # с блоком. 1× = гарантированная мгновенная ретрансляция по всей сети.
    FEE_RATE = 100_000  # sat/kB

    def __init__(self, network: dict = None):
        self.network = network or RGM_MAINNET

    def estimate_fee(self, n_inputs: int, n_outputs: int,
                     fee_rate: int = None) -> int:
        """Estimate fee in satoshis"""
        if fee_rate is None:
            fee_rate = self.FEE_RATE
        size = TX_OVERHEAD + n_inputs * P2PKH_INPUT_SIZE + n_outputs * P2PKH_OUTPUT_SIZE
        return max(1000, (size * fee_rate) // 1000)  # minimum 1000 sat

    def build(self, utxos: List[UTXO], to_address: str, amount: int,
              change_address: str, privkeys: dict,
              fee_rate: int = None) -> Transaction:
        """
        Build and sign a transaction
        utxos:          list of UTXOs to spend
        to_address:     recipient address
        amount:         amount in satoshis
        change_address: change address
        privkeys:       dict of address → (privkey, pubkey)
        fee_rate:       sat/kB (default: FEE_RATE)
        """
        if not utxos:
            raise ValueError('No UTXOs provided')

        if amount < DUST_THRESHOLD:
            raise ValueError(
                f'Amount too small: network minimum is '
                f'{DUST_THRESHOLD / COIN:.2f} RGM (dust limit)')

        # Estimate fee with 2 outputs (to + change)
        fee = self.estimate_fee(len(utxos), 2, fee_rate)

        total_in = sum(u.value for u in utxos)
        if total_in < amount + fee:
            raise ValueError(
                f'Insufficient funds: have {total_in} sat, need {amount + fee} sat '
                f'(amount={amount} + fee={fee})')

        change = total_in - amount - fee

        tx = Transaction()

        # Add inputs
        for utxo in utxos:
            txin = TxInput(utxo.txid, utxo.vout)
            txin.utxo = utxo
            tx.add_input(txin)

        # Add outputs
        tx.add_output(TxOutput.to_address(amount, to_address, self.network))
        if change >= DUST_THRESHOLD:
            tx.add_output(TxOutput.to_address(change, change_address, self.network))
        # change < DUST_THRESHOLD: сдача-пыль остаётся майнеру как комиссия —
        # дешевле, чем создавать выход, который сеть отвергнет (64: dust)

        # Sign inputs — метод подписи выбираем по типу scriptPubKey UTXO
        for i, txin in enumerate(tx.inputs):
            utxo = txin.utxo
            if utxo.address not in privkeys:
                raise ValueError(f'No private key for {utxo.address}')
            privkey, pubkey = privkeys[utxo.address]
            spk = utxo.script
            if spk[:2] == b'\x00\x14':            # P2WPKH (SegWit v0)
                tx.sign_input_p2wpkh(i, privkey, pubkey, utxo.value)
            elif spk[:2] == b'\x52\x14':          # OP_2 PUSH20 → PQ witness v2
                tx.sign_input_pq(i, privkey, pubkey, utxo.value)
            else:                                  # P2PKH (legacy)
                tx.sign_input_p2pkh(i, privkey, pubkey, utxo.script)

        return tx

    # Размер входа по типу (байт, для оценки комиссии).
    # PQ: 36 outpoint + 4 seq + witness(2420 sig + 1312 pub + varints)/4 ≈ 975 vbytes
    INPUT_VSIZE = {'p2pkh': 150, 'p2wpkh': 68, 'p2pq': 975}

    def estimate_fee_typed(self, utxos, n_outputs: int,
                           fee_rate: int = None) -> int:
        """Комиссия с учётом реального типа каждого входа."""
        if fee_rate is None:
            fee_rate = self.FEE_RATE
        size = TX_OVERHEAD + n_outputs * P2PKH_OUTPUT_SIZE
        for u in utxos:
            spk = u.script
            if spk[:2] == b'\x00\x14':
                size += self.INPUT_VSIZE['p2wpkh']
            elif spk[:2] == b'\x52\x14':
                size += self.INPUT_VSIZE['p2pq']
            else:
                size += self.INPUT_VSIZE['p2pkh']
        return max(1000, (size * fee_rate) // 1000)

    def build_from_wallet(self, wallet, to_address: str,
                          amount_rgm: float, fee_rate: int = None,
                          current_height: int = 0,
                          coin_type: str = None) -> Transaction:
        """
        High-level: build tx from wallet
        amount_rgm:     amount in RGM (float)
        current_height: высота цепи — ОБЯЗАТЕЛЬНА для фильтрации незрелых
                        coinbase (иначе нода отвергнет: premature-spend-of-coinbase)
        """
        amount_sat = int(round(amount_rgm * COIN))

        # Итеративный отбор: комиссия зависит от числа входов, а число
        # входов — от комиссии. Сходится за 2-3 прохода.
        fee = self.estimate_fee(1, 2, fee_rate)
        utxos = []
        for _ in range(6):
            utxos = wallet.get_utxos_for_amount(amount_sat, fee,
                                                current_height, coin_type)
            if not utxos:
                break
            new_fee = self.estimate_fee_typed(utxos, 2, fee_rate)
            if new_fee <= fee:
                fee = new_fee
                break
            fee = new_fee

        if not utxos:
            immature  = wallet.balance_immature(current_height) if current_height else 0
            spendable = wallet.balance_spendable(current_height) if current_height \
                        else wallet.balance_confirmed
            msg = (f'Insufficient spendable balance: need '
                   f'{(amount_sat + fee)/COIN:.8f} RGM (incl. fee), '
                   f'available now {spendable/COIN:.8f} RGM.')
            if immature > 0:
                msg += (f' {immature/COIN:.8f} RGM are freshly mined rewards '
                        f'still maturing — try again in a few blocks.')
            raise ValueError(msg)

        # Сдача — на тип ПЕРВОГО входа (все входы одного типа в режиме
        # coin_type; в авто-режиме первый вход самый дешёвый по типу)
        change_type = wallet.utxo_type(utxos[0])
        change_address = wallet.get_change_address(change_type)

        # Build privkeys map
        privkeys = {}
        for utxo in utxos:
            info = wallet.get_address_info(utxo.address)
            if info:
                privkeys[utxo.address] = (info.privkey, info.pubkey)

        return self.build(utxos, to_address, amount_sat,
                         change_address, privkeys, fee_rate)


# ─────────────────────────────────────────────
#  Quick test (no network needed)
# ─────────────────────────────────────────────
if __name__ == '__main__':
    from .crypto import generate_private_key, privkey_to_pubkey, pubkey_to_p2pkh_address

    print("=== RGM Transaction Test ===")

    # Generate test keys
    privkey1 = generate_private_key()
    pubkey1  = privkey_to_pubkey(privkey1)
    addr1    = pubkey_to_p2pkh_address(pubkey1)

    privkey2 = generate_private_key()
    pubkey2  = privkey_to_pubkey(privkey2)
    addr2    = pubkey_to_p2pkh_address(pubkey2)

    print(f"From: {addr1}")
    print(f"To:   {addr2}")

    # Create fake UTXO
    utxo = UTXO(
        txid    = 'a' * 64,
        vout    = 0,
        value   = 500_000_000,  # 5 RGM
        address = addr1,
        script  = address_to_script(addr1),
        height  = 100,
    )

    # Build tx
    builder = TxBuilder()
    privkeys = {addr1: (privkey1, pubkey1)}

    tx = builder.build(
        utxos          = [utxo],
        to_address     = addr2,
        amount         = 100_000_000,  # 1 RGM
        change_address = addr1,
        privkeys       = privkeys,
    )

    print(f"\nTx size: {len(tx.serialize())} bytes")
    print(f"Tx ID:   {tx.txid()}")
    print(f"Tx hex:  {tx.hex()[:80]}...")

    # Verify fee
    total_in  = utxo.value
    total_out = sum(o.value for o in tx.outputs)
    fee       = total_in - total_out
    print(f"Fee:     {fee} sat ({fee/COIN:.8f} RGM)")
    print(f"Outputs: {len(tx.outputs)}")
    for i, o in enumerate(tx.outputs):
        print(f"  [{i}] {o.value/COIN:.8f} RGM")

    print("\nTransaction test passed!")
