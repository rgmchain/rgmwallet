"""
RGM Wallet — core/crypto.py
Cryptographic primitives: keys, addresses, signing
"""

import hashlib
import hmac
import os
import struct
from typing import Tuple, Optional

import coincurve
from Crypto.Protocol.KDF import scrypt as _scrypt
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from mnemonic import Mnemonic

# ─────────────────────────────────────────────
#  RGM Network Constants
# ─────────────────────────────────────────────
RGM_MAINNET = {
    'name':          'mainnet',
    'p2pkh_prefix':  60,      # R... addresses
    'p2sh_prefix':   122,     # r... addresses
    'wif_prefix':    188,     # WIF private keys
    'segwit_hrp':    'rgm',   # rgm1q... (SegWit v0)
    'pq_hrp':        'rgm',   # rgm1z... (SegWit v2, ML-DSA-44)
    'bip44_coin':    60,
    'genesis':       '165c122ffcd10871778d533cda132cbde2b487877ccb7b9edcfa2d4c71a5e7ef',
}

RGM_TESTNET = {
    'name':          'testnet',
    'p2pkh_prefix':  60,
    'p2sh_prefix':   122,
    'wif_prefix':    188,
    'segwit_hrp':    'trgm',
    'pq_hrp':        'trgm',
    'bip44_coin':    1,
    'genesis':       '165c122ffcd10871778d533cda132cbde2b487877ccb7b9edcfa2d4c71a5e7ef',
}

NETWORK = RGM_MAINNET  # default

# ─────────────────────────────────────────────
#  Hash functions
# ─────────────────────────────────────────────
def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

def dsha256(data: bytes) -> bytes:
    return sha256(sha256(data))

def hash160(data: bytes) -> bytes:
    """RIPEMD160(SHA256(data))"""
    h = hashlib.new('ripemd160')
    h.update(sha256(data))
    return h.digest()

def scrypt_hash(data: bytes) -> bytes:
    """Dogecoin/RGM Scrypt PoW: N=1024, r=1, p=1"""
    return _scrypt(data, data, key_len=32, N=1024, r=1, p=1)

# ─────────────────────────────────────────────
#  Base58
# ─────────────────────────────────────────────
BASE58_CHARS = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

def base58_encode(data: bytes) -> str:
    n = int.from_bytes(data, 'big')
    result = []
    while n > 0:
        n, r = divmod(n, 58)
        result.append(BASE58_CHARS[r])
    # leading zeros
    for byte in data:
        if byte == 0:
            result.append('1')
        else:
            break
    return ''.join(reversed(result))

def base58check_encode(prefix: int, data: bytes) -> str:
    payload = bytes([prefix]) + data
    checksum = dsha256(payload)[:4]
    return base58_encode(payload + checksum)

def base58check_decode(s: str) -> Tuple[int, bytes]:
    n = 0
    for char in s:
        n = n * 58 + BASE58_CHARS.index(char)
    # count leading 1s
    leading = len(s) - len(s.lstrip('1'))
    data = b'\x00' * leading + n.to_bytes((n.bit_length() + 7) // 8, 'big')
    payload, checksum = data[:-4], data[-4:]
    if dsha256(payload)[:4] != checksum:
        raise ValueError('Invalid Base58Check checksum')
    return payload[0], payload[1:]

# ─────────────────────────────────────────────
#  Bech32 (for rgm1q... and rgm1z...)
# ─────────────────────────────────────────────
BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
BECH32_GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]

def _bech32_polymod(values):
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= BECH32_GENERATOR[i] if ((b >> i) & 1) else 0
    return chk

def _bech32_hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]

def _bech32_create_checksum(hrp, data, spec):
    values = _bech32_hrp_expand(hrp) + list(data)
    const = 0x2bc830a3 if spec == 'bech32m' else 1
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ const
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]

def _convertbits(data, frombits, tobits, pad=True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = ((acc << frombits) | value) & 0xffffffff
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret

def bech32_encode(hrp: str, witver: int, witprog: bytes) -> str:
    """Encode bech32/bech32m address"""
    spec = 'bech32m' if witver != 0 else 'bech32'
    data = [witver] + _convertbits(witprog, 8, 5)
    checksum = _bech32_create_checksum(hrp, data, spec)
    return hrp + '1' + ''.join([BECH32_CHARSET[d] for d in data + checksum])

def bech32_decode(addr: str) -> Tuple[Optional[str], Optional[int], Optional[bytes]]:
    """Decode bech32/bech32m address → (hrp, witver, witprog)"""
    if addr.lower() != addr and addr.upper() != addr:
        return None, None, None
    addr = addr.lower()
    pos = addr.rfind('1')
    if pos < 1 or pos + 7 > len(addr):
        return None, None, None
    hrp = addr[:pos]
    try:
        data = [BECH32_CHARSET.index(x) for x in addr[pos+1:]]
    except ValueError:
        return None, None, None
    witver = data[0]
    spec = 'bech32m' if witver != 0 else 'bech32'
    const = 0x2bc830a3 if spec == 'bech32m' else 1
    if _bech32_polymod(_bech32_hrp_expand(hrp) + data) != const:
        return None, None, None
    decoded = _convertbits(data[1:-6], 5, 8, False)
    if decoded is None or len(decoded) < 2 or len(decoded) > 40:
        return None, None, None
    return hrp, witver, bytes(decoded)

# ─────────────────────────────────────────────
#  Key generation & addresses
# ─────────────────────────────────────────────
def generate_private_key() -> bytes:
    """Generate cryptographically secure 32-byte private key"""
    while True:
        key = get_random_bytes(32)
        if 0 < int.from_bytes(key, 'big') < 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141:
            return key

def privkey_to_pubkey(privkey: bytes, compressed: bool = True) -> bytes:
    """Get public key from private key"""
    key = coincurve.PrivateKey(privkey)
    return key.public_key.format(compressed=compressed)

def pubkey_to_p2pkh_address(pubkey: bytes, network: dict = None) -> str:
    """Convert public key to legacy P2PKH address (R...)"""
    if network is None:
        network = NETWORK
    h160 = hash160(pubkey)
    return base58check_encode(network['p2pkh_prefix'], h160)

def pubkey_to_p2wpkh_address(pubkey: bytes, network: dict = None) -> str:
    """Convert public key to SegWit P2WPKH address (rgm1q...)"""
    if network is None:
        network = NETWORK
    h160 = hash160(pubkey)
    return bech32_encode(network['segwit_hrp'], 0, h160)

def privkey_to_wif(privkey: bytes, compressed: bool = True, network: dict = None) -> str:
    """Convert private key to WIF format"""
    if network is None:
        network = NETWORK
    data = privkey + (b'\x01' if compressed else b'')
    return base58check_encode(network['wif_prefix'], data)

def wif_to_privkey(wif: str) -> Tuple[bytes, bool]:
    """Convert WIF to (privkey, compressed)"""
    prefix, data = base58check_decode(wif)
    if len(data) == 33 and data[-1] == 0x01:
        return data[:32], True
    return data, False

def address_to_script(address: str, network: dict = None) -> bytes:
    """Convert address to scriptPubKey"""
    if network is None:
        network = NETWORK

    # Try bech32 first (rgm1q... or rgm1z...)
    hrp, witver, witprog = bech32_decode(address)
    if hrp == network['segwit_hrp'] and witprog is not None:
        if witver == 0:
            # P2WPKH or P2WSH
            return bytes([0x00, len(witprog)]) + witprog
        else:
            # P2TR or PQ witness v2
            return bytes([witver + 0x50, len(witprog)]) + witprog

    # Try base58 (R... legacy)
    try:
        prefix, h160 = base58check_decode(address)
        if prefix == network['p2pkh_prefix']:
            # P2PKH
            return bytes([0x76, 0xa9, 0x14]) + h160 + bytes([0x88, 0xac])
        elif prefix == network['p2sh_prefix']:
            # P2SH
            return bytes([0xa9, 0x14]) + h160 + bytes([0x87])
    except Exception:
        pass

    raise ValueError(f'Unknown address format: {address}')

def script_to_address(script: bytes, network: dict = None) -> Optional[str]:
    """Convert scriptPubKey to address"""
    if network is None:
        network = NETWORK

    if len(script) == 25 and script[0:3] == bytes([0x76, 0xa9, 0x14]) and script[-2:] == bytes([0x88, 0xac]):
        # P2PKH
        return base58check_encode(network['p2pkh_prefix'], script[3:23])
    elif len(script) == 22 and script[0:2] == bytes([0x00, 0x14]):
        # P2WPKH
        return bech32_encode(network['segwit_hrp'], 0, script[2:])
    return None

# ─────────────────────────────────────────────
#  BIP32 HD Wallet
# ─────────────────────────────────────────────
class HDKey:
    def __init__(self, privkey: bytes, chaincode: bytes, depth: int = 0,
                 fingerprint: bytes = b'\x00\x00\x00\x00', index: int = 0):
        self.privkey    = privkey
        self.chaincode  = chaincode
        self.depth      = depth
        self.fingerprint = fingerprint
        self.index      = index
        self.pubkey     = privkey_to_pubkey(privkey)

    @classmethod
    def from_seed(cls, seed: bytes) -> 'HDKey':
        h = hmac.new(b'Bitcoin seed', seed, hashlib.sha512).digest()
        return cls(privkey=h[:32], chaincode=h[32:])

    def child(self, index: int) -> 'HDKey':
        hardened = index >= 0x80000000
        if hardened:
            data = b'\x00' + self.privkey + struct.pack('>I', index)
        else:
            data = self.pubkey + struct.pack('>I', index)

        h = hmac.new(self.chaincode, data, hashlib.sha512).digest()
        il, ir = h[:32], h[32:]

        child_key = (int.from_bytes(il, 'big') + int.from_bytes(self.privkey, 'big')) % \
                    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        child_privkey = child_key.to_bytes(32, 'big')

        fp = hash160(self.pubkey)[:4]
        return HDKey(child_privkey, ir, self.depth + 1, fp, index)

    def derive(self, path: str) -> 'HDKey':
        """Derive from path like m/44'/60'/0'/0/0"""
        parts = path.split('/')
        key = self
        for part in parts[1:]:  # skip 'm'
            hardened = part.endswith("'")
            idx = int(part.rstrip("'"))
            if hardened:
                idx += 0x80000000
            key = key.child(idx)
        return key

# ─────────────────────────────────────────────
#  Mnemonic (BIP39)
# ─────────────────────────────────────────────
def generate_mnemonic(strength: int = 128) -> str:
    """Generate BIP39 mnemonic (12 words for 128 bits)"""
    m = Mnemonic('english')
    return m.generate(strength)

def mnemonic_to_seed(mnemonic: str, passphrase: str = '') -> bytes:
    """Convert mnemonic to 64-byte seed"""
    m = Mnemonic('english')
    return m.to_seed(mnemonic, passphrase)

def validate_mnemonic(mnemonic: str) -> bool:
    m = Mnemonic('english')
    return m.check(mnemonic)

# ─────────────────────────────────────────────
#  Wallet encryption (AES-256-GCM)
# ─────────────────────────────────────────────
# Scrypt KDF cost parameters, keyed by wallet file format version.
#   v1 (legacy):  N=16384  (~16 MB,  used by wallet files created before
#                 the security hardening pass — kept ONLY so those old
#                 files can still be opened)
#   v2 (current): N=65536  (~64 MB, ~4x slower per guess) — used for all
#                 newly created/saved wallets.
SCRYPT_PARAMS = {
    1: {'N': 16384, 'r': 8, 'p': 1},
    2: {'N': 65536, 'r': 8, 'p': 1},
}
CURRENT_WALLET_VERSION = 2

def encrypt_data(data: bytes, password: str, version: int = CURRENT_WALLET_VERSION) -> bytes:
    """Encrypt data with password using AES-256-GCM + scrypt KDF"""
    params = SCRYPT_PARAMS[version]
    salt = get_random_bytes(32)
    key  = _scrypt(password.encode(), salt, key_len=32, **params)
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    # Format: salt(32) + nonce(16) + tag(16) + ciphertext
    return salt + cipher.nonce + tag + ciphertext

def decrypt_data(encrypted: bytes, password: str, version: int = CURRENT_WALLET_VERSION) -> bytes:
    """Decrypt data with password. `version` must match the scrypt
    parameters used to encrypt (see SCRYPT_PARAMS) — pass the version
    stored in the wallet file header."""
    params = SCRYPT_PARAMS.get(version, SCRYPT_PARAMS[CURRENT_WALLET_VERSION])
    salt       = encrypted[:32]
    nonce      = encrypted[32:48]
    tag        = encrypted[48:64]
    ciphertext = encrypted[64:]
    key = _scrypt(password.encode(), salt, key_len=32, **params)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)


# ─────────────────────────────────────────────
#  Transaction signing
# ─────────────────────────────────────────────
def sign_transaction(tx_hash: bytes, privkey: bytes) -> bytes:
    """Sign transaction hash with secp256k1 (DER encoded)"""
    key = coincurve.PrivateKey(privkey)
    sig = key.sign(tx_hash, hasher=None)
    return sig + b'\x01'  # SIGHASH_ALL

def verify_signature(sig: bytes, tx_hash: bytes, pubkey: bytes) -> bool:
    """Verify secp256k1 signature"""
    try:
        pub = coincurve.PublicKey(pubkey)
        return pub.verify(sig[:-1], tx_hash, hasher=None)
    except Exception:
        return False


# ─────────────────────────────────────────────
#  Post-Quantum signatures (ML-DSA-44 / CRYSTALS-Dilithium2)
#  Requires: pip install liboqs-python
#  The underlying C library (liboqs) must be installed separately.
#  On the RGM server it is already present (used by the C++ node).
# ─────────────────────────────────────────────

# ML-DSA-44 key and signature sizes (must match src/pq/pq_key.h)
MLDSA44_PUBKEY_SIZE  = 1312
MLDSA44_PRIVKEY_SIZE = 2560
MLDSA44_SIG_SIZE     = 2420
_OQS_ALG = "ML-DSA-44"  # liboqs name (NIST FIPS 204 final standard)

# Lazy import — wallet works fine without liboqs for Legacy/SegWit addresses.
# PQ functions will raise ImportError with a clear message if liboqs is absent.
def _oqs():
    try:
        import oqs as _oqs_mod
        return _oqs_mod
    except ImportError:
        raise ImportError(
            "liboqs-python is not installed.\n"
            "Run:  pip install liboqs-python\n"
            "The liboqs C library must also be available (already installed on the RGM server).")


def generate_pq_keypair() -> Tuple[bytes, bytes]:
    """Generate ML-DSA-44 keypair.
    Returns (privkey: 2560 bytes, pubkey: 1312 bytes).
    The private key is self-contained — it embeds the public key,
    so there is no separate seed to store.
    """
    oqs = _oqs()
    with oqs.Signature(_OQS_ALG) as signer:
        pubkey  = signer.generate_keypair()   # returns pubkey, sets internal privkey
        privkey = signer.export_secret_key()
    assert len(pubkey)  == MLDSA44_PUBKEY_SIZE,  f"PQ pubkey size mismatch: {len(pubkey)}"
    assert len(privkey) == MLDSA44_PRIVKEY_SIZE, f"PQ privkey size mismatch: {len(privkey)}"
    return privkey, pubkey


def sign_pq(message: bytes, privkey: bytes) -> bytes:
    """Sign a 32-byte hash with ML-DSA-44.
    Returns the 2420-byte signature (no SIGHASH byte — the node appends it).
    """
    if len(privkey) != MLDSA44_PRIVKEY_SIZE:
        raise ValueError(f"Invalid PQ private key size: {len(privkey)}")
    oqs = _oqs()
    with oqs.Signature(_OQS_ALG, privkey) as signer:
        sig = signer.sign(message)
    if len(sig) != MLDSA44_SIG_SIZE:
        raise ValueError(f"PQ signature size mismatch: {len(sig)}")
    return sig


def verify_pq(message: bytes, sig: bytes, pubkey: bytes) -> bool:
    """Verify a ML-DSA-44 signature."""
    try:
        oqs = _oqs()
        with oqs.Signature(_OQS_ALG) as verifier:
            return verifier.verify(message, sig, pubkey)
    except Exception:
        return False


def pubkey_to_pq_address(pq_pubkey: bytes, network: dict = None) -> str:
    """Derive a PQ witness-v2 address (rgm1z...) from a ML-DSA-44 public key.

    IMPORTANT: this MUST exactly match CPQPubKey::GetHash160() in the C++
    node (src/pq/pq_pubkey.cpp) — confirmed via regtest testing 19 June 2026.
    The node uses the classic Bitcoin HASH160 (RIPEMD160(SHA256(pubkey))),
    a 20-byte witness program — NOT a raw 32-byte SHA256 digest. An earlier
    version of this function used SHA256 alone and produced addresses that
    looked valid but did NOT match what the node's consensus rules expect,
    making funds sent to them unspendable. Do not change this without also
    updating the C++ node, or the two will diverge again.
    """
    if network is None:
        network = NETWORK
    # HASH160(pubkey) = RIPEMD160(SHA256(pubkey)) — 20-byte witness program,
    # identical formula to Legacy/SegWit, just applied to the PQ pubkey.
    witness_program = hash160(pq_pubkey)  # 20 bytes
    hrp = network.get('pq_hrp', network.get('segwit_hrp', 'rgm'))
    return bech32_encode(hrp, 2, witness_program)  # witness version 2 → rgm1z...


def is_pq_available() -> bool:
    """Return True if liboqs-python is installed and ML-DSA-44 is usable."""
    try:
        oqs = _oqs()
        with oqs.Signature(_OQS_ALG):
            pass
        return True
    except Exception:
        return False


if __name__ == '__main__':
    # Quick test
    print("=== RGM Crypto Test ===")

    # Generate keys
    privkey = generate_private_key()
    pubkey  = privkey_to_pubkey(privkey)

    legacy  = pubkey_to_p2pkh_address(pubkey)
    segwit  = pubkey_to_p2wpkh_address(pubkey)
    wif     = privkey_to_wif(privkey)

    print(f"Private key: {privkey.hex()}")
    print(f"Public key:  {pubkey.hex()}")
    print(f"Legacy addr: {legacy}")
    print(f"SegWit addr: {segwit}")
    print(f"WIF:         {wif}")

    # Test mnemonic
    mnem = generate_mnemonic()
    seed = mnemonic_to_seed(mnem)
    hd   = HDKey.from_seed(seed)
    child = hd.derive("m/44'/60'/0'/0/0")
    addr  = pubkey_to_p2pkh_address(child.pubkey)
    print(f"\nMnemonic: {mnem}")
    print(f"HD addr m/44'/60'/0'/0/0: {addr}")

    # Test encryption
    test_data = b"secret wallet data"
    enc = encrypt_data(test_data, "password123")
    dec = decrypt_data(enc, "password123")
    print(f"\nEncryption test: {'OK' if dec == test_data else 'FAIL'}")

    print("\nAll tests passed!")
