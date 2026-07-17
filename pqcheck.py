# Диагностика: сходятся ли pubkey, HASH160 и witness-программа адреса
# Запустить в окружении кошелька: py -3.11 /tmp/pqcheck.py <путь_к_кошельку.rgmw> <пароль>
import sys
sys.path.insert(0, '.')  # чтобы нашёлся core/
from core.wallet import RGMWallet
from core.crypto import hash160, bech32_decode

wpath, pw = sys.argv[1], sys.argv[2]
w = RGMWallet.load(wpath, pw)

for addr, info in w._addresses.items():
    if info.addr_type != 'p2pq':
        continue
    # 1. HASH160 от хранимого pubkey
    h = hash160(info.pubkey)
    # 2. witness-программа из самого адреса (декод bech32m)
    hrp, ver, prog = bech32_decode(addr)
    # 3. из scriptPubKey (5214 + 20 байт)
    spk_prog = info.script[2:]
    ok1 = h == prog
    ok2 = h == spk_prog
    print(f"{addr[:24]}...")
    print(f"  pubkey len   : {len(info.pubkey)}  (ждём 1312)")
    print(f"  privkey len  : {len(info.privkey)} (ждём 2560)")
    print(f"  HASH160(pub) : {h.hex()}")
    print(f"  addr program : {prog.hex() if prog else None}")
    print(f"  spk program  : {spk_prog.hex()}")
    print(f"  HASH160==addr: {ok1}   HASH160==spk: {ok2}")
    print()
