<div align="center">
<img src="doc/screenshot.png" width="700" alt="RGMWallet">
</div>
<div align="center">

# RGMWallet

**Lightweight SPV wallet for RGMChain with post-quantum support**

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Website](https://img.shields.io/badge/website-rgmchain.net-f6c90e)](https://rgmchain.net)
[![Telegram](https://img.shields.io/badge/telegram-@RGM__Core-229ED9)](https://t.me/RGM_Core)

</div>

---
# RGMWallet

A lightweight desktop wallet for [RGMChain](https://github.com/rgmchain/rgm), written in
Python with PyQt5.

It is an **SPV wallet** — it does not download the blockchain. Balances and history come
from a Fulcrum (Electrum protocol) server, so it starts in seconds and stays small.

Supports all three RGM address types, including post-quantum **ML-DSA-44** addresses.

---

## Features

- **Seed phrase backup** — create a wallet, write down the recovery phrase, restore it
  anywhere
- **Encrypted wallet files** (`.rgmw`) protected by a password
- **Three address types** — legacy `R…`, SegWit `rgm1q…`, and post-quantum `rgm1z…`
- **Send and receive** with a fee editor and a recommended default
- **Address and UTXO tabs** — see exactly what you hold and where
- **Console tab** for direct queries
- **Transaction details** with a one-click jump to the block explorer

Wallet files are stored in the `wallets/` folder next to the application, and can be saved
anywhere you like.

---

## Post-quantum addresses

RGM addresses starting with `rgm1z…` are signed with **ML-DSA-44** (CRYSTALS-Dilithium),
standardised by NIST as **FIPS 204**.

Two things to know:

**They activate at block 50,000**, roughly 35 days after mainnet launch. Before that
height the wallet uses legacy and SegWit addresses only.

**They cost more to spend.** An ML-DSA-44 signature is 2,420 bytes against 72 for ECDSA,
so spending a post-quantum input carries a much larger fee. The intended pattern is
**SegWit for spending, post-quantum for savings** — the wallet selects change output types
accordingly.

---

## Installation

### From source

Requires Python 3.10 or newer.

```bash
git clone https://github.com/rgmchain/rgmwallet.git
cd rgmwallet
pip install -r requirements.txt
python main.py
```

On Linux you may also need the Qt system libraries:

```bash
sudo apt install python3-pyqt5
```

### Prebuilt binaries

Windows builds are on the [Releases](https://github.com/rgmchain/rgmwallet/releases) page.

**Verify your download before running it.** Compare the checksum against
`SHA256SUMS.txt` on the release page and on [rgmchain.net](https://rgmchain.net) — if the
two disagree, do not run the file.

```
sha256sum -c SHA256SUMS.txt
```

---

## First run

1. **Create New Wallet** — the wallet shows a recovery phrase
2. **Write the phrase down on paper.** It is the only way to recover your coins if the
   file is lost or the disk dies. Do not photograph it, do not put it in a password
   manager synced to the cloud, do not send it to yourself
3. Set a password — it encrypts the `.rgmw` file
4. Save the file somewhere you back up

To restore later: **Restore from Seed**, enter the phrase.

---

## Backups

Keep at least two copies:

- the **recovery phrase** on paper, somewhere physically safe
- the **`.rgmw` file** on separate media

The password protects the file if someone copies it. It does not protect you from losing
the file — only the phrase does that.

---

## Security notes

- Private keys never leave your machine. The Fulcrum server sees your addresses, but not
  your keys
- SPV means you trust the server for balance and history data. You can point the wallet at
  your own Fulcrum instance if you prefer not to trust a public one
- The wallet file is encrypted, but an unlocked wallet on a compromised computer is not
  safe. Treat the machine holding real value accordingly
- **No external security audit has been done.** This is a one-person project. Review is
  welcome and needed

---

## Contributing

Bug reports and code review are welcome, especially around key handling and transaction
construction. Open an issue, or write in Telegram.

If you find something wrong in the cryptographic code, please report it before publishing
it — but do report it.

---

## Links

- RGMChain Core — https://github.com/rgmchain/rgm
- Website — https://rgmchain.net
- Block explorer — https://mainnet.rgmchain.net
- Telegram — https://t.me/RGM_Core
- X — https://x.com/RGM_Core

## License

MIT.

Post-quantum signatures use [liboqs](https://github.com/open-quantum-safe/liboqs) from the
Open Quantum Safe project.
