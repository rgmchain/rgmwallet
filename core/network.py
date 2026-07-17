"""
RGM Wallet — core/network.py
Electrum protocol client for Fulcrum server
"""

import asyncio
import json
import ssl
import time
import hashlib
from typing import Optional, Callable, Dict, List, Any

# ─────────────────────────────────────────────
#  Electrum Protocol Client
# ─────────────────────────────────────────────
class ElectrumClient:
    def __init__(self, host: str, port: int, use_ssl: bool = False):
        self.host    = host
        self.port    = port
        self.use_ssl = use_ssl

        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self._id     = 0
        self._pending: Dict[int, asyncio.Future] = {}
        self._subscriptions: Dict[str, Callable] = {}
        self._connected = False
        self._recv_task: Optional[asyncio.Task] = None
        self._ping_task: Optional[asyncio.Task] = None
        self.last_disconnect_reason = ''

        # Callbacks
        self.on_connected:    Optional[Callable] = None
        self.on_disconnected: Optional[Callable] = None
        self.on_header:       Optional[Callable] = None  # new block
        self.on_address:      Optional[Callable] = None  # address history changed

    @property
    def connected(self) -> bool:
        return self._connected

    # Максимальный размер одного JSON-ответа сервера. Дефолтные 64 КБ asyncio
    # не вмещают get_history/listunspent по адресу майнера с сотнями выплат.
    STREAM_LIMIT = 32 * 1024 * 1024  # 32 МБ

    async def connect(self) -> bool:
        try:
            if self.use_ssl:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                self._reader, self._writer = await asyncio.wait_for(
                    asyncio.open_connection(self.host, self.port, ssl=ctx,
                                            limit=self.STREAM_LIMIT), timeout=10)
            else:
                self._reader, self._writer = await asyncio.wait_for(
                    asyncio.open_connection(self.host, self.port,
                                            limit=self.STREAM_LIMIT), timeout=10)

            self._connected = True
            self._recv_task = asyncio.create_task(self._recv_loop())

            # Handshake
            ver = await self.send('server.version', ['RGM-Wallet/3.3', '1.4'])

            # Keepalive ping — не даём recv_loop отвалиться по 60-сек таймауту
            self._ping_task = asyncio.create_task(self._ping_loop())

            if self.on_connected:
                self.on_connected(ver)
            return True

        except Exception as e:
            self._connected = False
            return False

    async def disconnect(self):
        self._connected = False
        if self._ping_task:
            self._ping_task.cancel()
        if self._recv_task:
            self._recv_task.cancel()
        if self._writer:
            try:
                self._writer.close()
                await self._writer.wait_closed()
            except Exception:
                pass
        if self.on_disconnected:
            self.on_disconnected()

    async def _ping_loop(self):
        """Keepalive: пингуем сервер каждые 25 сек, чтобы recv_loop
        не считал тихое соединение мёртвым (timeout=60)."""
        try:
            while self._connected:
                await asyncio.sleep(25)
                if not self._connected:
                    break
                try:
                    await self.send('server.ping')
                except Exception:
                    break  # реальный обрыв — recv_loop закроет соединение
        except asyncio.CancelledError:
            pass

    async def send(self, method: str, params: list = None) -> Any:
        if not self._connected:
            raise ConnectionError('Not connected')

        self._id += 1
        msg_id = self._id
        msg = json.dumps({
            'id':     msg_id,
            'method': method,
            'params': params or []
        }) + '\n'

        fut = asyncio.get_event_loop().create_future()
        self._pending[msg_id] = fut

        self._writer.write(msg.encode())
        await self._writer.drain()

        try:
            result = await asyncio.wait_for(fut, timeout=15)
            return result
        except asyncio.TimeoutError:
            self._pending.pop(msg_id, None)
            raise TimeoutError(f'Timeout for {method}')

    async def _recv_loop(self):
        """Receive and dispatch messages"""
        reason = 'unknown'
        try:
            while self._connected:
                line = await asyncio.wait_for(self._reader.readline(), timeout=60)
                if not line:
                    reason = 'server closed connection (EOF)'
                    break
                try:
                    msg = json.loads(line.decode().strip())
                    await self._dispatch(msg)
                except json.JSONDecodeError:
                    pass
        except asyncio.CancelledError:
            reason = 'cancelled'
        except asyncio.TimeoutError:
            reason = 'recv timeout (60s silence)'
        except ConnectionError as e:
            reason = f'connection error: {e}'
        except Exception as e:
            reason = f'{type(e).__name__}: {e}'
        finally:
            self.last_disconnect_reason = reason
            self._connected = False
            if self.on_disconnected:
                self.on_disconnected()

    async def _dispatch(self, msg: dict):
        """Dispatch incoming message to pending future or subscription handler"""
        msg_id = msg.get('id')

        if msg_id is not None and msg_id in self._pending:
            fut = self._pending.pop(msg_id)
            if 'error' in msg and msg['error']:
                fut.set_exception(Exception(str(msg['error'])))
            else:
                fut.set_result(msg.get('result'))
            return

        # Subscription notification
        method = msg.get('method', '')
        params = msg.get('params', [])

        if method == 'blockchain.headers.subscribe':
            if self.on_header and params:
                self.on_header(params[0])

        elif method == 'blockchain.scripthash.subscribe':
            if self.on_address and len(params) >= 2:
                self.on_address(params[0], params[1])

    # ── Electrum API methods ─────────────────
    async def get_server_info(self) -> dict:
        return await self.send('server.features')

    async def get_block_header(self, height: int) -> dict:
        return await self.send('blockchain.block.header', [height])

    async def get_block_headers(self, start: int, count: int) -> dict:
        return await self.send('blockchain.block.headers', [start, count])

    async def subscribe_headers(self) -> dict:
        """Subscribe to new block headers"""
        return await self.send('blockchain.headers.subscribe')

    async def subscribe_address(self, scripthash: str) -> Optional[str]:
        """Subscribe to address changes"""
        return await self.send('blockchain.scripthash.subscribe', [scripthash])

    async def get_address_history(self, scripthash: str) -> list:
        return await self.send('blockchain.scripthash.get_history', [scripthash])

    async def get_address_balance(self, scripthash: str) -> dict:
        return await self.send('blockchain.scripthash.get_balance', [scripthash])

    async def get_address_utxos(self, scripthash: str) -> list:
        return await self.send('blockchain.scripthash.listunspent', [scripthash])

    async def get_transaction(self, txid: str, verbose: bool = False) -> Any:
        return await self.send('blockchain.transaction.get', [txid, verbose])

    async def broadcast_transaction(self, tx_hex: str) -> str:
        return await self.send('blockchain.transaction.broadcast', [tx_hex])

    async def estimate_fee(self, blocks: int = 6) -> float:
        """Estimate fee in RGM/kB"""
        return await self.send('blockchain.estimatefee', [blocks])

    async def get_mempool_info(self) -> dict:
        try:
            return await self.send('mempool.get_info')
        except Exception:
            return {}


# ─────────────────────────────────────────────
#  Script hash helper
# ─────────────────────────────────────────────
def script_to_scripthash(script: bytes) -> str:
    """Convert scriptPubKey to Electrum scripthash (reversed SHA256)"""
    h = hashlib.sha256(script).digest()
    return h[::-1].hex()


# ─────────────────────────────────────────────
#  Network Manager (reconnect, multiple servers)
# ─────────────────────────────────────────────
class NetworkManager:
    DEFAULT_SERVERS = [
        ('mainnet.rgmchain.net', 50001, False),
        ('192.168.10.195', 50001, False),   # local Fulcrum
    ]

    def __init__(self):
        self.client: Optional[ElectrumClient] = None
        self.server_idx = 0
        self._running   = False
        self._loop: Optional[asyncio.AbstractEventLoop] = None

        # Callbacks (called from async context, use signals for Qt)
        self.on_connected:    Optional[Callable] = None
        self.on_disconnected: Optional[Callable] = None
        self.on_new_block:    Optional[Callable] = None
        self.on_tx_update:    Optional[Callable] = None

        self.height   = 0
        self.tip_hash = ''

    async def start(self, servers=None):
        if servers:
            self.DEFAULT_SERVERS = servers
        self._running = True
        while self._running:
            await self._connect()
            if self._running:
                await asyncio.sleep(5)  # retry delay

    async def _connect(self):
        host, port, ssl = self.DEFAULT_SERVERS[self.server_idx % len(self.DEFAULT_SERVERS)]
        self.server_idx += 1

        self.client = ElectrumClient(host, port, ssl)
        self.client.on_connected    = self._on_connected
        self.client.on_disconnected = self._on_disconnected
        self.client.on_header       = self._on_header
        self.client.on_address      = self._on_address_notify

        ok = await self.client.connect()
        if ok:
            # Subscribe to new blocks
            tip = await self.client.subscribe_headers()
            if tip and isinstance(tip, dict):
                self.height   = tip.get('height', 0)
                self.tip_hash = tip.get('hex', '')[:64]

            # Keep alive
            while self.client.connected and self._running:
                await asyncio.sleep(1)

    def _on_connected(self, ver):
        if self.on_connected:
            self.on_connected(ver)

    def _on_disconnected(self):
        reason = ''
        if self.client:
            reason = getattr(self.client, 'last_disconnect_reason', '')
        if self.on_disconnected:
            self.on_disconnected(reason)

    def _on_header(self, header: dict):
        self.height   = header.get('height', self.height)
        self.tip_hash = header.get('hex', '')[:64]
        if self.on_new_block:
            self.on_new_block(self.height)

    def _on_address_notify(self, scripthash: str, status: str):
        """Fulcrum сообщил об изменении по подписанному адресу (новая tx,
        в т.ч. в мемпуле). on_tx_update — async (wallet._on_tx_update)."""
        if self.on_tx_update:
            try:
                asyncio.create_task(self.on_tx_update(scripthash, status))
            except Exception:
                pass

    async def stop(self):
        self._running = False
        if self.client:
            await self.client.disconnect()

    # ── Convenience methods ──────────────────
    async def get_balance(self, scripthash: str) -> dict:
        if not self.client or not self.client.connected:
            raise ConnectionError('Not connected')
        return await self.client.get_address_balance(scripthash)

    async def get_utxos(self, scripthash: str) -> list:
        if not self.client or not self.client.connected:
            raise ConnectionError('Not connected')
        return await self.client.get_address_utxos(scripthash)

    async def get_history(self, scripthash: str) -> list:
        if not self.client or not self.client.connected:
            raise ConnectionError('Not connected')
        return await self.client.get_address_history(scripthash)

    async def get_transaction(self, txid: str, verbose: bool = True) -> Any:
        """Fetch a transaction from the connected Fulcrum/Electrum server.

        With verbose=True, Fulcrum returns a fully decoded transaction
        (vin/vout, addresses, amounts, confirmations, time) similar to
        bitcoind's `getrawtransaction <txid> true`.
        """
        if not self.client or not self.client.connected:
            raise ConnectionError('Not connected')
        return await self.client.get_transaction(txid, verbose)

    async def broadcast(self, tx_hex: str) -> str:
        if not self.client or not self.client.connected:
            raise ConnectionError('Not connected')
        return await self.client.broadcast_transaction(tx_hex)

    async def subscribe_scripthash(self, scripthash: str) -> Optional[str]:
        if not self.client or not self.client.connected:
            return None
        return await self.client.subscribe_address(scripthash)


# ─────────────────────────────────────────────
#  Quick test
# ─────────────────────────────────────────────
async def _test():
    print("=== RGM Network Test ===")
    client = ElectrumClient('192.168.10.195', 50001, False)

    connected = await client.connect()
    print(f"Connected: {connected}")

    if connected:
        info = await client.get_server_info()
        print(f"Server: {info.get('server_version')}")
        print(f"Genesis: {info.get('genesis_hash')}")

        tip = await client.subscribe_headers()
        print(f"Tip height: {tip.get('height')}")

        await client.disconnect()
        print("Disconnected OK")

if __name__ == '__main__':
    asyncio.run(_test())
