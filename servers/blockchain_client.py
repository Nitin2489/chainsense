"""Web3 client for BatchCommit.

Nothing connects at import time; construct a ChainClient explicitly (or via
`ChainClient.from_settings`). Hardhat's public dev keys are refused unless the
RPC host is localhost and the chain ID is 31337.
"""
import threading
import time
from urllib.parse import urlparse

from web3 import Web3
from web3.exceptions import TransactionNotFound

from servers import devkeys

MODE_IDS = {"direct": 1, "batch_hash": 2, "batch_merkle": 3}
MODE_NAMES = {v: k for k, v in MODE_IDS.items()}
DEFAULT_GAS_LIMIT = 200_000

ABI = [
    {"type": "function", "name": "commitBatch", "stateMutability": "nonpayable",
     "inputs": [{"name": "batchId", "type": "uint256"}, {"name": "commitHash", "type": "bytes32"},
                {"name": "batchSize", "type": "uint256"}, {"name": "mode", "type": "uint8"}],
     "outputs": []},
    {"type": "function", "name": "getBatch", "stateMutability": "view",
     "inputs": [{"name": "batchId", "type": "uint256"}],
     "outputs": [{"name": "commitHash", "type": "bytes32"}, {"name": "batchSize", "type": "uint256"},
                 {"name": "timestamp", "type": "uint256"}, {"name": "mode", "type": "uint8"},
                 {"name": "aggregator", "type": "address"}]},
    {"type": "function", "name": "isAggregator", "stateMutability": "view",
     "inputs": [{"name": "", "type": "address"}], "outputs": [{"name": "", "type": "bool"}]},
    {"type": "function", "name": "totalBatches", "stateMutability": "view",
     "inputs": [], "outputs": [{"name": "", "type": "uint256"}]},
    {"type": "event", "name": "BatchCommitted", "anonymous": False,
     "inputs": [{"name": "batchId", "type": "uint256", "indexed": True},
                {"name": "commitHash", "type": "bytes32", "indexed": False},
                {"name": "batchSize", "type": "uint256", "indexed": False},
                {"name": "mode", "type": "uint8", "indexed": False},
                {"name": "aggregator", "type": "address", "indexed": True}]},
]


class NonceTooLow(Exception):
    pass


def _is_already_known(msg):
    msg = msg.lower()
    return "already known" in msg or "known transaction" in msg or "already imported" in msg


def _is_mined_revert(exc):
    # Hardhat's automine node mines a reverting transaction and then reports
    # the revert as an RPC error from eth_sendRawTransaction (with the txHash
    # in the error data). The transaction *was* included; the receipt says so.
    msg = str(exc)
    return "VM Exception while processing transaction" in msg or "'txHash'" in msg


def _is_nonce_too_low(msg):
    msg = msg.lower()
    return "nonce too low" in msg or ("nonce" in msg and "too low" in msg)


class ChainClient:
    def __init__(self, rpc_url, contract_address, private_key, *, gas_limit=DEFAULT_GAS_LIMIT):
        if not contract_address:
            raise RuntimeError("MCS_CONTRACT_ADDRESS is not set")
        if not private_key:
            raise RuntimeError("MCS_PRIVATE_KEY is not set")
        dev = devkeys.is_dev_key(private_key)
        if dev:
            # host check first, before any network traffic
            host = (urlparse(rpc_url).hostname or "").lower()
            if host not in devkeys.LOCAL_HOSTS:
                raise devkeys.NonLocalChainError(
                    f"Hardhat dev keys may only be used with a localhost RPC (got host {host!r})")

        self.rpc_url = rpc_url
        self.w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 15}))
        if not self.w3.is_connected():
            raise ConnectionError(f"Cannot connect to blockchain RPC at {rpc_url}")
        self.chain_id = self.w3.eth.chain_id
        if dev:
            devkeys.assert_local_chain(rpc_url, self.chain_id)

        self._account = self.w3.eth.account.from_key(private_key)
        self.address = self._account.address
        self.contract_address = Web3.to_checksum_address(contract_address)
        if not self.w3.eth.get_code(self.contract_address):
            raise RuntimeError(f"No contract bytecode at {self.contract_address}")
        self.contract = self.w3.eth.contract(address=self.contract_address, abi=ABI)
        self.gas_limit = gas_limit
        # Serializes nonce allocation + signing + broadcast for this account.
        self.tx_lock = threading.RLock()

    @classmethod
    def from_settings(cls, settings):
        return cls(settings.rpc_url, settings.contract_address, settings.private_key)

    # -- nonces ----------------------------------------------------------------
    def pending_nonce(self):
        return self.w3.eth.get_transaction_count(self.address, "pending")

    def latest_nonce(self):
        return self.w3.eth.get_transaction_count(self.address, "latest")

    # -- transactions ----------------------------------------------------------
    def sign_commit(self, batch_id, commit_hash, batch_size, mode, nonce):
        commit_bytes = bytes.fromhex(commit_hash.removeprefix("0x"))
        if len(commit_bytes) != 32:
            raise ValueError("commit_hash must be 32 bytes")
        if mode not in MODE_IDS:
            raise ValueError(f"unknown mode {mode!r}")
        gas_price = max(self.w3.eth.gas_price, Web3.to_wei(1, "gwei"))
        txn = self.contract.functions.commitBatch(
            batch_id, commit_bytes, batch_size, MODE_IDS[mode]
        ).build_transaction({
            "from": self.address,
            "nonce": nonce,
            "chainId": self.chain_id,
            "gas": self.gas_limit,  # fixed limit: reverts are mined, not pre-rejected
            "gasPrice": gas_price,
        })
        signed = self._account.sign_transaction(txn)
        return "0x" + bytes(signed.hash).hex().removeprefix("0x"), bytes(signed.raw_transaction)

    def broadcast(self, raw_tx):
        try:
            self.w3.eth.send_raw_transaction(raw_tx)
        except Exception as exc:
            msg = str(exc)
            if _is_already_known(msg) or _is_mined_revert(exc):
                return
            if _is_nonce_too_low(msg):
                raise NonceTooLow(msg) from exc
            raise

    def get_receipt(self, tx_hash):
        try:
            r = self.w3.eth.get_transaction_receipt(tx_hash)
        except TransactionNotFound:
            return None
        if r is None:
            return None
        return {"status": r["status"], "gas_used": r["gasUsed"]}

    def wait_receipt(self, tx_hash, timeout):
        deadline = time.monotonic() + timeout
        while True:
            r = self.get_receipt(tx_hash)
            if r is not None or time.monotonic() >= deadline:
                return r
            time.sleep(0.05)

    def tx_known(self, tx_hash):
        try:
            return self.w3.eth.get_transaction(tx_hash) is not None
        except TransactionNotFound:
            return False

    # -- reads -----------------------------------------------------------------
    def get_batch(self, batch_id):
        commit_hash, size, ts, mode, aggregator = self.contract.functions.getBatch(batch_id).call()
        if commit_hash == b"\x00" * 32:
            return None
        return {
            "batch_id": batch_id,
            "commit_hash": bytes(commit_hash).hex(),
            "batch_size": size,
            "timestamp": ts,
            "mode": MODE_NAMES.get(mode, f"unknown({mode})"),
            "aggregator": aggregator,
        }
