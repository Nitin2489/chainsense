import hashlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest
from eth_account import Account
from fastapi.testclient import TestClient

from crypto.sealing import generate_key_file
from crypto.signing import sign_record

REPO_ROOT = Path(__file__).resolve().parent.parent
BLOCKCHAIN_DIR = REPO_ROOT / "blockchain"
READER_TOKEN = "test-reader-token-" + secrets.token_hex(8)


# ---------------------------------------------------------------------------
# In-memory chain with the same write-once/authorization semantics as
# BatchCommit.sol. Used for fast service-level tests; contract behaviour is
# tested against a real Hardhat chain in test_chain_*.py and blockchain/test.
# ---------------------------------------------------------------------------
class NonceTooLowFake(Exception):
    pass


class FakeChain:
    MODES = {"direct": 1, "batch_hash": 2, "batch_merkle": 3}

    def __init__(self):
        self.address = Account.create().address
        self.chain_id = 31337
        self.contract_address = "0x" + "c0" * 20
        self.rpc_url = "fake://local"
        self.tx_lock = threading.Lock()
        self.slots = {}
        self.txs = {}
        self.next_nonce = 0
        self.pending = {}
        self.automine = True
        self.fail_broadcast = False
        self.broadcast_count = 0
        self.unavailable = False
        self._lock = threading.RLock()

    # interface used by the committer -------------------------------------
    def pending_nonce(self):
        with self._lock:
            n = self.next_nonce
            while n in self.pending:
                n += 1
            return n

    def latest_nonce(self):
        return self.next_nonce

    def sign_commit(self, batch_id, commit_hash, batch_size, mode, nonce):
        body = {"batch_id": batch_id, "commit_hash": commit_hash.removeprefix("0x").lower(),
                "batch_size": batch_size, "mode": mode, "nonce": nonce,
                "r": secrets.token_hex(4)}
        raw = json.dumps(body, sort_keys=True).encode()
        return "0x" + hashlib.sha256(raw).hexdigest(), raw

    def broadcast(self, raw):
        from servers.blockchain_client import NonceTooLow
        if self.fail_broadcast:
            raise ConnectionError("simulated RPC failure")
        tx = json.loads(raw)
        tx_hash = "0x" + hashlib.sha256(raw).hexdigest()
        with self._lock:
            self.broadcast_count += 1
            if tx_hash in self.txs:
                return
            if tx["nonce"] < self.next_nonce:
                raise NonceTooLow("nonce too low")
            self.txs[tx_hash] = {**tx, "status": None}
            self.pending[tx["nonce"]] = tx_hash
            if self.automine:
                self.mine()

    def mine(self):
        with self._lock:
            while self.next_nonce in self.pending:
                tx_hash = self.pending.pop(self.next_nonce)
                tx = self.txs[tx_hash]
                ok = (
                    tx["batch_id"] > 0
                    and tx["batch_id"] not in self.slots
                    and int(tx["commit_hash"], 16) != 0
                    and tx["batch_size"] > 0
                    and tx["mode"] in self.MODES
                )
                if ok:
                    self.slots[tx["batch_id"]] = {
                        "batch_id": tx["batch_id"],
                        "commit_hash": tx["commit_hash"],
                        "batch_size": tx["batch_size"],
                        "mode": tx["mode"],
                        "aggregator": self.address,
                    }
                tx["status"] = 1 if ok else 0
                tx["gas_used"] = 50_000
                self.next_nonce += 1

    def get_receipt(self, tx_hash):
        tx = self.txs.get(tx_hash)
        if not tx or tx["status"] is None:
            return None
        return {"status": tx["status"], "gas_used": tx["gas_used"]}

    def wait_receipt(self, tx_hash, timeout):
        return self.get_receipt(tx_hash)

    def tx_known(self, tx_hash):
        return tx_hash in self.txs

    def get_batch(self, batch_id):
        if self.unavailable:
            raise ConnectionError("simulated RPC outage")
        slot = self.slots.get(batch_id)
        return dict(slot) if slot else None

    # test helpers --------------------------------------------------------
    def successful_commits(self, batch_id):
        return [t for t in self.txs.values() if t["batch_id"] == batch_id and t["status"] == 1]


# ---------------------------------------------------------------------------
# Service factory
# ---------------------------------------------------------------------------
class Harness:
    def __init__(self, tmp_path, chain, **overrides):
        from servers.settings import Settings

        self.tmp_path = tmp_path
        self.chain = chain
        key_file = tmp_path / "keys" / "data.key"
        if not key_file.exists():
            generate_key_file(key_file)
        defaults = dict(
            db_path=str(tmp_path / "chainsense.db"),
            data_key_file=str(key_file),
            reader_token=READER_TOKEN,
            mode="batch_merkle",
            batch_size=3,
            max_clock_skew_seconds=300,
            receipt_timeout_seconds=5,
            metrics_csv=str(tmp_path / "metrics.csv"),
        )
        defaults.update(overrides)
        self.settings = Settings(**defaults)
        self.clients = {}
        self.start()

    def start(self):
        """(Re)start the aggregator from persistent state, like a new process."""
        from servers.aggregator import create_app
        from servers.service import AggregatorService

        self.service = AggregatorService.build(self.settings, chain=self.chain)
        self.app = create_app(service=self.service)
        self.http = TestClient(self.app)
        self.http.__enter__()
        return self

    def restart(self, **overrides):
        self.http.__exit__(None, None, None)
        for k, v in overrides.items():
            setattr(self.settings, k, v)
        return self.start()

    def close(self):
        self.http.__exit__(None, None, None)

    @property
    def store(self):
        return self.service.store

    @property
    def domain(self):
        return self.service.domain

    def register(self, client_id=None):
        client_id = client_id or f"client_{secrets.token_hex(3)}"
        acct = Account.create()
        self.store.register_client(client_id, acct.address)
        self.clients[client_id] = acct.key
        return client_id

    def body(self, client_id, payload=None, timestamp_ms=None, nonce=None, key=None, domain=None):
        payload = payload if payload is not None else {"temperature": 21.5}
        timestamp_ms = timestamp_ms if timestamp_ms is not None else int(time.time() * 1000)
        nonce = nonce if nonce is not None else secrets.randbits(128)
        key = key if key is not None else self.clients[client_id]
        sig = sign_record(key, domain or self.domain, client_id, payload, timestamp_ms, nonce)
        return {"client_id": client_id, "payload": payload, "timestamp_ms": timestamp_ms,
                "nonce": nonce, "signature": sig}

    def submit(self, body):
        return self.http.post("/submit", json=body)

    def auth(self):
        return {"Authorization": f"Bearer {READER_TOKEN}"}


@pytest.fixture
def fake_chain():
    return FakeChain()


@pytest.fixture
def harness_factory(tmp_path, fake_chain):
    made = []

    def make(chain=None, **overrides):
        h = Harness(tmp_path, chain or fake_chain, **overrides)
        made.append(h)
        return h

    yield make
    for h in made:
        try:
            h.close()
        except Exception:
            pass


@pytest.fixture
def harness(harness_factory):
    return harness_factory()


# ---------------------------------------------------------------------------
# Real local Hardhat chain
# ---------------------------------------------------------------------------
def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def hardhat_node():
    if shutil.which("npx") is None:
        pytest.skip("npx not available; cannot start a Hardhat node")
    subprocess.run(["npx", "hardhat", "compile", "--quiet"], cwd=BLOCKCHAIN_DIR, check=True)
    port = _free_port()
    proc = subprocess.Popen(
        ["npx", "hardhat", "node", "--hostname", "127.0.0.1", "--port", str(port)],
        cwd=BLOCKCHAIN_DIR, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}"
    from web3 import Web3
    w3 = Web3(Web3.HTTPProvider(url))
    deadline = time.time() + 60
    while time.time() < deadline:
        try:
            if w3.is_connected():
                break
        except Exception:
            pass
        time.sleep(0.25)
    else:
        proc.kill()
        pytest.fail("Hardhat node did not start")
    yield url
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()


@pytest.fixture
def deployed(hardhat_node):
    """Fresh BatchCommit on the local node; dev account #1 authorized as aggregator."""
    from servers.devkeys import AGGREGATOR, DEPLOYER, dev_key
    from servers.local_deploy import deploy_batch_commit
    from eth_account import Account as A

    agg_key = dev_key(AGGREGATOR, hardhat_node, 31337)
    address = deploy_batch_commit(
        hardhat_node,
        dev_key(DEPLOYER, hardhat_node, 31337),
        aggregators=[A.from_key(agg_key).address],
    )
    return {"rpc_url": hardhat_node, "contract": address, "aggregator_key": agg_key}


@pytest.fixture
def real_chain(deployed):
    from servers.blockchain_client import ChainClient
    return ChainClient(deployed["rpc_url"], deployed["contract"], deployed["aggregator_key"])


@pytest.fixture
def rpc(hardhat_node):
    from web3 import Web3
    w3 = Web3(Web3.HTTPProvider(hardhat_node))
    yield w3
    # always leave automine on for the next test
    w3.provider.make_request("evm_setAutomine", [True])
