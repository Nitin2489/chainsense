"""End-to-end checks against a real local Hardhat chain."""
import json

import pytest
from eth_account import Account

from crypto.merkle import verify_merkle_proof
from crypto.records import canonical_json
from servers.devkeys import (
    HARDHAT_DEV_KEYS,
    OUTSIDER,
    NonLocalChainError,
    assert_local_chain,
    dev_key,
    is_dev_key,
)

MARKER = "CHAIN-PLAINTEXT-MARKER-91b2"


def test_unauthorized_commit_rejected_on_real_chain(deployed):
    from servers.blockchain_client import ChainClient
    outsider = ChainClient(deployed["rpc_url"], deployed["contract"],
                           dev_key(OUTSIDER, deployed["rpc_url"], 31337))
    with outsider.tx_lock:
        tx_hash, raw = outsider.sign_commit(1, "11" * 32, 20, "batch_merkle", outsider.pending_nonce())
        outsider.broadcast(raw)
    assert outsider.wait_receipt(tx_hash, 10)["status"] == 0
    assert outsider.get_batch(1) is None


def test_overwrite_and_duplicate_id_rejected_on_real_chain(real_chain):
    def send(h):
        with real_chain.tx_lock:
            tx_hash, raw = real_chain.sign_commit(5, h, 20, "batch_merkle", real_chain.pending_nonce())
            real_chain.broadcast(raw)
        return real_chain.wait_receipt(tx_hash, 10)["status"]

    assert send("11" * 32) == 1
    assert send("22" * 32) == 0  # overwrite
    assert send("11" * 32) == 0  # duplicate
    assert real_chain.get_batch(5)["commit_hash"] == "11" * 32
    assert real_chain.contract.functions.totalBatches().call() == 1


def test_end_to_end_verification_after_restart(harness_factory, real_chain):
    h = harness_factory(chain=real_chain, batch_size=4)
    cid = h.register()
    for i in range(8):
        assert h.submit(h.body(cid, payload={"v": i})).status_code == 200
    assert [h.store.get_batch(b)["state"] for b in (1, 2)] == ["CONFIRMED", "CONFIRMED"]

    h.restart()
    for bid in (1, 2):
        root = real_chain.get_batch(bid)["commit_hash"]
        for idx in range(4):
            v = h.http.post("/verify", params={"batch_id": bid, "record_index": idx}, headers=h.auth())
            assert v.status_code == 200 and v.json()["valid"] is True, v.text
            p = h.http.get(f"/batches/{bid}/proof", params={"record_index": idx}, headers=h.auth()).json()
            assert verify_merkle_proof(p["record"], bytes.fromhex(p["salt"]), p["proof"], root, idx, 4)


def test_plaintext_absent_from_chain(harness_factory, real_chain):
    w3 = real_chain.w3
    start_block = w3.eth.block_number + 1
    h = harness_factory(chain=real_chain, batch_size=2, mode="batch_merkle")
    cid = h.register()
    bodies = []
    for mode, n in (("batch_merkle", 2), ("batch_hash", 2), ("direct", 2)):
        h.restart(mode=mode)
        for i in range(n):
            b = h.body(cid, payload={"note": MARKER, "temperature": 23 + i})
            bodies.append(b)
            assert h.submit(b).status_code == 200
    assert {h.store.get_batch(i)["state"] for i in range(1, 5)} == {"CONFIRMED"}

    needles = [MARKER.encode(), b"temperature"]
    for b in bodies:
        needles.append(canonical_json(b["payload"]))
        needles.append(bytes.fromhex(b["signature"][2:]))
        needles.append(b["client_id"].encode())

    selector = real_chain.contract.functions.commitBatch(1, b"\x01" * 32, 1, 1)._encode_transaction_data()[:10]
    seen = 0
    for n in range(start_block, w3.eth.block_number + 1):
        block = w3.eth.get_block(n, full_transactions=True)
        for tx in block.transactions:
            if tx["to"] != real_chain.contract.address:
                continue
            data = bytes(tx["input"])
            seen += 1
            # commitBatch(uint256,bytes32,uint256,uint8): selector + 4 static words, nothing else
            assert data[:4].hex() == selector[2:]
            assert len(data) == 4 + 32 * 4
            receipt = w3.eth.get_transaction_receipt(tx["hash"])
            blob = data + b"".join(bytes(l["data"]) + b"".join(bytes(t) for t in l["topics"])
                                   for l in receipt["logs"])
            for needle in needles:
                assert needle not in blob
    assert seen == 4


def test_dev_keys_match_hardhat_accounts(rpc):
    accounts = rpc.eth.accounts
    for i, key in enumerate(HARDHAT_DEV_KEYS):
        assert Account.from_key(key).address == accounts[i]


@pytest.mark.parametrize("url,chain_id", [
    ("https://mainnet.example.org", 1),
    ("http://127.0.0.1:8545", 1),
    ("http://127.0.0.1:8545", 11155111),
    ("http://10.0.0.5:8545", 31337),
    ("http://chain.example.org:8545", 31337),
])
def test_dev_keys_refused_off_local_chain(url, chain_id):
    with pytest.raises(NonLocalChainError):
        assert_local_chain(url, chain_id)
    with pytest.raises(NonLocalChainError):
        dev_key(0, url, chain_id)


def test_dev_keys_allowed_on_local_chain():
    assert_local_chain("http://127.0.0.1:8545", 31337)
    assert_local_chain("http://localhost:8545", 31337)
    assert is_dev_key(HARDHAT_DEV_KEYS[1].upper().replace("0X", "0x"))
    assert not is_dev_key(Account.create().key.hex())


def test_chain_client_refuses_dev_key_for_remote_rpc():
    from servers.blockchain_client import ChainClient
    with pytest.raises(NonLocalChainError):
        ChainClient("http://192.0.2.1:8545", "0x" + "11" * 20, HARDHAT_DEV_KEYS[1])


def test_deploy_refuses_dev_key_for_remote_rpc():
    from servers.local_deploy import deploy_batch_commit
    with pytest.raises(NonLocalChainError):
        deploy_batch_commit("http://192.0.2.1:8545", HARDHAT_DEV_KEYS[0])


def test_benchmark_refuses_non_local_rpc():
    import benchmark_methods
    with pytest.raises(NonLocalChainError):
        benchmark_methods.run("http://192.0.2.1:8545", 1, 1, None)


def test_benchmark_small_run_on_local_chain(hardhat_node, tmp_path):
    import csv as _csv
    import benchmark_methods
    out = tmp_path / "bench.csv"
    rows = benchmark_methods.run(hardhat_node, 6, 3, out)
    assert [r["mode"] for r in rows].count("direct") == 6
    assert [r["mode"] for r in rows].count("batch_hash") == 2
    assert [r["mode"] for r in rows].count("batch_merkle") == 2
    ids = [r["batch_id"] for r in rows]
    assert len(set(ids)) == len(ids) and 0 not in ids
    text = out.read_text()
    assert list(next(_csv.DictReader(text.splitlines())).keys()) == benchmark_methods.CSV_FIELDS
    assert "temperature" not in text and "bench_client" not in text
