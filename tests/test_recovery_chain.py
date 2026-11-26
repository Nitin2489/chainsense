"""Commit state machine and recovery, against a real local Hardhat node.

Batch states: OPEN -> SEALED -> SIGNED (signed tx + hash persisted before
broadcast) -> CONFIRMED | CONFLICT | FAILED. A crash is simulated by raising a
BaseException at a named point, then restarting the aggregator from the same
database (a new service object, as a new process would).
"""
import sqlite3
import threading

import pytest

from servers.devkeys import DEPLOYER, OUTSIDER, dev_key
from servers.local_deploy import deploy_batch_commit, set_aggregator


class SimulatedCrash(BaseException):
    pass


def crash_at(point):
    def hook(p):
        if p == point:
            raise SimulatedCrash(p)
    return hook


def commit_events(chain, batch_id):
    logs = chain.contract.events.BatchCommitted.get_logs(
        from_block=0, argument_filters={"batchId": batch_id}
    )
    return list(logs)


def submit_expect_crash(h, body):
    with pytest.raises(SimulatedCrash):
        h.service.submit(body)


def mempool_size(rpc, address):
    return rpc.eth.get_transaction_count(address, "pending") - rpc.eth.get_transaction_count(address, "latest")


@pytest.mark.parametrize("point", ["after_sign", "after_persist_signed", "after_broadcast", "after_receipt"])
def test_crash_between_state_changes(harness_factory, real_chain, point):
    h = harness_factory(chain=real_chain, batch_size=1)
    cid = h.register()
    h.service.committer.crash_hook = crash_at(point)
    submit_expect_crash(h, h.body(cid))

    before = h.store.get_batch(1)
    expected_state = "SEALED" if point == "after_sign" else "SIGNED"
    assert before["state"] == expected_state

    h.restart()  # startup recovery runs here
    after = h.store.get_batch(1)
    assert after["state"] == "CONFIRMED", after
    if expected_state == "SIGNED":
        assert after["tx_hash"] == before["tx_hash"]  # recovered, not re-sent
    assert len(commit_events(real_chain, 1)) == 1
    assert real_chain.contract.functions.totalBatches().call() == 1
    slot = real_chain.get_batch(1)
    assert slot["commit_hash"] == after["commit_hash"]
    v = h.http.post("/verify", params={"batch_id": 1, "record_index": 0}, headers=h.auth())
    assert v.json()["valid"] is True


def test_crash_after_seal_before_send(harness_factory, real_chain):
    """Crash after the DB transaction that sealed the batch, before any signing."""
    h = harness_factory(chain=real_chain, batch_size=1)
    cid = h.register()
    h.service.committer.crash_hook = crash_at("before_sign")
    submit_expect_crash(h, h.body(cid))
    assert h.store.get_batch(1)["state"] == "SEALED"
    h.restart()
    assert h.store.get_batch(1)["state"] == "CONFIRMED"
    assert len(commit_events(real_chain, 1)) == 1


def test_receipt_timeout_then_recovery_without_resend(harness_factory, real_chain, rpc):
    h = harness_factory(chain=real_chain, batch_size=1, receipt_timeout_seconds=1)
    cid = h.register()
    rpc.provider.make_request("evm_setAutomine", [False])
    assert h.submit(h.body(cid)).status_code == 200
    b = h.store.get_batch(1)
    assert b["state"] == "SIGNED"
    assert mempool_size(rpc, real_chain.address) == 1

    h.restart()  # recovery sees the tx still pending: must wait, not resend
    assert h.store.get_batch(1)["state"] == "SIGNED"
    assert mempool_size(rpc, real_chain.address) == 1

    rpc.provider.make_request("evm_mine", [])
    rpc.provider.make_request("evm_setAutomine", [True])
    h.service.committer.run_pending()
    after = h.store.get_batch(1)
    assert after["state"] == "CONFIRMED"
    assert after["tx_hash"] == b["tx_hash"]
    assert after["gas_used"] > 0
    assert len(commit_events(real_chain, 1)) == 1


def test_dropped_transaction_is_rebroadcast(harness_factory, real_chain, rpc):
    h = harness_factory(chain=real_chain, batch_size=1, receipt_timeout_seconds=1)
    cid = h.register()
    rpc.provider.make_request("evm_setAutomine", [False])
    h.submit(h.body(cid))
    b = h.store.get_batch(1)
    rpc.provider.make_request("hardhat_dropTransaction", [b["tx_hash"]])
    assert not real_chain.tx_known(b["tx_hash"])
    rpc.provider.make_request("evm_setAutomine", [True])

    h.restart()
    after = h.store.get_batch(1)
    assert after["state"] == "CONFIRMED"
    assert after["tx_hash"] == b["tx_hash"]  # same signed bytes re-sent
    assert len(commit_events(real_chain, 1)) == 1


def test_resend_that_reverts_on_filled_slot_rereads_slot(harness_factory, real_chain):
    h = harness_factory(chain=real_chain, batch_size=1)
    cid = h.register()
    h.service.committer.crash_hook = crash_at("after_receipt")
    submit_expect_crash(h, h.body(cid))
    # Simulate losing the SIGNED bookkeeping (e.g. restored from an older backup):
    db = sqlite3.connect(h.settings.db_path)
    db.execute("UPDATE batches SET state='SEALED', tx_hash=NULL, raw_tx=NULL, tx_nonce=NULL WHERE batch_id=1")
    db.commit()
    db.close()

    h.restart()  # re-signs, the resend reverts (BatchAlreadyCommitted), slot is re-read
    after = h.store.get_batch(1)
    assert after["state"] == "CONFIRMED"
    assert len(commit_events(real_chain, 1)) == 1
    receipt = real_chain.get_receipt(after["tx_hash"])
    assert receipt["status"] == 0  # the resend itself reverted


@pytest.mark.parametrize("variant", ["different_hash", "different_mode", "different_size"])
def test_mismatching_onchain_slot_is_conflict_not_confirmed(harness_factory, real_chain, variant):
    h = harness_factory(chain=real_chain, batch_size=1, mode="batch_merkle")
    cid = h.register()
    h.service.committer.crash_hook = crash_at("after_sign")
    submit_expect_crash(h, h.body(cid))
    sealed = h.store.get_batch(1)

    commit_hash = sealed["commit_hash"]
    size, mode = 1, "batch_merkle"
    if variant == "different_hash":
        commit_hash = "ee" * 32
    elif variant == "different_mode":
        mode = "batch_hash"
    else:
        size = 2
    with real_chain.tx_lock:
        tx_hash, raw = real_chain.sign_commit(1, commit_hash, size, mode, real_chain.pending_nonce())
        real_chain.broadcast(raw)
    assert real_chain.wait_receipt(tx_hash, 10)["status"] == 1

    h.restart()
    after = h.store.get_batch(1)
    assert after["state"] == "CONFLICT"
    v = h.http.post("/verify", params={"batch_id": 1, "record_index": 0}, headers=h.auth())
    assert v.json()["valid"] is False


def test_reverted_transaction_is_retried(hardhat_node, harness_factory):
    from servers.blockchain_client import ChainClient

    rpc_url = hardhat_node
    outsider_key = dev_key(OUTSIDER, rpc_url, 31337)
    owner_key = dev_key(DEPLOYER, rpc_url, 31337)
    contract = deploy_batch_commit(rpc_url, owner_key, aggregators=[])
    chain = ChainClient(rpc_url, contract, outsider_key)

    h = harness_factory(chain=chain, batch_size=1)
    cid = h.register()
    assert h.submit(h.body(cid)).status_code == 200
    b = h.store.get_batch(1)
    assert b["state"] == "SEALED"  # reverted (NotAggregator), slot empty -> back to SEALED
    assert b["attempts"] == 1
    assert chain.get_batch(1) is None

    set_aggregator(rpc_url, owner_key, contract, chain.address, True)
    h.service.committer.run_pending()
    assert h.store.get_batch(1)["state"] == "CONFIRMED"
    assert len(commit_events(chain, 1)) == 1


def test_gives_up_after_max_attempts(hardhat_node, harness_factory):
    from servers.blockchain_client import ChainClient

    rpc_url = hardhat_node
    contract = deploy_batch_commit(rpc_url, dev_key(DEPLOYER, rpc_url, 31337), aggregators=[])
    chain = ChainClient(rpc_url, contract, dev_key(OUTSIDER, rpc_url, 31337))
    h = harness_factory(chain=chain, batch_size=1, max_commit_attempts=2)
    cid = h.register()
    h.submit(h.body(cid))
    h.service.committer.run_pending()
    b = h.store.get_batch(1)
    assert b["state"] == "FAILED"
    assert b["attempts"] == 2
    # the batch and its records are kept, not lost
    assert h.store.count_records() == 1


def test_concurrent_commits_serialize_account_nonces(harness_factory, real_chain):
    from servers.committer import Committer

    h = harness_factory(chain=real_chain, batch_size=1)
    cids = [h.register() for _ in range(3)]
    bodies = [h.body(cids[i % 3], payload={"i": i}) for i in range(12)]
    # Accept all records first with commits deferred, then race two committers.
    h.service.auto_commit = False
    for b in bodies:
        h.service.submit(b)
    second = Committer(h.store, real_chain, receipt_timeout=10)
    errors = []

    def run(c):
        try:
            c.run_pending()
        except Exception as exc:
            errors.append(repr(exc))

    threads = [threading.Thread(target=run, args=(c,)) for c in (h.service.committer, second) * 3]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    h.service.committer.run_pending()

    assert errors == []
    db = sqlite3.connect(h.settings.db_path)
    rows = db.execute("SELECT batch_id, state, tx_nonce FROM batches ORDER BY batch_id").fetchall()
    db.close()
    assert [r[1] for r in rows] == ["CONFIRMED"] * 12
    nonces = [r[2] for r in rows]
    assert len(set(nonces)) == 12
    for bid in range(1, 13):
        assert len(commit_events(real_chain, bid)) == 1
    assert real_chain.contract.functions.totalBatches().call() == 12
