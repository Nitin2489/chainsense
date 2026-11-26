import sqlite3
import threading
import time

import pytest


class SimulatedCrash(Exception):
    pass


def crash_at(point):
    def hook(p):
        if p == point:
            raise SimulatedCrash(p)
    return hook


def table_counts(db_path):
    db = sqlite3.connect(db_path)
    try:
        return {t: db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                for t in ("used_nonces", "records", "batches")}
    finally:
        db.close()


def test_replayed_record_rejected(harness):
    cid = harness.register()
    body = harness.body(cid)
    assert harness.submit(body).status_code == 200
    r = harness.submit(body)
    assert r.status_code == 409
    assert r.json()["error"] == "nonce already used"
    assert harness.store.count_records() == 1


def test_same_nonce_new_payload_still_rejected(harness):
    cid = harness.register()
    first = harness.body(cid, nonce=42, payload={"t": 1})
    second = harness.body(cid, nonce=42, payload={"t": 2})
    assert harness.submit(first).status_code == 200
    assert harness.submit(second).status_code == 409


def test_same_nonce_different_clients_allowed(harness):
    a, b = harness.register(), harness.register()
    assert harness.submit(harness.body(a, nonce=7)).status_code == 200
    assert harness.submit(harness.body(b, nonce=7)).status_code == 200


def test_stale_timestamp_rejected(harness):
    cid = harness.register()
    old = int((time.time() - 301) * 1000)
    r = harness.submit(harness.body(cid, timestamp_ms=old))
    assert r.status_code == 400
    assert r.json()["error"] == "stale or future timestamp"


def test_future_timestamp_rejected(harness):
    cid = harness.register()
    future = int((time.time() + 301) * 1000)
    r = harness.submit(harness.body(cid, timestamp_ms=future))
    assert r.status_code == 400


def test_timestamp_inside_window_accepted(harness):
    cid = harness.register()
    recent = int((time.time() - 200) * 1000)
    assert harness.submit(harness.body(cid, timestamp_ms=recent)).status_code == 200


def test_replay_rejected_after_restart(harness):
    cid = harness.register()
    body = harness.body(cid)
    assert harness.submit(body).status_code == 200
    harness.restart()
    r = harness.submit(body)
    assert r.status_code == 409
    assert harness.store.count_records() == 1


def test_concurrent_duplicate_submissions_accept_exactly_one(harness):
    cid = harness.register()
    body = harness.body(cid)
    results = []
    barrier = threading.Barrier(16)

    def worker():
        barrier.wait()
        try:
            harness.service.submit(dict(body))
            results.append("ok")
        except Exception as exc:  # ApiError
            results.append(getattr(exc, "status", repr(exc)))

    threads = [threading.Thread(target=worker) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("ok") == 1, results
    assert results.count(409) == 15, results
    assert harness.store.count_records() == 1


# --- failed requests must not consume a nonce or leave partial data ---------

def test_invalid_signature_does_not_consume_nonce(harness):
    cid = harness.register()
    good = harness.body(cid, nonce=1234)
    bad = dict(good, signature="0x" + "11" * 65)
    assert harness.submit(bad).status_code == 401
    assert table_counts(harness.settings.db_path) == {"used_nonces": 0, "records": 0, "batches": 0}
    assert harness.submit(good).status_code == 200


def test_stale_request_does_not_consume_nonce(harness):
    cid = harness.register()
    stale = harness.body(cid, nonce=55, timestamp_ms=int((time.time() - 1000) * 1000))
    assert harness.submit(stale).status_code == 400
    fresh = harness.body(cid, nonce=55)
    assert harness.submit(fresh).status_code == 200


@pytest.mark.parametrize("point", ["after_nonce", "after_record", "after_seal", "before_commit"])
def test_store_failure_rolls_back_everything(harness_factory, point):
    h = harness_factory(batch_size=1)  # every record also seals its batch
    cid = h.register()
    body = h.body(cid)
    h.store.fault_hook = crash_at(point)
    with pytest.raises(SimulatedCrash):
        h.service.submit(dict(body))
    assert table_counts(h.settings.db_path) == {"used_nonces": 0, "records": 0, "batches": 0}
    h.store.fault_hook = None
    assert h.submit(body).status_code == 200
    assert table_counts(h.settings.db_path) == {"used_nonces": 1, "records": 1, "batches": 1}


def test_chain_failure_does_not_lose_accepted_record(harness_factory, fake_chain):
    h = harness_factory(batch_size=1)
    cid = h.register()
    fake_chain.fail_broadcast = True
    body = h.body(cid)
    r = h.submit(body)
    # the record is durably accepted; the commit is retried later
    assert r.status_code == 200
    assert h.submit(body).status_code == 409
    assert h.store.get_batch(1)["state"] == "SIGNED"
    fake_chain.fail_broadcast = False
    h.service.committer.run_pending()
    assert h.store.get_batch(1)["state"] == "CONFIRMED"
    assert len(fake_chain.successful_commits(1)) == 1
