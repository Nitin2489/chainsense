import hashlib
import json
import sqlite3
import threading

from crypto.merkle import flat_hash_from_leaves, leaf_hash


def batch_ids(h):
    db = sqlite3.connect(h.settings.db_path)
    try:
        return [r[0] for r in db.execute("SELECT batch_id FROM batches ORDER BY batch_id")]
    finally:
        db.close()


def test_direct_mode_batch_ids_nonzero_and_unique(harness_factory, fake_chain):
    h = harness_factory(mode="direct")
    cid = h.register()
    ids = []
    for _ in range(4):
        r = h.submit(h.body(cid))
        assert r.status_code == 200
        ids.append(r.json()["batch_id"])
    assert ids == [1, 2, 3, 4]
    assert 0 not in fake_chain.slots
    assert sorted(fake_chain.slots) == [1, 2, 3, 4]
    assert all(s["batch_size"] == 1 and s["mode"] == "direct" for s in fake_chain.slots.values())


def test_batch_ids_persist_across_restarts_and_modes(harness_factory, fake_chain):
    h = harness_factory(mode="direct")
    cid = h.register()
    h.submit(h.body(cid))
    h.submit(h.body(cid))
    h.restart(mode="batch_merkle", batch_size=1)
    assert h.submit(h.body(cid)).json()["batch_id"] == 3
    h.restart(mode="batch_hash", batch_size=1)
    assert h.submit(h.body(cid)).json()["batch_id"] == 4
    h.restart(mode="direct")
    assert h.submit(h.body(cid)).json()["batch_id"] == 5
    assert batch_ids(h) == [1, 2, 3, 4, 5]
    assert sorted(fake_chain.slots) == [1, 2, 3, 4, 5]
    assert all(len(fake_chain.successful_commits(i)) == 1 for i in range(1, 6))


def test_batch_id_base_configurable(harness_factory, fake_chain):
    h = harness_factory(mode="direct", batch_id_base=1000)
    cid = h.register()
    assert h.submit(h.body(cid)).json()["batch_id"] == 1001


def test_partial_batch_survives_restart(harness_factory, fake_chain):
    h = harness_factory(batch_size=3)
    cid = h.register()
    h.submit(h.body(cid, payload={"v": 0}))
    h.submit(h.body(cid, payload={"v": 1}))
    assert h.store.get_batch(1)["state"] == "OPEN"
    assert fake_chain.slots == {}
    h.restart()
    assert h.store.get_batch(1)["state"] == "OPEN"
    assert h.store.get_batch(1)["leaf_count"] == 2
    r = h.submit(h.body(cid, payload={"v": 2}))
    assert r.json()["batch_id"] == 1 and r.json()["leaf_index"] == 2
    assert h.store.get_batch(1)["state"] == "CONFIRMED"
    assert fake_chain.slots[1]["batch_size"] == 3
    for i in range(3):
        v = h.http.post("/verify", params={"batch_id": 1, "record_index": i}, headers=h.auth())
        assert v.json()["valid"] is True


def test_partial_batch_keeps_its_target_size_after_config_change(harness_factory, fake_chain):
    h = harness_factory(batch_size=3)
    cid = h.register()
    h.submit(h.body(cid))
    h.restart(batch_size=5)
    h.submit(h.body(cid))
    h.submit(h.body(cid))
    assert h.store.get_batch(1)["state"] == "CONFIRMED"
    assert fake_chain.slots[1]["batch_size"] == 3


def test_concurrent_records_assigned_atomically(harness_factory, fake_chain):
    h = harness_factory(batch_size=5)
    cids = [h.register() for _ in range(4)]
    bodies = [h.body(cids[i % 4], payload={"i": i}) for i in range(60)]
    errors = []
    barrier = threading.Barrier(12)

    def worker(chunk):
        barrier.wait()
        for b in chunk:
            try:
                h.service.submit(b)
            except Exception as exc:
                errors.append(repr(exc))

    threads = [threading.Thread(target=worker, args=(bodies[i::12],)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    h.service.committer.run_pending()

    assert errors == []
    db = sqlite3.connect(h.settings.db_path)
    rows = db.execute("SELECT batch_id, leaf_index FROM records ORDER BY batch_id, leaf_index").fetchall()
    states = db.execute("SELECT batch_id, state, leaf_count FROM batches").fetchall()
    db.close()
    assert len(rows) == 60
    assert len(set(rows)) == 60
    by_batch = {}
    for bid, idx in rows:
        by_batch.setdefault(bid, []).append(idx)
    assert len(by_batch) == 12
    assert all(v == [0, 1, 2, 3, 4] for v in by_batch.values())
    assert all(s == "CONFIRMED" and n == 5 for _, s, n in states)
    assert all(len(fake_chain.successful_commits(b)) == 1 for b in by_batch)


def test_flat_hash_mode_uses_salted_unambiguous_leaves(harness_factory, fake_chain):
    h = harness_factory(mode="batch_hash", batch_size=3)
    cid = h.register()
    bodies = [h.body(cid, payload={"temperature": 20}) for _ in range(3)]
    for b in bodies:
        assert h.submit(b).status_code == 200
    on_chain = fake_chain.slots[1]["commit_hash"]

    # Old construction (sha256 of the JSON list) is gone.
    old = hashlib.sha256(json.dumps(bodies, sort_keys=True).encode()).hexdigest()
    assert on_chain != old

    leaves = []
    for i in range(3):
        p = h.http.get("/batches/1/proof", params={"record_index": i}, headers=h.auth()).json()
        assert p["mode"] == "batch_hash"
        leaf = leaf_hash(p["record"], bytes.fromhex(p["salt"]))
        assert leaf.hex() == p["batch_leaves"][i]
        leaves.append(leaf)
    assert flat_hash_from_leaves(leaves) == on_chain
    # identical readings still produce distinct leaves (salted)
    assert len({l.hex() for l in leaves}) == 3
