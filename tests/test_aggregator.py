"""Migrated from the original aggregator suite.

The original tests injected in-memory `completed_batches` and a monkeypatched
blockchain module. Batches are now persisted and committed through the
committer, so each test builds real batches through signed /submit calls
against an in-memory FakeChain (write-once semantics), then exercises the
same /verify behaviour. Every original assertion is kept; HTTP status codes and
authorization headers are additionally checked.
"""
import json
import sqlite3

from crypto.sealing import record_aad


def fill_batch(h, n, client_id=None):
    client_id = client_id or h.register()
    for i in range(n):
        r = h.submit(h.body(client_id, payload={"value": i}))
        assert r.status_code == 200, r.text
    return client_id


def test_stats_starts_empty(harness):
    response = harness.http.get("/stats")
    assert response.status_code == 200
    assert response.json()["completed_batches"] == 0


def test_verify_rejects_invalid_batch_id(harness):
    response = harness.http.post(
        "/verify", params={"batch_id": 1, "record_index": 0}, headers=harness.auth()
    )
    assert response.status_code == 404
    assert response.json() == {"error": "Invalid batch ID"}


def test_verify_rejects_invalid_record_index(harness_factory):
    h = harness_factory(batch_size=1)
    fill_batch(h, 1)

    response = h.http.post(
        "/verify", params={"batch_id": 1, "record_index": 5}, headers=h.auth()
    )
    assert response.status_code == 404
    assert response.json() == {"error": "Invalid record index"}


def test_verify_rejects_non_merkle_mode(harness_factory):
    h = harness_factory(mode="batch_hash", batch_size=1)
    fill_batch(h, 1)

    response = h.http.post(
        "/verify", params={"batch_id": 1, "record_index": 0}, headers=h.auth()
    )
    assert response.status_code == 400
    assert response.json() == {
        "error": "Verification only valid for Merkle mode"
    }


def test_verify_accepts_valid_merkle_proof(harness, fake_chain):
    fill_batch(harness, 3)
    root = fake_chain.get_batch(1)["commit_hash"]

    response = harness.http.post(
        "/verify", params={"batch_id": 1, "record_index": 1}, headers=harness.auth()
    )

    assert response.status_code == 200
    result = response.json()
    assert result["valid"] is True
    assert result["batch_id"] == 1
    assert result["record_index"] == 1
    assert result["root"] == root
    assert result["proof_length"] == 2
    assert result["leaf_count"] == 3
    assert result["blockchain_verified"] is True


def test_verify_rejects_record_changed_after_tree_creation(harness):
    fill_batch(harness, 3)

    # Corrupt record 1 after its Merkle tree was committed. The attacker here
    # holds the data key (an insider), so the ciphertext still authenticates;
    # only the Merkle proof against the on-chain root can catch the change.
    db = sqlite3.connect(harness.settings.db_path)
    row = db.execute(
        "SELECT client_id, nonce, sealed FROM records WHERE batch_id=1 AND leaf_index=1"
    ).fetchone()
    aad = record_aad(row[0], int(row[1]), 1, 1)
    cipher = harness.service.cipher
    inner = json.loads(cipher.open(row[2], aad))
    inner["payload"] = {"value": 999}
    resealed = cipher.seal(json.dumps(inner).encode(), aad)
    db.execute("UPDATE records SET sealed=? WHERE batch_id=1 AND leaf_index=1", (resealed,))
    db.commit()
    db.close()

    response = harness.http.post(
        "/verify", params={"batch_id": 1, "record_index": 1}, headers=harness.auth()
    )

    assert response.status_code == 200
    assert response.json()["valid"] is False


def test_verify_rejects_missing_blockchain_commitment(harness_factory, fake_chain):
    h = harness_factory(batch_size=1)
    fill_batch(h, 1)
    del fake_chain.slots[1]

    response = h.http.post(
        "/verify", params={"batch_id": 1, "record_index": 0}, headers=h.auth()
    )

    assert response.status_code == 200
    assert response.json()["valid"] is False
    assert response.json()["error"] == "No blockchain commitment found"


def test_verify_rejects_on_chain_root_mismatch(harness_factory, fake_chain):
    h = harness_factory(batch_size=1)
    fill_batch(h, 1)
    fake_chain.slots[1]["commit_hash"] = "a" * 64

    response = h.http.post(
        "/verify", params={"batch_id": 1, "record_index": 0}, headers=h.auth()
    )

    assert response.status_code == 200
    assert response.json()["valid"] is False
    assert "does not match" in response.json()["error"]


def test_verify_rejects_on_chain_batch_size_mismatch(harness_factory, fake_chain):
    h = harness_factory(batch_size=1)
    fill_batch(h, 1)
    fake_chain.slots[1]["batch_size"] = 2

    response = h.http.post(
        "/verify", params={"batch_id": 1, "record_index": 0}, headers=h.auth()
    )

    assert response.status_code == 200
    assert response.json()["valid"] is False
    assert response.json()["error"] == "On-chain batch size mismatch"


# --- additional checks alongside the migrated ones -------------------------

def test_verify_rejects_on_chain_mode_mismatch(harness_factory, fake_chain):
    h = harness_factory(batch_size=1)
    fill_batch(h, 1)
    fake_chain.slots[1]["mode"] = "batch_hash"

    response = h.http.post(
        "/verify", params={"batch_id": 1, "record_index": 0}, headers=h.auth()
    )
    assert response.status_code == 200
    assert response.json()["valid"] is False
    assert response.json()["error"] == "On-chain mode mismatch"


def test_verify_reports_chain_outage(harness_factory, fake_chain):
    h = harness_factory(batch_size=1)
    fill_batch(h, 1)
    fake_chain.unavailable = True

    response = h.http.post(
        "/verify", params={"batch_id": 1, "record_index": 0}, headers=h.auth()
    )
    assert response.status_code == 503
    assert response.json()["valid"] is False


def test_verify_rejects_unconfirmed_batch(harness_factory, fake_chain):
    h = harness_factory(batch_size=2)
    fill_batch(h, 1)  # batch 1 still OPEN
    response = h.http.post(
        "/verify", params={"batch_id": 1, "record_index": 0}, headers=h.auth()
    )
    assert response.status_code == 409
    assert response.json()["valid"] is False
