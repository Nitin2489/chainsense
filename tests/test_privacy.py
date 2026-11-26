import glob
import hashlib
import json
import logging
import sqlite3

import pytest

from crypto.merkle import LEAF_PREFIX, leaf_hash
from crypto.records import canonical_json, encode_record
from crypto.sealing import IntegrityError, RecordCipher, generate_key_file, load_key_file, record_aad

MARKER = "PLAINTEXT-MARKER-7f3a9c"


def secret_payload(i=0):
    return {"note": MARKER, "temperature": 31.4159 + i, "location": f"{MARKER}-loc-{i}"}


def all_db_bytes(db_path):
    data = b""
    for f in glob.glob(db_path + "*"):  # main file, -wal, -shm, -journal
        with open(f, "rb") as fh:
            data += fh.read()
    return data


def test_plaintext_absent_from_database(harness):
    cid = harness.register()
    bodies = [harness.body(cid, payload=secret_payload(i)) for i in range(3)]
    for b in bodies:
        assert harness.submit(b).status_code == 200
    raw = all_db_bytes(harness.settings.db_path)
    assert MARKER.encode() not in raw
    for b in bodies:
        assert canonical_json(b["payload"]) not in raw
        assert b["signature"][2:].encode() not in raw  # signatures would allow payload guessing
        assert bytes.fromhex(b["signature"][2:]) not in raw
        assert b"31.4159" not in raw


def test_plaintext_absent_from_logs(harness, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    cid = harness.register()
    for i in range(3):
        assert harness.submit(harness.body(cid, payload=secret_payload(i))).status_code == 200
    # also hit error paths, which are where payloads tend to leak
    harness.submit(harness.body(cid, payload=secret_payload(9), nonce=1))
    harness.submit(harness.body(cid, payload=secret_payload(9), nonce=1))
    bad = harness.body(cid, payload=secret_payload(10))
    bad["signature"] = "0x" + "22" * 65
    harness.submit(bad)
    harness.http.post("/verify", params={"batch_id": 1, "record_index": 0}, headers=harness.auth())

    out, err = capsys.readouterr()
    assert MARKER not in caplog.text
    assert MARKER not in out and MARKER not in err
    assert "31.4159" not in caplog.text + out + err
    with open(harness.settings.metrics_csv) as f:
        metrics = f.read()
    assert MARKER not in metrics
    assert "batch_merkle" in metrics  # metrics were actually written


@pytest.mark.parametrize("headers", [
    {},
    {"Authorization": "Bearer wrong-token"},
    {"Authorization": "Basic Zm9vOmJhcg=="},
])
def test_unauthorized_reads_rejected(harness, headers):
    cid = harness.register()
    for _ in range(3):
        harness.submit(harness.body(cid, payload=secret_payload()))
    r1 = harness.http.post("/verify", params={"batch_id": 1, "record_index": 0}, headers=headers)
    r2 = harness.http.get("/batches/1/proof", params={"record_index": 0}, headers=headers)
    for r in (r1, r2):
        assert r.status_code == 401
        assert MARKER not in r.text


def test_reads_disabled_without_configured_token(harness_factory):
    h = harness_factory(reader_token=None)
    r = h.http.get("/batches/1/proof", params={"record_index": 0},
                   headers={"Authorization": "Bearer anything"})
    assert r.status_code == 401


def test_authorized_read_returns_verifiable_record(harness, fake_chain):
    from crypto.merkle import verify_merkle_proof
    cid = harness.register()
    bodies = [harness.body(cid, payload=secret_payload(i)) for i in range(3)]
    for b in bodies:
        harness.submit(b)
    r = harness.http.get("/batches/1/proof", params={"record_index": 2}, headers=harness.auth())
    assert r.status_code == 200
    data = r.json()
    assert data["record"]["payload"] == bodies[2]["payload"]
    root = fake_chain.get_batch(1)["commit_hash"]
    assert verify_merkle_proof(data["record"], bytes.fromhex(data["salt"]), data["proof"],
                               root, 2, data["leaf_count"])


def _tamper(db_path, sql, params=()):
    db = sqlite3.connect(db_path)
    db.execute(sql, params)
    db.commit()
    db.close()


def test_tampered_ciphertext_detected(harness):
    cid = harness.register()
    for i in range(3):
        harness.submit(harness.body(cid, payload=secret_payload(i)))
    db = sqlite3.connect(harness.settings.db_path)
    blob = bytearray(db.execute("SELECT sealed FROM records WHERE batch_id=1 AND leaf_index=1").fetchone()[0])
    db.close()
    blob[-5] ^= 0x01
    _tamper(harness.settings.db_path, "UPDATE records SET sealed=? WHERE batch_id=1 AND leaf_index=1", (bytes(blob),))

    v = harness.http.post("/verify", params={"batch_id": 1, "record_index": 1}, headers=harness.auth())
    assert v.status_code == 200
    assert v.json()["valid"] is False
    assert v.json()["error"] == "Record integrity check failed"
    p = harness.http.get("/batches/1/proof", params={"record_index": 1}, headers=harness.auth())
    assert p.status_code == 409
    # untouched neighbours still verify
    ok = harness.http.post("/verify", params={"batch_id": 1, "record_index": 0}, headers=harness.auth())
    assert ok.json()["valid"] is True


def test_ciphertext_swapped_between_rows_detected(harness):
    cid = harness.register()
    for i in range(3):
        harness.submit(harness.body(cid, payload=secret_payload(i)))
    db = sqlite3.connect(harness.settings.db_path)
    a = db.execute("SELECT sealed FROM records WHERE leaf_index=0").fetchone()[0]
    b = db.execute("SELECT sealed FROM records WHERE leaf_index=1").fetchone()[0]
    db.execute("UPDATE records SET sealed=? WHERE leaf_index=0", (b,))
    db.execute("UPDATE records SET sealed=? WHERE leaf_index=1", (a,))
    db.commit()
    db.close()
    for idx in (0, 1):
        v = harness.http.post("/verify", params={"batch_id": 1, "record_index": idx}, headers=harness.auth())
        assert v.json()["valid"] is False


def test_tampered_stored_leaf_hash_detected(harness):
    cid = harness.register()
    for i in range(3):
        harness.submit(harness.body(cid, payload=secret_payload(i)))
    _tamper(harness.settings.db_path,
            "UPDATE records SET leaf_hash=? WHERE batch_id=1 AND leaf_index=0", ("ab" * 32,))
    v = harness.http.post("/verify", params={"batch_id": 1, "record_index": 1}, headers=harness.auth())
    assert v.json()["valid"] is False
    assert "does not match" in v.json()["error"]


def test_wrong_data_key_cannot_decrypt(tmp_path):
    k1 = RecordCipher(b"\x01" * 32)
    k2 = RecordCipher(b"\x02" * 32)
    aad = record_aad("c", 1, 1, 0)
    blob = k1.seal(b"secret", aad)
    assert k1.open(blob, aad) == b"secret"
    with pytest.raises(IntegrityError):
        k2.open(blob, aad)
    with pytest.raises(IntegrityError):
        k1.open(blob, record_aad("c", 1, 1, 1))


def test_data_key_inside_repo_refused(tmp_path):
    from crypto.sealing import REPO_ROOT
    with pytest.raises(RuntimeError):
        generate_key_file(REPO_ROOT / "data" / "should-not-exist.key")
    outside = generate_key_file(tmp_path / "k" / "data.key")
    assert len(load_key_file(outside)) == 32
    with pytest.raises(RuntimeError):
        load_key_file(outside, repo_root=tmp_path)  # pretend tmp_path is the repo
    assert (outside.stat().st_mode & 0o077) == 0


def test_low_entropy_value_not_guessable_from_leaf(harness):
    """Enumerating every plausible reading without the salt never matches the stored leaf."""
    cid = harness.register()
    body = harness.body(cid, payload={"temperature": 23})
    for _ in range(3):
        harness.submit(body if _ == 0 else harness.body(cid, payload={"temperature": 24 + _}))
    db = sqlite3.connect(harness.settings.db_path)
    stored = db.execute("SELECT leaf_hash FROM records WHERE leaf_index=0").fetchone()[0]
    db.close()
    guesses = set()
    for t in range(-50, 100):
        rec = {**body, "payload": {"temperature": t}}
        guesses.add(hashlib.sha256(LEAF_PREFIX + encode_record(rec)).hexdigest())
        guesses.add(hashlib.sha256(encode_record(rec)).hexdigest())
        guesses.add(leaf_hash(rec, b"\x00" * 32).hex())
        guesses.add(hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest())
    assert stored not in guesses
