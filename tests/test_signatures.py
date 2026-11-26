import secrets
import time

import pytest
from eth_account import Account

from crypto.signing import SigningDomain, recover_signer, sign_record


def test_valid_signature_accepted(harness):
    cid = harness.register()
    r = harness.submit(harness.body(cid))
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "accepted"


def test_unknown_client_rejected(harness):
    stranger = Account.create()
    harness.clients["ghost"] = stranger.key
    r = harness.submit(harness.body("ghost"))
    assert r.status_code == 401
    assert r.json()["error"] == "unknown client"
    assert harness.store.count_records() == 0


def test_invalid_signature_rejected(harness):
    cid = harness.register()
    body = harness.body(cid)
    sig = bytearray(bytes.fromhex(body["signature"][2:]))
    sig[10] ^= 0xFF
    body["signature"] = "0x" + sig.hex()
    r = harness.submit(body)
    assert r.status_code == 401
    assert r.json()["error"] == "invalid signature"
    assert harness.store.count_records() == 0


def test_garbage_signature_rejected(harness):
    cid = harness.register()
    body = harness.body(cid)
    body["signature"] = "0x" + "00" * 65
    r = harness.submit(body)
    assert r.status_code == 401


def test_dummy_signature_rejected(harness):
    # What the old clients sent.
    cid = harness.register()
    body = harness.body(cid)
    body["signature"] = "dummy_signature"
    r = harness.submit(body)
    assert r.status_code == 422


def test_signature_from_other_registered_client_rejected(harness):
    alice = harness.register()
    bob = harness.register()
    body = harness.body(alice, key=harness.clients[bob])
    r = harness.submit(body)
    assert r.status_code == 401
    assert r.json()["error"] == "invalid signature"


@pytest.mark.parametrize("field,new_value", [
    ("payload", {"temperature": 99.9}),
    ("timestamp_ms", None),
    ("nonce", None),
])
def test_signature_covers_field(harness, field, new_value):
    cid = harness.register()
    body = harness.body(cid)
    if field == "timestamp_ms":
        new_value = body["timestamp_ms"] + 1
    if field == "nonce":
        new_value = body["nonce"] + 1
    body[field] = new_value
    r = harness.submit(body)
    assert r.status_code == 401
    assert r.json()["error"] == "invalid signature"


def test_signature_covers_client_id(harness):
    # Same key registered under two IDs: a record signed for one ID must not be
    # accepted under the other.
    acct = Account.create()
    harness.store.register_client("c_one", acct.address)
    harness.store.register_client("c_two", acct.address)
    harness.clients["c_one"] = acct.key
    body = harness.body("c_one")
    body["client_id"] = "c_two"
    r = harness.submit(body)
    assert r.status_code == 401


@pytest.mark.parametrize("which", ["chain_id", "aggregator", "contract"])
def test_signature_bound_to_domain(harness, which):
    cid = harness.register()
    d = harness.domain
    other = SigningDomain(
        chain_id=1 if which == "chain_id" else d.chain_id,
        contract_address=("0x" + "ab" * 20) if which == "contract" else d.contract_address,
        aggregator_address=Account.create().address if which == "aggregator" else d.aggregator_address,
    )
    r = harness.submit(harness.body(cid, domain=other))
    assert r.status_code == 401
    assert r.json()["error"] == "invalid signature"


def test_domain_endpoint_exposes_signing_context(harness, fake_chain):
    r = harness.http.get("/domain")
    assert r.status_code == 200
    assert r.json()["chain_id"] == 31337
    assert r.json()["aggregator_address"] == fake_chain.address


@pytest.mark.parametrize("mutate", [
    lambda b: b.update(extra="x"),
    lambda b: b.update(nonce=-1),
    lambda b: b.update(nonce=2**256),
    lambda b: b.update(client_id=""),
    lambda b: b.update(client_id="bad id with spaces"),
    lambda b: b.update(payload="not-an-object"),
    lambda b: b.update(signature="0x1234"),
    lambda b: b.pop("nonce"),
])
def test_malformed_submission_rejected(harness, mutate):
    cid = harness.register()
    body = harness.body(cid)
    mutate(body)
    r = harness.submit(body)
    assert r.status_code == 422
    assert harness.store.count_records() == 0


def test_recover_signer_roundtrip():
    acct = Account.create()
    d = SigningDomain(31337, "0x" + "11" * 20, "0x" + "22" * 20)
    ts, nonce = int(time.time() * 1000), secrets.randbits(64)
    sig = sign_record(acct.key, d, "c", {"a": 1}, ts, nonce)
    assert recover_signer(d, "c", {"a": 1}, ts, nonce, sig) == acct.address
    assert recover_signer(d, "c", {"a": 2}, ts, nonce, sig) != acct.address
    assert recover_signer(d, "c", {"a": 1}, ts, nonce, "0xzz") is None
