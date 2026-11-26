import hashlib
import os

import pytest

from crypto.merkle import (
    LEAF_PREFIX,
    NODE_PREFIX,
    build_merkle_tree,
    expected_proof_length,
    flat_batch_hash,
    get_merkle_proof,
    leaf_hash,
    node_hash,
    verify_merkle_proof,
)
from crypto.records import encode_record


def make_records(count):
    return [
        {
            "client_id": f"client_{i}",
            "payload": {"value": i},
            "timestamp_ms": 1_800_000_000_000 + i,
            "nonce": i,
            "signature": "0x" + "ab" * 65,
        }
        for i in range(count)
    ]


def make_salts(count):
    return [os.urandom(32) for _ in range(count)]


# ---------------------------------------------------------------------------
# Migrated from the original suite: every batch size, every index, valid proof
# passes and a tampered record fails. Stricter: a tampered salt also fails.
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("count", [1, 2, 3, 5, 20, 21, 100])
def test_batch_size(count):
    records = make_records(count)
    salts = make_salts(count)
    tree, root = build_merkle_tree(records, salts)

    assert root is not None

    for index, record in enumerate(records):
        proof = get_merkle_proof(tree, index)

        assert verify_merkle_proof(record, salts[index], proof, root, index, count), (
            f"Valid proof failed: batch_size={count}, index={index}"
        )

        changed = {
            **record,
            "payload": {"value": record["payload"]["value"] + 10000},
        }

        assert not verify_merkle_proof(changed, salts[index], proof, root, index, count), (
            f"Tampered record passed: batch_size={count}, index={index}"
        )

        assert not verify_merkle_proof(record, os.urandom(32), proof, root, index, count), (
            f"Wrong salt passed: batch_size={count}, index={index}"
        )


# ---------------------------------------------------------------------------
# Encoding and domain separation
# ---------------------------------------------------------------------------
def test_leaf_and_node_use_distinct_prefixes():
    assert LEAF_PREFIX != NODE_PREFIX
    salt = b"\x01" * 32
    record = make_records(1)[0]
    assert leaf_hash(record, salt) == hashlib.sha256(
        LEAF_PREFIX + salt + encode_record(record)
    ).digest()
    left, right = b"\x02" * 32, b"\x03" * 32
    assert node_hash(left, right) == hashlib.sha256(NODE_PREFIX + left + right).digest()


def test_internal_node_cannot_be_presented_as_leaf():
    records = make_records(2)
    salts = make_salts(2)
    tree, root = build_merkle_tree(records, salts)
    # A 1-leaf "tree" whose leaf is the concatenation of the two children must
    # not reproduce the 2-leaf root.
    fake = {"client_id": "x", "payload": {"raw": (tree[0][0] + tree[0][1]).hex()},
            "timestamp_ms": 0, "nonce": 0, "signature": "0x" + "00" * 65}
    _, fake_root = build_merkle_tree([fake], [salts[0]])
    assert fake_root != root
    assert node_hash(tree[0][0], tree[0][1]) != hashlib.sha256(tree[0][0] + tree[0][1]).digest()


def test_record_encoding_is_unambiguous():
    base = make_records(1)[0]
    # Shifting characters between adjacent fields must change the encoding.
    a = {**base, "client_id": "ab", "payload": {"c": 1}}
    b = {**base, "client_id": "a", "payload": {"bc": 1}}
    assert encode_record(a) != encode_record(b)
    # Same numeric value with different types must not collide.
    c = {**base, "payload": {"v": 1}}
    d = {**base, "payload": {"v": "1"}}
    assert encode_record(c) != encode_record(d)


def test_salt_must_be_32_bytes():
    record = make_records(1)[0]
    with pytest.raises(ValueError):
        leaf_hash(record, b"short")


def test_salting_hides_low_entropy_values():
    # Two records identical except for salt give unrelated leaves; an attacker
    # who enumerates candidate values without the salt cannot match the leaf.
    record = make_records(1)[0]
    s1, s2 = make_salts(2)
    assert leaf_hash(record, s1) != leaf_hash(record, s2)
    unsalted_guess = hashlib.sha256(LEAF_PREFIX + encode_record(record)).digest()
    assert leaf_hash(record, s1) != unsalted_guess


# ---------------------------------------------------------------------------
# Duplicate-leaf ambiguity (CVE-2012-2459 style)
# ---------------------------------------------------------------------------
def test_duplicate_last_leaf_changes_root():
    records = make_records(3)
    salts = make_salts(3)
    _, root3 = build_merkle_tree(records, salts)
    _, root4 = build_merkle_tree(records + [records[2]], salts + [salts[2]])
    assert root3 != root4


def test_phantom_duplicate_index_is_rejected():
    records = make_records(3)
    salts = make_salts(3)
    tree3, root3 = build_merkle_tree(records, salts)
    tree4, _ = build_merkle_tree(records + [records[2]], salts + [salts[2]])
    proof = get_merkle_proof(tree4, 3)
    assert not verify_merkle_proof(records[2], salts[2], proof, root3, 3, 3)
    # even claiming leaf_count=4 against the 3-leaf root must fail
    assert not verify_merkle_proof(records[2], salts[2], proof, root3, 3, 4)


@pytest.mark.parametrize("count", [1, 2, 3, 5, 7, 20, 21])
def test_odd_levels_promote_instead_of_duplicate(count):
    records = make_records(count)
    salts = make_salts(count)
    tree, _ = build_merkle_tree(records, salts)
    for index in range(count):
        proof = get_merkle_proof(tree, index)
        assert len(proof) == expected_proof_length(index, count)
        # no sibling is ever the node itself
        assert all(len(bytes.fromhex(p.removeprefix("0x"))) == 32 for p in proof)


# ---------------------------------------------------------------------------
# Proof shape checks
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("bad_index", [-1, 3, 4, 5, 2**64])
def test_out_of_range_index_rejected(bad_index):
    records = make_records(3)
    salts = make_salts(3)
    tree, root = build_merkle_tree(records, salts)
    proof = get_merkle_proof(tree, 1)
    assert not verify_merkle_proof(records[1], salts[1], proof, root, bad_index, 3)
    with pytest.raises(ValueError):
        get_merkle_proof(tree, bad_index)


def test_index_wraparound_rejected():
    # Old implementation accepted index 5 for a 3-leaf tree (5 & 1 == 1 & 1).
    records = make_records(3)
    salts = make_salts(3)
    tree, root = build_merkle_tree(records, salts)
    proof = get_merkle_proof(tree, 1)
    assert not verify_merkle_proof(records[1], salts[1], proof, root, 5, 3)


def test_wrong_proof_length_rejected():
    records = make_records(5)
    salts = make_salts(5)
    tree, root = build_merkle_tree(records, salts)
    proof = get_merkle_proof(tree, 2)
    assert verify_merkle_proof(records[2], salts[2], proof, root, 2, 5)
    assert not verify_merkle_proof(records[2], salts[2], proof + [proof[-1]], root, 2, 5)
    assert not verify_merkle_proof(records[2], salts[2], proof[:-1], root, 2, 5)
    assert not verify_merkle_proof(records[2], salts[2], [], root, 2, 5)


def test_wrong_leaf_count_rejected():
    records = make_records(5)
    salts = make_salts(5)
    tree, root = build_merkle_tree(records, salts)
    proof = get_merkle_proof(tree, 4)
    assert verify_merkle_proof(records[4], salts[4], proof, root, 4, 5)
    for wrong in (0, 4, 6, 8):
        assert not verify_merkle_proof(records[4], salts[4], proof, root, 4, wrong)


def test_tampered_proof_element_rejected():
    records = make_records(8)
    salts = make_salts(8)
    tree, root = build_merkle_tree(records, salts)
    proof = get_merkle_proof(tree, 3)
    for i in range(len(proof)):
        raw = bytearray(bytes.fromhex(proof[i]))
        raw[0] ^= 0x01
        tampered = proof[:i] + [raw.hex()] + proof[i + 1:]
        assert not verify_merkle_proof(records[3], salts[3], tampered, root, 3, 8)


def test_malformed_proof_element_rejected():
    records = make_records(4)
    salts = make_salts(4)
    tree, root = build_merkle_tree(records, salts)
    proof = get_merkle_proof(tree, 0)
    assert not verify_merkle_proof(records[0], salts[0], ["zz"] + proof[1:], root, 0, 4)
    assert not verify_merkle_proof(records[0], salts[0], [proof[0][:10]] + proof[1:], root, 0, 4)


def test_empty_tree_rejected():
    with pytest.raises(ValueError):
        build_merkle_tree([], [])


def test_mismatched_salt_count_rejected():
    with pytest.raises(ValueError):
        build_merkle_tree(make_records(2), make_salts(1))


# ---------------------------------------------------------------------------
# Flat-hash mode uses the same unambiguous, salted leaves
# ---------------------------------------------------------------------------
def test_flat_hash_is_salted_and_count_bound():
    records = make_records(3)
    salts = make_salts(3)
    h = flat_batch_hash(records, salts)
    assert len(h) == 64
    assert flat_batch_hash(records, make_salts(3)) != h
    assert flat_batch_hash(records + [records[2]], salts + [salts[2]]) != h
    leaves = [leaf_hash(r, s) for r, s in zip(records, salts)]
    unsalted_old_style = hashlib.sha256(b"".join(leaves)).hexdigest()
    assert h != unsalted_old_style
    # flat hash differs from the Merkle root for the same leaves (domain separation)
    _, root = build_merkle_tree(records, salts)
    assert h != root
