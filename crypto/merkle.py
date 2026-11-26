"""Salted, domain-separated SHA-256 Merkle tree.

* leaf  = SHA256(0x00 || salt(32) || encode_record(record))
* node  = SHA256(0x01 || left(32) || right(32))
* flat  = SHA256(0x02 || uint32(count) || leaf_0 || ... || leaf_n-1)

An odd node at the end of a level is promoted unchanged to the next level
(RFC 6962 style) instead of being paired with itself, so [a, b, c] and
[a, b, c, c] have different roots. Verifiers must know the leaf count; the
index is range-checked and the proof length must equal the exact path length
for (index, leaf_count).
"""
import hashlib

from crypto.records import encode_record

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
FLAT_PREFIX = b"\x02"
SALT_BYTES = 32
HASH_BYTES = 32


def _check_salt(salt: bytes) -> None:
    if not isinstance(salt, (bytes, bytearray)) or len(salt) != SALT_BYTES:
        raise ValueError("salt must be exactly 32 bytes")


def leaf_hash(record: dict, salt: bytes) -> bytes:
    _check_salt(salt)
    return hashlib.sha256(LEAF_PREFIX + bytes(salt) + encode_record(record)).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    if len(left) != HASH_BYTES or len(right) != HASH_BYTES:
        raise ValueError("child hashes must be 32 bytes")
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def tree_from_leaves(leaves):
    """Build all levels from 32-byte leaf hashes. Returns (levels, root_hex)."""
    if not leaves:
        raise ValueError("cannot build a Merkle tree with no leaves")
    for leaf in leaves:
        if len(leaf) != HASH_BYTES:
            raise ValueError("leaf hashes must be 32 bytes")

    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        level = levels[-1]
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(node_hash(level[i], level[i + 1]))
            else:
                nxt.append(level[i])  # promote, never duplicate
        levels.append(nxt)
    return levels, levels[-1][0].hex()


def build_merkle_tree(records, salts):
    if len(records) != len(salts):
        raise ValueError("records and salts must have the same length")
    return tree_from_leaves([leaf_hash(r, s) for r, s in zip(records, salts)])


def flat_batch_hash(records, salts) -> str:
    if len(records) != len(salts):
        raise ValueError("records and salts must have the same length")
    return flat_hash_from_leaves([leaf_hash(r, s) for r, s in zip(records, salts)])


def flat_hash_from_leaves(leaves) -> str:
    if not leaves:
        raise ValueError("cannot hash an empty batch")
    return hashlib.sha256(
        FLAT_PREFIX + len(leaves).to_bytes(4, "big") + b"".join(leaves)
    ).hexdigest()


def expected_proof_length(index: int, leaf_count: int) -> int:
    if leaf_count <= 0 or index < 0 or index >= leaf_count:
        raise ValueError("index out of range")
    length = 0
    n = leaf_count
    while n > 1:
        if (index ^ 1) < n:
            length += 1
        index //= 2
        n = (n + 1) // 2
    return length


def get_merkle_proof(tree, index):
    if not tree or not isinstance(index, int) or index < 0 or index >= len(tree[0]):
        raise ValueError("Invalid Merkle tree or leaf index")
    proof = []
    for level in tree[:-1]:
        sibling = index ^ 1
        if sibling < len(level):
            proof.append(level[sibling].hex())
        index //= 2
    return proof


def _parse_hash(value) -> bytes:
    raw = bytes.fromhex(value.removeprefix("0x")) if isinstance(value, str) else bytes(value)
    if len(raw) != HASH_BYTES:
        raise ValueError("hash must be 32 bytes")
    return raw


def verify_merkle_proof(record, salt, proof, root, index, leaf_count) -> bool:
    try:
        if isinstance(index, bool) or not isinstance(index, int):
            return False
        if isinstance(leaf_count, bool) or not isinstance(leaf_count, int):
            return False
        if leaf_count <= 0 or index < 0 or index >= leaf_count:
            return False
        if len(proof) != expected_proof_length(index, leaf_count):
            return False
        siblings = [_parse_hash(p) for p in proof]
        expected_root = _parse_hash(root)
        current = leaf_hash(record, salt)
    except (ValueError, TypeError, KeyError):
        return False

    n = leaf_count
    it = iter(siblings)
    while n > 1:
        if (index ^ 1) < n:
            sibling = next(it)
            current = node_hash(current, sibling) if index % 2 == 0 else node_hash(sibling, current)
        index //= 2
        n = (n + 1) // 2
    return current == expected_root
