import csv
import json
import logging
import os
import re
import secrets
import time

from crypto.merkle import get_merkle_proof, leaf_hash, tree_from_leaves, verify_merkle_proof
from crypto.records import MAX_UINT256, canonical_json
from crypto.sealing import IntegrityError, RecordCipher, load_key_file, record_aad
from crypto.signing import SigningDomain, recover_signer
from servers.committer import Committer
from servers.storage import CONFIRMED, OPEN, ReplayError, Store

log = logging.getLogger("chainsense.service")

CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
SIGNATURE_RE = re.compile(r"^0x[0-9a-fA-F]{130}$")
MAX_PAYLOAD_BYTES = 4096


class ApiError(Exception):
    def __init__(self, status, error, **extra):
        super().__init__(error)
        self.status = status
        self.body = {"error": error, **extra}


def validate_submission(body):
    """Strict schema check. Raises ApiError(422) without echoing input."""
    if not isinstance(body, dict):
        raise ApiError(422, "invalid submission")
    expected = {"client_id", "payload", "timestamp_ms", "nonce", "signature"}
    if set(body) != expected:
        raise ApiError(422, "invalid submission fields")
    cid, payload, ts, nonce, sig = (body[k] for k in
                                    ("client_id", "payload", "timestamp_ms", "nonce", "signature"))
    if not isinstance(cid, str) or not CLIENT_ID_RE.match(cid):
        raise ApiError(422, "invalid client_id")
    if not isinstance(payload, dict):
        raise ApiError(422, "payload must be an object")
    try:
        if len(canonical_json(payload)) > MAX_PAYLOAD_BYTES:
            raise ApiError(422, "payload too large")
    except ValueError:
        raise ApiError(422, "payload is not canonical JSON") from None
    for name, val, hi in (("timestamp_ms", ts, 2**64 - 1), ("nonce", nonce, MAX_UINT256)):
        if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > hi:
            raise ApiError(422, f"invalid {name}")
    if not isinstance(sig, str) or not SIGNATURE_RE.match(sig):
        raise ApiError(422, "invalid signature encoding")
    return cid, payload, ts, nonce, sig


class MetricsCsv:
    HEADER = ["timestamp", "mode", "batch_id", "batch_size", "commit_time",
              "chain_latency", "gas_used", "gas_per_record"]

    def __init__(self, path):
        self.path = path

    def __call__(self, batch):
        if not self.path:
            return
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        new = not os.path.isfile(self.path)
        gas = batch["gas_used"]
        with open(self.path, "a", newline="") as f:
            w = csv.writer(f)
            if new:
                w.writerow(self.HEADER)
            w.writerow([time.time(), batch["mode"], batch["batch_id"], batch["leaf_count"],
                        batch["commit_seconds"], batch["chain_latency"], gas,
                        (gas / batch["leaf_count"]) if gas else ""])


class AggregatorService:
    def __init__(self, *, store, cipher, chain, settings):
        self.store = store
        self.cipher = cipher
        self.chain = chain
        self.settings = settings
        self.domain = SigningDomain(chain.chain_id, chain.contract_address, chain.address)
        self.committer = Committer(
            store, chain,
            receipt_timeout=settings.receipt_timeout_seconds,
            max_attempts=settings.max_commit_attempts,
            on_confirmed=MetricsCsv(settings.metrics_csv),
        )
        self.auto_commit = True
        self.clock = time.time

    @classmethod
    def build(cls, settings, chain=None):
        if chain is None:
            from servers.blockchain_client import ChainClient
            chain = ChainClient.from_settings(settings)
        store = Store(settings.db_path, batch_id_base=settings.batch_id_base)
        cipher = RecordCipher(load_key_file(settings.data_key_file))
        return cls(store=store, cipher=cipher, chain=chain, settings=settings)

    # -- recovery ----------------------------------------------------------------
    def recover(self):
        try:
            self.committer.run_pending()
        except Exception as exc:
            log.error("startup recovery incomplete: %s", type(exc).__name__)

    # -- submit ------------------------------------------------------------------
    def submit(self, body):
        client_id, payload, timestamp_ms, nonce, signature = validate_submission(body)

        address = self.store.get_client_address(client_id)
        if address is None:
            raise ApiError(401, "unknown client")
        signer = recover_signer(self.domain, client_id, payload, timestamp_ms, nonce, signature)
        if signer is None or signer.lower() != address.lower():
            raise ApiError(401, "invalid signature")

        skew_ms = self.settings.max_clock_skew_seconds * 1000
        if abs(self.clock() * 1000 - timestamp_ms) > skew_ms:
            raise ApiError(400, "stale or future timestamp")

        record = {"client_id": client_id, "payload": payload, "timestamp_ms": timestamp_ms,
                  "nonce": nonce, "signature": signature}
        salt = secrets.token_bytes(32)
        leaf = leaf_hash(record, salt).hex()
        inner = canonical_json({"payload": payload, "salt": salt.hex(), "signature": signature})

        def seal(batch_id, leaf_index):
            return self.cipher.seal(inner, record_aad(client_id, nonce, batch_id, leaf_index))

        try:
            placed = self.store.ingest(
                client_id=client_id, nonce=nonce, timestamp_ms=timestamp_ms,
                leaf_hash_hex=leaf, seal=seal, mode=self.settings.mode,
                batch_size=self.settings.batch_size)
        except ReplayError:
            raise ApiError(409, "nonce already used") from None

        if placed["sealed"] and self.auto_commit:
            try:
                self.committer.run_pending(blocking=False)
            except Exception as exc:
                # The record is durable; the batch stays SEALED/SIGNED for retry.
                log.warning("commit deferred for batch %s: %s", placed["batch_id"], type(exc).__name__)

        return {"status": "accepted", "record_id": placed["record_id"],
                "batch_id": placed["batch_id"], "leaf_index": placed["leaf_index"]}

    # -- reads -------------------------------------------------------------------
    def _open_record(self, row):
        aad = record_aad(row["client_id"], int(row["nonce"]), row["batch_id"], row["leaf_index"])
        inner = json.loads(self.cipher.open(row["sealed"], aad))
        record = {"client_id": row["client_id"], "payload": inner["payload"],
                  "timestamp_ms": row["timestamp_ms"], "nonce": int(row["nonce"]),
                  "signature": inner["signature"]}
        return record, bytes.fromhex(inner["salt"])

    def _load(self, batch_id, record_index):
        batch = self.store.get_batch(batch_id)
        if batch is None or batch["state"] == OPEN and batch["leaf_count"] == 0:
            raise ApiError(404, "Invalid batch ID")
        if not isinstance(record_index, int) or record_index < 0 or record_index >= batch["leaf_count"]:
            raise ApiError(404, "Invalid record index")
        return batch

    def verify(self, batch_id, record_index):
        batch = self._load(batch_id, record_index)
        if batch["mode"] != "batch_merkle":
            raise ApiError(400, "Verification only valid for Merkle mode")
        if batch["state"] != CONFIRMED:
            raise ApiError(409, "Batch not confirmed on-chain", valid=False, state=batch["state"])

        try:
            slot = self.chain.get_batch(batch_id)
        except Exception as exc:
            log.warning("chain lookup failed for batch %s: %s", batch_id, type(exc).__name__)
            raise ApiError(503, "Unable to retrieve blockchain commitment", valid=False) from None
        if slot is None:
            return {"valid": False, "error": "No blockchain commitment found"}
        if int(slot["batch_size"]) != batch["leaf_count"]:
            return {"valid": False, "error": "On-chain batch size mismatch"}
        if slot["mode"] != batch["mode"]:
            return {"valid": False, "error": "On-chain mode mismatch"}

        rows = self.store.batch_records(batch_id)
        tree, local_root = tree_from_leaves([bytes.fromhex(r["leaf_hash"]) for r in rows])
        on_chain_root = slot["commit_hash"].removeprefix("0x").lower()
        if local_root != on_chain_root:
            return {"valid": False,
                    "error": "Local Merkle root does not match blockchain commitment"}

        try:
            record, salt = self._open_record(rows[record_index])
        except (IntegrityError, ValueError, KeyError):
            log.warning("integrity check failed for batch %s index %s", batch_id, record_index)
            return {"valid": False, "error": "Record integrity check failed"}

        proof = get_merkle_proof(tree, record_index)
        valid = verify_merkle_proof(record, salt, proof, on_chain_root, record_index,
                                    int(slot["batch_size"]))
        return {"valid": valid, "batch_id": batch_id, "record_index": record_index,
                "root": on_chain_root, "proof_length": len(proof),
                "leaf_count": batch["leaf_count"], "blockchain_verified": True}

    def proof(self, batch_id, record_index):
        batch = self._load(batch_id, record_index)
        if batch["state"] == OPEN:
            raise ApiError(409, "Batch not sealed yet")
        rows = self.store.batch_records(batch_id)
        try:
            record, salt = self._open_record(rows[record_index])
        except (IntegrityError, ValueError, KeyError):
            raise ApiError(409, "Record integrity check failed") from None
        leaves = [bytes.fromhex(r["leaf_hash"]) for r in rows]
        out = {"batch_id": batch_id, "record_index": record_index, "mode": batch["mode"],
               "state": batch["state"], "leaf_count": batch["leaf_count"],
               "commit_hash": batch["commit_hash"], "record": record, "salt": salt.hex()}
        if batch["mode"] == "batch_hash":
            out["batch_leaves"] = [l.hex() for l in leaves]
        else:
            tree, _ = tree_from_leaves(leaves)
            out["proof"] = get_merkle_proof(tree, record_index)
        return out

    def stats(self):
        return {"mode": self.settings.mode, **self.store.stats()}
