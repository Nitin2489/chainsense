"""SQLite persistence for clients, nonces, encrypted records and batches.

Only ciphertext, salted leaf hashes and non-sensitive metadata (client ID,
nonce, timestamp, batch position) are stored in clear.

Batch state machine:
    OPEN -> SEALED -> SIGNED -> CONFIRMED
                   \\-> (revert, empty slot) -> SEALED (retry) ... -> FAILED
                   \\-> CONFLICT   (slot holds a different commitment)
"""
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from crypto.merkle import flat_hash_from_leaves, tree_from_leaves

OPEN, SEALED, SIGNED, CONFIRMED, CONFLICT, FAILED = (
    "OPEN", "SEALED", "SIGNED", "CONFIRMED", "CONFLICT", "FAILED",
)
UNRESOLVED = (SEALED, SIGNED)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS clients (
    client_id  TEXT PRIMARY KEY,
    address    TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS used_nonces (
    client_id TEXT NOT NULL,
    nonce     TEXT NOT NULL,
    used_at   REAL NOT NULL,
    PRIMARY KEY (client_id, nonce)
);
CREATE TABLE IF NOT EXISTS batches (
    batch_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    mode           TEXT NOT NULL,
    state          TEXT NOT NULL,
    target_size    INTEGER NOT NULL,
    leaf_count     INTEGER NOT NULL DEFAULT 0,
    commit_hash    TEXT,
    commit_seconds REAL,
    tx_hash        TEXT,
    raw_tx         BLOB,
    tx_nonce       INTEGER,
    gas_used       INTEGER,
    chain_latency  REAL,
    attempts       INTEGER NOT NULL DEFAULT 0,
    last_error     TEXT,
    created_at     REAL NOT NULL,
    updated_at     REAL NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS one_open_batch_per_mode
    ON batches(mode) WHERE state = 'OPEN';
CREATE TABLE IF NOT EXISTS records (
    record_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id    TEXT NOT NULL,
    nonce        TEXT NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    batch_id     INTEGER NOT NULL REFERENCES batches(batch_id),
    leaf_index   INTEGER NOT NULL,
    leaf_hash    TEXT NOT NULL,
    sealed       BLOB NOT NULL,
    received_at  REAL NOT NULL,
    UNIQUE (batch_id, leaf_index),
    UNIQUE (client_id, nonce)
);
"""


class ReplayError(Exception):
    pass


def compute_commitment(mode, leaf_hashes):
    if mode == "batch_hash":
        return flat_hash_from_leaves(leaf_hashes)
    # direct (single leaf) and batch_merkle both commit the Merkle root
    return tree_from_leaves(leaf_hashes)[1]


class Store:
    def __init__(self, db_path, batch_id_base=0):
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.fault_hook = None
        self._local = threading.local()
        self._conn().executescript(_SCHEMA)
        if batch_id_base:
            with self._tx() as db:
                row = db.execute("SELECT seq FROM sqlite_sequence WHERE name='batches'").fetchone()
                if row is None:
                    db.execute("INSERT INTO sqlite_sequence(name, seq) VALUES ('batches', ?)",
                               (int(batch_id_base),))

    # -- connection handling -------------------------------------------------
    def _conn(self):
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.db_path, timeout=30, isolation_level=None,
                                   check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=30000")
            conn.execute("PRAGMA synchronous=FULL")
            self._local.conn = conn
        return conn

    @contextmanager
    def _tx(self):
        db = self._conn()
        db.execute("BEGIN IMMEDIATE")
        try:
            yield db
        except BaseException:
            db.execute("ROLLBACK")
            raise
        else:
            db.execute("COMMIT")

    def _fault(self, point):
        if self.fault_hook:
            self.fault_hook(point)

    # -- clients -------------------------------------------------------------
    def register_client(self, client_id, address):
        with self._tx() as db:
            db.execute(
                "INSERT INTO clients(client_id, address, created_at) VALUES (?,?,?) "
                "ON CONFLICT(client_id) DO UPDATE SET address=excluded.address",
                (client_id, address, time.time()),
            )

    def get_client_address(self, client_id):
        row = self._conn().execute(
            "SELECT address FROM clients WHERE client_id=?", (client_id,)
        ).fetchone()
        return row["address"] if row else None

    # -- ingest (one atomic transaction) ---------------------------------------
    def ingest(self, *, client_id, nonce, timestamp_ms, leaf_hash_hex, seal, mode, batch_size):
        """Consume the nonce, place the record in the open batch, seal the batch
        if it is full. All-or-nothing: any failure rolls everything back.

        `seal(batch_id, leaf_index)` returns the ciphertext; it runs inside the
        transaction because the position is part of the associated data.
        """
        now = time.time()
        with self._tx() as db:
            try:
                db.execute("INSERT INTO used_nonces(client_id, nonce, used_at) VALUES (?,?,?)",
                           (client_id, str(nonce), now))
            except sqlite3.IntegrityError as exc:
                raise ReplayError("nonce already used") from exc
            self._fault("after_nonce")

            row = db.execute(
                "SELECT batch_id, leaf_count, target_size FROM batches WHERE mode=? AND state=?",
                (mode, OPEN),
            ).fetchone()
            if row is None:
                target = 1 if mode == "direct" else int(batch_size)
                cur = db.execute(
                    "INSERT INTO batches(mode, state, target_size, created_at, updated_at) "
                    "VALUES (?,?,?,?,?)", (mode, OPEN, target, now, now))
                batch_id, leaf_count = cur.lastrowid, 0
            else:
                batch_id, leaf_count, target = row["batch_id"], row["leaf_count"], row["target_size"]

            leaf_index = leaf_count
            cur = db.execute(
                "INSERT INTO records(client_id, nonce, timestamp_ms, batch_id, leaf_index, "
                "leaf_hash, sealed, received_at) VALUES (?,?,?,?,?,?,?,?)",
                (client_id, str(nonce), timestamp_ms, batch_id, leaf_index, leaf_hash_hex,
                 seal(batch_id, leaf_index), now),
            )
            record_id = cur.lastrowid
            self._fault("after_record")

            leaf_count += 1
            sealed_now = leaf_count >= target
            if sealed_now:
                leaves = [bytes.fromhex(r["leaf_hash"]) for r in db.execute(
                    "SELECT leaf_hash FROM records WHERE batch_id=? ORDER BY leaf_index",
                    (batch_id,))]
                t0 = time.perf_counter()
                commit_hash = compute_commitment(mode, leaves)
                commit_seconds = time.perf_counter() - t0
                db.execute(
                    "UPDATE batches SET leaf_count=?, state=?, commit_hash=?, commit_seconds=?, "
                    "updated_at=? WHERE batch_id=?",
                    (leaf_count, SEALED, commit_hash, commit_seconds, now, batch_id))
                self._fault("after_seal")
            else:
                db.execute("UPDATE batches SET leaf_count=?, updated_at=? WHERE batch_id=?",
                           (leaf_count, now, batch_id))
            self._fault("before_commit")

        return {"record_id": record_id, "batch_id": batch_id, "leaf_index": leaf_index,
                "sealed": sealed_now}

    # -- batch transitions -----------------------------------------------------
    def _update(self, sql, params):
        with self._tx() as db:
            return db.execute(sql, params).rowcount

    def mark_signed(self, batch_id, tx_hash, raw_tx, tx_nonce):
        """SEALED -> SIGNED. Returns False if another worker already took it."""
        return self._update(
            "UPDATE batches SET state=?, tx_hash=?, raw_tx=?, tx_nonce=?, last_error=NULL, "
            "updated_at=? WHERE batch_id=? AND state=?",
            (SIGNED, tx_hash, raw_tx, tx_nonce, time.time(), batch_id, SEALED)) == 1

    def mark_confirmed(self, batch_id, gas_used, chain_latency):
        return self._update(
            "UPDATE batches SET state=?, gas_used=?, chain_latency=?, last_error=NULL, "
            "updated_at=? WHERE batch_id=? AND state=?",
            (CONFIRMED, gas_used, chain_latency, time.time(), batch_id, SIGNED)) == 1

    def mark_conflict(self, batch_id, error):
        return self._update(
            "UPDATE batches SET state=?, last_error=?, updated_at=? WHERE batch_id=? AND state=?",
            (CONFLICT, error, time.time(), batch_id, SIGNED)) == 1

    def retry_or_fail(self, batch_id, error, max_attempts):
        """SIGNED -> SEALED (to re-sign) or FAILED once attempts are exhausted."""
        with self._tx() as db:
            row = db.execute("SELECT attempts, state FROM batches WHERE batch_id=?",
                             (batch_id,)).fetchone()
            if row is None or row["state"] != SIGNED:
                return None
            attempts = row["attempts"] + 1
            new_state = FAILED if attempts >= max_attempts else SEALED
            db.execute(
                "UPDATE batches SET state=?, attempts=?, last_error=?, tx_hash=CASE WHEN ?='FAILED' "
                "THEN tx_hash ELSE NULL END, raw_tx=NULL, tx_nonce=NULL, updated_at=? WHERE batch_id=?",
                (new_state, attempts, error, new_state, time.time(), batch_id))
            return new_state

    def set_error(self, batch_id, error):
        self._update("UPDATE batches SET last_error=?, updated_at=? WHERE batch_id=?",
                     (error, time.time(), batch_id))

    # -- queries ---------------------------------------------------------------
    def get_batch(self, batch_id):
        row = self._conn().execute("SELECT * FROM batches WHERE batch_id=?", (batch_id,)).fetchone()
        return dict(row) if row else None

    def batches_in_state(self, state):
        order = "tx_nonce" if state == SIGNED else "batch_id"
        return [dict(r) for r in self._conn().execute(
            f"SELECT * FROM batches WHERE state=? ORDER BY {order}", (state,))]

    def max_signed_nonce(self):
        row = self._conn().execute(
            "SELECT MAX(tx_nonce) AS n FROM batches WHERE state=?", (SIGNED,)).fetchone()
        return row["n"]

    def batch_records(self, batch_id):
        return [dict(r) for r in self._conn().execute(
            "SELECT * FROM records WHERE batch_id=? ORDER BY leaf_index", (batch_id,))]

    def count_records(self):
        return self._conn().execute("SELECT COUNT(*) FROM records").fetchone()[0]

    def stats(self):
        db = self._conn()
        counts = {r["state"]: r["n"] for r in db.execute(
            "SELECT state, COUNT(*) AS n FROM batches GROUP BY state")}
        open_size = db.execute(
            "SELECT COALESCE(SUM(leaf_count),0) FROM batches WHERE state=?", (OPEN,)).fetchone()[0]
        return {"batches_by_state": counts, "open_batch_size": open_size,
                "completed_batches": counts.get(CONFIRMED, 0)}
