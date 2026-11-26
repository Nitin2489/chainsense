"""Drives sealed batches onto the chain and recovers after crashes.

Invariants
* The signed transaction (raw bytes, hash, account nonce) is persisted
  (state SIGNED) *before* it is broadcast, so a crash can never lose track of a
  transaction that may already be on the network.
* Recovery never signs a second transaction for a batch while its first one is
  mined, pending, or still re-broadcastable.
* A batch is CONFIRMED only if the on-chain slot matches its commit hash,
  leaf count and mode. A filled slot that does not match is a CONFLICT.
* The contract is write-once, so even a stray duplicate send cannot overwrite
  or double-count a batch; a revert on a filled slot just triggers a re-read.
"""
import logging
import threading
import time

from servers.blockchain_client import NonceTooLow
from servers.storage import CONFLICT, SEALED, SIGNED

log = logging.getLogger("chainsense.committer")


def slot_matches(batch, slot):
    return (
        slot is not None
        and slot["commit_hash"].lower() == batch["commit_hash"].lower()
        and int(slot["batch_size"]) == int(batch["leaf_count"])
        and slot["mode"] == batch["mode"]
    )


class Committer:
    def __init__(self, store, chain, *, receipt_timeout=30.0, max_attempts=5,
                 on_confirmed=None, crash_hook=None):
        self.store = store
        self.chain = chain
        self.receipt_timeout = receipt_timeout
        self.max_attempts = max_attempts
        self.on_confirmed = on_confirmed
        self.crash_hook = crash_hook
        self._lock = threading.Lock()

    def _crash(self, point):
        if self.crash_hook:
            self.crash_hook(point)

    # -- entry point -------------------------------------------------------------
    def run_pending(self, blocking=True):
        """Resolve SIGNED batches (in nonce order), then send SEALED ones."""
        if not self._lock.acquire(blocking=blocking):
            return False
        try:
            for batch in self.store.batches_in_state(SIGNED):
                self._resolve_signed(batch)
            for batch in self.store.batches_in_state(SEALED):
                self._send(batch["batch_id"])
            return True
        finally:
            self._lock.release()

    # -- SEALED -> SIGNED -> broadcast -----------------------------------------------
    def _next_nonce(self):
        chain_nonce = self.chain.pending_nonce()
        stored = self.store.max_signed_nonce()
        return max(chain_nonce, stored + 1) if stored is not None else chain_nonce

    def _send(self, batch_id):
        self._crash("before_sign")
        with self.chain.tx_lock:
            batch = self.store.get_batch(batch_id)
            if batch is None or batch["state"] != SEALED:
                return  # another worker took it
            nonce = self._next_nonce()
            tx_hash, raw = self.chain.sign_commit(
                batch_id, batch["commit_hash"], batch["leaf_count"], batch["mode"], nonce)
            self._crash("after_sign")
            if not self.store.mark_signed(batch_id, tx_hash, raw, nonce):
                return  # lost the race; this signature is discarded, never broadcast
            self._crash("after_persist_signed")
            started = time.perf_counter()
            try:
                self.chain.broadcast(raw)
            except NonceTooLow:
                log.warning("batch %s: nonce %s already used; will resolve", batch_id, nonce)
            except Exception as exc:
                log.warning("batch %s: broadcast failed (%s); will retry", batch_id, type(exc).__name__)
                self.store.set_error(batch_id, f"broadcast failed: {type(exc).__name__}")
                return
            self._crash("after_broadcast")

        receipt = self.chain.wait_receipt(tx_hash, self.receipt_timeout)
        self._crash("after_receipt")
        if receipt is None:
            log.warning("batch %s: no receipt within %ss; left SIGNED", batch_id, self.receipt_timeout)
            self.store.set_error(batch_id, "receipt timeout")
            return
        self._finalize(self.store.get_batch(batch_id), receipt, time.perf_counter() - started)

    # -- SIGNED recovery -----------------------------------------------------------
    def _resolve_signed(self, batch):
        batch_id, tx_hash = batch["batch_id"], batch["tx_hash"]
        receipt = self.chain.get_receipt(tx_hash)
        if receipt is not None:
            self._finalize(batch, receipt, batch.get("chain_latency"))
            return

        if self.chain.tx_known(tx_hash):
            # Still pending in the mempool: wait, never resend.
            receipt = self.chain.wait_receipt(tx_hash, self.receipt_timeout)
            if receipt is None:
                self.store.set_error(batch_id, "transaction still pending")
                return
            self._finalize(batch, receipt, None)
            return

        with self.chain.tx_lock:
            slot = self.chain.get_batch(batch_id)
            if slot is not None:
                if slot_matches(batch, slot):
                    self._confirm(batch, None, None)
                else:
                    self._conflict(batch, "on-chain slot holds a different commitment")
                return
            if self.chain.latest_nonce() > batch["tx_nonce"]:
                # Our nonce was consumed by another transaction and ours was
                # never mined; the signed bytes can never be included. Re-sign.
                self.store.retry_or_fail(batch_id, "nonce consumed by another transaction",
                                         self.max_attempts)
                return
            # Unknown to the node (never sent, or dropped): re-send the exact
            # same signed bytes; same hash, same nonce, so no duplicate possible.
            started = time.perf_counter()
            try:
                self.chain.broadcast(batch["raw_tx"])
            except NonceTooLow:
                pass
            except Exception as exc:
                self.store.set_error(batch_id, f"rebroadcast failed: {type(exc).__name__}")
                return
        receipt = self.chain.wait_receipt(tx_hash, self.receipt_timeout)
        if receipt is None:
            self.store.set_error(batch_id, "receipt timeout after rebroadcast")
            return
        self._finalize(batch, receipt, time.perf_counter() - started)

    # -- outcome -----------------------------------------------------------------
    def _finalize(self, batch, receipt, latency):
        slot = self.chain.get_batch(batch["batch_id"])
        if slot_matches(batch, slot):
            gas = receipt["gas_used"] if receipt["status"] == 1 else None
            self._confirm(batch, gas, latency if receipt["status"] == 1 else None)
        elif slot is not None:
            self._conflict(batch, "on-chain slot holds a different commitment")
        else:
            state = self.store.retry_or_fail(batch["batch_id"], "transaction reverted",
                                             self.max_attempts)
            log.warning("batch %s: transaction reverted with empty slot -> %s",
                        batch["batch_id"], state)

    def _confirm(self, batch, gas, latency):
        if self.store.mark_confirmed(batch["batch_id"], gas, latency):
            log.info("batch %s confirmed mode=%s leaves=%s gas=%s",
                     batch["batch_id"], batch["mode"], batch["leaf_count"], gas)
            if self.on_confirmed:
                try:
                    self.on_confirmed(self.store.get_batch(batch["batch_id"]))
                except Exception as exc:
                    log.warning("metrics callback failed: %s", type(exc).__name__)

    def _conflict(self, batch, reason):
        self.store.mark_conflict(batch["batch_id"], reason)
        log.error("batch %s: %s", batch["batch_id"], reason)


__all__ = ["Committer", "slot_matches", "CONFLICT"]
