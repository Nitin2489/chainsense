"""Gas benchmark: direct vs flat-hash vs Merkle commitments on a LOCAL Hardhat chain.

    (cd blockchain && npx hardhat compile && npx hardhat node)   # another terminal
    python benchmark_methods.py --rpc http://127.0.0.1:8545

Every synthetic record goes through the real aggregator pipeline: EIP-712
signing by a registered client, signature/timestamp/nonce checks, AES-GCM
encryption, salted leaf hashing, persistent batching and the crash-safe
committer. A fresh hardened BatchCommit is deployed for each run. Hardhat's
public dev keys are used, so the script refuses to run unless the RPC is
localhost and the chain ID is 31337.

The CSV contains only per-transaction metrics (no records, salts, hashes or keys).
"""
import argparse
import csv
import secrets
import sys
import tempfile
import time
from pathlib import Path

from eth_account import Account

from crypto.sealing import generate_key_file
from crypto.signing import sign_record
from servers import devkeys
from servers.blockchain_client import ChainClient
from servers.local_deploy import deploy_batch_commit
from servers.service import AggregatorService
from servers.settings import Settings
from servers.storage import CONFIRMED

MODES = ("direct", "batch_hash", "batch_merkle")
CSV_FIELDS = ["mode", "batch_id", "batch_size", "gas_used", "gas_per_record",
              "commit_generation_seconds", "chain_latency_seconds"]


def synthetic_payload(i):
    # Deterministic, low-entropy readings (the case salting is meant to protect).
    return {"temperature": 20 + (i % 150) / 10, "humidity": 30 + (i % 600) / 10, "sequence": i}


def run(rpc_url, records_per_mode, batch_size, out_path, client_count=20):
    from web3 import Web3
    devkeys.assert_local_host(rpc_url)  # refuse before any network access
    w3 = Web3(Web3.HTTPProvider(rpc_url))
    if not w3.is_connected():
        raise SystemExit(f"cannot reach {rpc_url}")
    chain_id = w3.eth.chain_id
    devkeys.assert_local_chain(rpc_url, chain_id)  # refuse before touching dev keys

    owner_key = devkeys.dev_key(devkeys.DEPLOYER, rpc_url, chain_id)
    agg_key = devkeys.dev_key(devkeys.AGGREGATOR, rpc_url, chain_id)
    contract = deploy_batch_commit(rpc_url, owner_key, aggregators=[Account.from_key(agg_key).address])
    chain = ChainClient(rpc_url, contract, agg_key)
    print(f"Deployed hardened BatchCommit at {contract} on chain {chain_id}")

    rows = []
    with tempfile.TemporaryDirectory(prefix="chainsense-bench-") as tmp:
        key_file = generate_key_file(Path(tmp) / "data.key")
        db_path = str(Path(tmp) / "bench.db")
        clients = [(f"bench_client_{c}", Account.create()) for c in range(client_count)]
        service = None

        for mode in MODES:
            settings = Settings(db_path=db_path, data_key_file=str(key_file), reader_token=None,
                                mode=mode, batch_size=batch_size, metrics_csv=None,
                                receipt_timeout_seconds=60)
            service = AggregatorService.build(settings, chain=chain)
            if mode == MODES[0]:
                for cid, acct in clients:
                    service.store.register_client(cid, acct.address)

            first_batch = None
            started = time.perf_counter()
            for i in range(records_per_mode):
                cid, acct = clients[i % client_count]
                payload = synthetic_payload(i)
                ts = int(time.time() * 1000)
                nonce = secrets.randbits(128)
                sig = sign_record(acct.key, service.domain, cid, payload, ts, nonce)
                res = service.submit({"client_id": cid, "payload": payload, "timestamp_ms": ts,
                                      "nonce": nonce, "signature": sig})
                first_batch = first_batch or res["batch_id"]
                if (i + 1) % 500 == 0:
                    print(f"{mode}: {i + 1}/{records_per_mode} records")
            service.committer.run_pending()
            elapsed = time.perf_counter() - started

            last_batch = res["batch_id"]
            mode_rows = []
            for bid in range(first_batch, last_batch + 1):
                b = service.store.get_batch(bid)
                if b["state"] != CONFIRMED or b["gas_used"] is None:
                    raise SystemExit(f"batch {bid} not confirmed cleanly: {b['state']} {b['last_error']}")
                mode_rows.append({
                    "mode": mode, "batch_id": bid, "batch_size": b["leaf_count"],
                    "gas_used": b["gas_used"], "gas_per_record": b["gas_used"] / b["leaf_count"],
                    "commit_generation_seconds": b["commit_seconds"],
                    "chain_latency_seconds": b["chain_latency"],
                })
            assert sum(r["batch_size"] for r in mode_rows) == records_per_mode
            rows.extend(mode_rows)
            print(f"{mode}: {len(mode_rows)} transactions, end-to-end {elapsed:.1f}s")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        w.writeheader()
        w.writerows(rows)
    print(f"\nSaved raw results to: {out_path.resolve()}")

    print("\n=== SUMMARY ===")
    for mode in MODES:
        sel = [r for r in rows if r["mode"] == mode]
        recs = sum(r["batch_size"] for r in sel)
        gas = sum(r["gas_used"] for r in sel)
        print(f"{mode}: transactions={len(sel)}, records={recs}, total_gas={gas:,}, "
              f"gas_per_record={gas / recs:.2f}")
    return rows


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--rpc", default="http://127.0.0.1:8545")
    p.add_argument("--records", type=int, default=2000)
    p.add_argument("--batch-size", type=int, default=20)
    p.add_argument("--out", type=Path, default=Path("logs/benchmarks/benchmark_results.csv"))
    a = p.parse_args(argv)
    run(a.rpc, a.records, a.batch_size, a.out)


if __name__ == "__main__":
    sys.exit(main())
