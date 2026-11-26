"""Run every client whose key is in --key-dir (see scripts/register_client.py).

    python -m clients.multi_client_runner
"""
import argparse
import random
import threading
import time
from pathlib import Path

import requests

from clients.signing_client import fetch_domain, load_client_key, signed_body

DEFAULT_KEY_DIR = Path("~/.config/chainsense/clients").expanduser()


def generate_payload():
    return {
        "temperature": random.uniform(20, 40),
        "noise": random.uniform(30, 90),
        "humidity": random.uniform(30, 80),
    }


def client_worker(server, domain, client_id, key, interval):
    print(f"Client started: {client_id}")
    while True:
        try:
            r = requests.post(f"{server}/submit",
                              json=signed_body(key, domain, client_id, generate_payload()), timeout=30)
            print(f"{client_id} -> {r.status_code}")
        except requests.RequestException as exc:
            print(f"{client_id} failed: {type(exc).__name__}")
        time.sleep(interval)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--key-dir", type=Path, default=DEFAULT_KEY_DIR)
    p.add_argument("--server", default="http://127.0.0.1:8000")
    p.add_argument("--interval", type=float, default=2.0)
    a = p.parse_args()

    domain = fetch_domain(a.server)
    keys = sorted(a.key_dir.expanduser().glob("*.key"))
    if not keys:
        raise SystemExit(f"no client keys in {a.key_dir}; run scripts/register_client.py first")
    for path in keys:
        t = threading.Thread(target=client_worker, daemon=True,
                             args=(a.server, domain, path.stem, load_client_key(path), a.interval))
        t.start()
    while True:
        time.sleep(1)


if __name__ == "__main__":
    main()
