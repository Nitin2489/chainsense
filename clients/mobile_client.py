"""Single simulated client. Register it first with scripts/register_client.py.

    python -m clients.mobile_client --client-id client_ab12cd34
"""
import argparse
import random
import time
from pathlib import Path

import requests

from clients.signing_client import fetch_domain, load_client_key, signed_body

DEFAULT_KEY_DIR = Path("~/.config/chainsense/clients").expanduser()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--client-id", required=True)
    p.add_argument("--key-dir", type=Path, default=DEFAULT_KEY_DIR)
    p.add_argument("--server", default="http://127.0.0.1:8000")
    p.add_argument("--interval", type=float, default=2.0)
    a = p.parse_args()

    key = load_client_key(a.key_dir / f"{a.client_id}.key")
    domain = fetch_domain(a.server)
    print("Client started:", a.client_id)
    while True:
        payload = {"temperature": random.uniform(20, 40), "noise": random.uniform(50, 90)}
        try:
            r = requests.post(f"{a.server}/submit", json=signed_body(key, domain, a.client_id, payload),
                              timeout=30)
            print(a.client_id, r.status_code)
        except requests.RequestException as exc:
            print(a.client_id, "request failed:", type(exc).__name__)
        time.sleep(a.interval)


if __name__ == "__main__":
    main()
