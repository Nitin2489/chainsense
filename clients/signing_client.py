"""Shared helpers for simulated clients: load a key file and submit signed records."""
import secrets
import time
from pathlib import Path

import requests

from crypto.signing import SigningDomain, sign_record


def load_client_key(path) -> str:
    return "0x" + Path(path).expanduser().read_text().strip().removeprefix("0x")


def fetch_domain(server_url) -> SigningDomain:
    d = requests.get(f"{server_url}/domain", timeout=10).json()
    return SigningDomain(d["chain_id"], d["contract_address"], d["aggregator_address"])


def signed_body(private_key, domain, client_id, payload):
    timestamp_ms = int(time.time() * 1000)
    nonce = secrets.randbits(128)
    return {
        "client_id": client_id,
        "payload": payload,
        "timestamp_ms": timestamp_ms,
        "nonce": nonce,
        "signature": sign_record(private_key, domain, client_id, payload, timestamp_ms, nonce),
    }
