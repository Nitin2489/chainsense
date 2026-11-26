"""Create secp256k1 client keys (outside the repo) and register their addresses.

    python scripts/register_client.py --count 20
    python scripts/register_client.py --client-id phone_17 --address 0xABC...   # existing key

Private keys are written to --key-dir (default ~/.config/chainsense/clients),
one <client_id>.key file per client, mode 0600. Only the public address is
stored in the aggregator database.
"""
import argparse
import os
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from eth_account import Account  # noqa: E402

from crypto.sealing import REPO_ROOT, _inside  # noqa: E402
from servers.service import CLIENT_ID_RE  # noqa: E402
from servers.storage import Store  # noqa: E402

DEFAULT_KEY_DIR = Path("~/.config/chainsense/clients").expanduser()


def write_key(key_dir: Path, client_id: str) -> str:
    key_dir = key_dir.expanduser().resolve()
    if _inside(key_dir, REPO_ROOT):
        raise SystemExit("Refusing to write client keys inside the repository")
    key_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    acct = Account.create()
    fd = os.open(key_dir / f"{client_id}.key", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(bytes(acct.key).hex() + "\n")
    return acct.address


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", default=os.getenv("MCS_DB_PATH", "data/chainsense.db"))
    p.add_argument("--key-dir", type=Path, default=DEFAULT_KEY_DIR)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--count", type=int, help="create N new clients with random IDs")
    g.add_argument("--client-id")
    p.add_argument("--address", help="register an existing public address instead of creating a key")
    a = p.parse_args()

    store = Store(a.db)
    ids = ([a.client_id] if a.client_id else [f"client_{secrets.token_hex(4)}" for _ in range(a.count)])
    for cid in ids:
        if not CLIENT_ID_RE.match(cid):
            raise SystemExit(f"invalid client id {cid!r}")
        address = a.address if a.address else write_key(a.key_dir, cid)
        store.register_client(cid, address)
        print(f"registered {cid} -> {address}")


if __name__ == "__main__":
    main()
