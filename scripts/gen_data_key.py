"""Create the aggregator's AES-256-GCM data key (0600) outside the repository.

    python scripts/gen_data_key.py ~/.config/chainsense/data.key
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from crypto.sealing import generate_key_file  # noqa: E402

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("path")
    path = generate_key_file(p.parse_args().path)
    print(f"Wrote new data key to {path}. Set MCS_DATA_KEY_FILE={path}")
