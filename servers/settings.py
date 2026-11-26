import os
from dataclasses import dataclass
from typing import Optional

VALID_MODES = ("direct", "batch_hash", "batch_merkle")


@dataclass
class Settings:
    db_path: str = "data/chainsense.db"
    data_key_file: Optional[str] = None
    reader_token: Optional[str] = None
    mode: str = "batch_merkle"
    batch_size: int = 20
    max_clock_skew_seconds: float = 300.0
    receipt_timeout_seconds: float = 30.0
    max_commit_attempts: int = 5
    metrics_csv: Optional[str] = "logs/experiments.csv"
    rpc_url: str = "http://127.0.0.1:8545"
    contract_address: Optional[str] = None
    private_key: Optional[str] = None
    batch_id_base: int = 0

    def __post_init__(self):
        if self.mode not in VALID_MODES:
            raise ValueError(f"mode must be one of {VALID_MODES}")
        if self.batch_size < 1:
            raise ValueError("batch_size must be >= 1")

    @classmethod
    def from_env(cls):
        env = os.environ
        return cls(
            db_path=env.get("MCS_DB_PATH", "data/chainsense.db"),
            data_key_file=env.get("MCS_DATA_KEY_FILE") or None,
            reader_token=env.get("MCS_READER_TOKEN") or None,
            mode=env.get("MCS_MODE", "batch_merkle"),
            batch_size=int(env.get("MCS_BATCH_SIZE", "20")),
            max_clock_skew_seconds=float(env.get("MCS_MAX_CLOCK_SKEW_SECONDS", "300")),
            receipt_timeout_seconds=float(env.get("MCS_RECEIPT_TIMEOUT_SECONDS", "30")),
            max_commit_attempts=int(env.get("MCS_MAX_COMMIT_ATTEMPTS", "5")),
            metrics_csv=env.get("MCS_METRICS_CSV", "logs/experiments.csv") or None,
            rpc_url=env.get("MCS_RPC_URL", "http://127.0.0.1:8545"),
            contract_address=(env.get("MCS_CONTRACT_ADDRESS") or "").strip() or None,
            private_key=(env.get("MCS_PRIVATE_KEY") or "").strip() or None,
            batch_id_base=int(env.get("MCS_BATCH_ID_BASE", "0")),
        )
