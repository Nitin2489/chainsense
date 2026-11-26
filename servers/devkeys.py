"""Hardhat's publicly known development keys, and a guard that refuses to use
them anywhere other than a local Hardhat chain.

These keys are published in Hardhat's documentation (mnemonic
"test test test test test test test test test test test junk"). Anyone can
spend funds sent to them on a public network.
"""
from urllib.parse import urlparse

LOCAL_CHAIN_IDS = frozenset({31337})
LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

HARDHAT_DEV_KEYS = (
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
    "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
    "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
)

DEPLOYER = 0
AGGREGATOR = 1
OUTSIDER = 2


class NonLocalChainError(RuntimeError):
    pass


def _normalize(key: str) -> str:
    return "0x" + key.strip().lower().removeprefix("0x")


def is_dev_key(private_key) -> bool:
    if not private_key:
        return False
    return _normalize(private_key) in HARDHAT_DEV_KEYS


def assert_local_host(rpc_url: str) -> None:
    """Checked before any network access."""
    host = (urlparse(rpc_url).hostname or "").lower()
    if host not in LOCAL_HOSTS:
        raise NonLocalChainError(
            f"Hardhat dev keys may only be used with a localhost RPC (got host {host!r})"
        )


def assert_local_chain(rpc_url: str, chain_id: int) -> None:
    assert_local_host(rpc_url)
    if chain_id not in LOCAL_CHAIN_IDS:
        raise NonLocalChainError(
            f"Hardhat dev keys may only be used on chain ID 31337 (got {chain_id})"
        )


def dev_key(index: int, rpc_url: str, chain_id: int) -> str:
    """Return a Hardhat dev key only after confirming the chain is local."""
    assert_local_chain(rpc_url, chain_id)
    return HARDHAT_DEV_KEYS[index]
