"""EIP-712 record signatures (secp256k1).

The signed message binds: client ID, SHA-256 of the canonical payload,
timestamp (ms), nonce, the aggregator's address, and - through the EIP-712
domain - the chain ID and the BatchCommit contract address.
"""
from dataclasses import dataclass

from eth_account import Account
from eth_account.messages import encode_typed_data
from eth_utils import to_checksum_address

from crypto.records import payload_digest

DOMAIN_NAME = "ChainSense"
DOMAIN_VERSION = "1"

_TYPES = {
    "EIP712Domain": [
        {"name": "name", "type": "string"},
        {"name": "version", "type": "string"},
        {"name": "chainId", "type": "uint256"},
        {"name": "verifyingContract", "type": "address"},
    ],
    "SensingRecord": [
        {"name": "clientId", "type": "string"},
        {"name": "payloadHash", "type": "bytes32"},
        {"name": "timestampMs", "type": "uint64"},
        {"name": "nonce", "type": "uint256"},
        {"name": "aggregator", "type": "address"},
    ],
}


@dataclass(frozen=True)
class SigningDomain:
    chain_id: int
    contract_address: str
    aggregator_address: str

    def as_dict(self):
        return {
            "chain_id": self.chain_id,
            "contract_address": to_checksum_address(self.contract_address),
            "aggregator_address": to_checksum_address(self.aggregator_address),
        }


def _typed_data(domain: SigningDomain, client_id, payload, timestamp_ms, nonce):
    return {
        "types": _TYPES,
        "primaryType": "SensingRecord",
        "domain": {
            "name": DOMAIN_NAME,
            "version": DOMAIN_VERSION,
            "chainId": domain.chain_id,
            "verifyingContract": to_checksum_address(domain.contract_address),
        },
        "message": {
            "clientId": client_id,
            "payloadHash": payload_digest(payload),
            "timestampMs": timestamp_ms,
            "nonce": nonce,
            "aggregator": to_checksum_address(domain.aggregator_address),
        },
    }


def sign_record(private_key, domain, client_id, payload, timestamp_ms, nonce) -> str:
    signable = encode_typed_data(
        full_message=_typed_data(domain, client_id, payload, timestamp_ms, nonce)
    )
    signed = Account.sign_message(signable, private_key)
    return "0x" + bytes(signed.signature).hex()


def recover_signer(domain, client_id, payload, timestamp_ms, nonce, signature):
    """Return the checksum address that produced `signature`, or None."""
    try:
        sig = bytes.fromhex(signature.removeprefix("0x"))
        if len(sig) != 65:
            return None
        signable = encode_typed_data(
            full_message=_typed_data(domain, client_id, payload, timestamp_ms, nonce)
        )
        return Account.recover_message(signable, signature=sig)
    except Exception:
        return None
