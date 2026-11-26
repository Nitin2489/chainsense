"""Deploy BatchCommit from the Hardhat build artifact (run `npx hardhat compile`
in blockchain/ first). Used by tests and the benchmark on a local chain."""
import json
from pathlib import Path

from web3 import Web3

from servers import devkeys

ARTIFACT = (Path(__file__).resolve().parent.parent / "blockchain" / "artifacts" / "contracts"
            / "BatchCommit.sol" / "BatchCommit.json")


def _w3_and_account(rpc_url, private_key):
    if devkeys.is_dev_key(private_key):
        from urllib.parse import urlparse
        host = (urlparse(rpc_url).hostname or "").lower()
        if host not in devkeys.LOCAL_HOSTS:
            raise devkeys.NonLocalChainError(
                f"Hardhat dev keys may only be used with a localhost RPC (got host {host!r})")
    w3 = Web3(Web3.HTTPProvider(rpc_url))
    if devkeys.is_dev_key(private_key):
        devkeys.assert_local_chain(rpc_url, w3.eth.chain_id)
    return w3, w3.eth.account.from_key(private_key)


def _send(w3, acct, call):
    """`call` is a contract constructor or function call object."""
    txn = call.build_transaction({
        "from": acct.address,
        "nonce": w3.eth.get_transaction_count(acct.address, "pending"),
        "chainId": w3.eth.chain_id,
        "gasPrice": max(w3.eth.gas_price, Web3.to_wei(1, "gwei")),
    })
    signed = acct.sign_transaction(txn)
    receipt = w3.eth.wait_for_transaction_receipt(w3.eth.send_raw_transaction(signed.raw_transaction))
    if receipt.status != 1:
        raise RuntimeError("transaction reverted")
    return receipt


def deploy_batch_commit(rpc_url, owner_key, aggregators=()):
    w3, acct = _w3_and_account(rpc_url, owner_key)
    artifact = json.loads(ARTIFACT.read_text())
    factory = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
    receipt = _send(w3, acct, factory.constructor())
    address = receipt.contractAddress
    for agg in aggregators:
        set_aggregator(rpc_url, owner_key, address, agg, True)
    return address


def set_aggregator(rpc_url, owner_key, contract_address, aggregator, allowed):
    w3, acct = _w3_and_account(rpc_url, owner_key)
    artifact = json.loads(ARTIFACT.read_text())
    c = w3.eth.contract(address=Web3.to_checksum_address(contract_address), abi=artifact["abi"])
    _send(w3, acct, c.functions.setAggregator(aggregator, allowed))
