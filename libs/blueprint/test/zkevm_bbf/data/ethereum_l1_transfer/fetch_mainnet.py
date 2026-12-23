"""Reproduce mainnet.json with py-evm==0.10.0b4 and an archive RPC.

python fetch_mainnet.py ARCHIVE_RPC_URL INDEPENDENT_RPC_URL > mainnet.json

Archive endpoint must implement eth_getProof for March 2023. No RPC credentials
are recorded in the fixture. All hex strings in the fixture are unprefixed.
"""

import argparse
import json
import urllib.request

import rlp
from eth.db.atomic import AtomicDB
from eth.vm.forks.paris.blocks import ParisBlock, ParisBlockHeader
from eth_hash.auto import keccak
from eth_keys import keys

from generate import ParisChain, account_witness


HEIGHT = 16_899_880
EXPECTED_BLOCK = "0x2030f0f12bfc64e7b50e381089b9902f9ccbfebae659dfaf0cbe020f09fd0dc3"
EXPECTED_PARENT = "0xf0e97e1cf7a7d7935d24be7746918ce2751ea81f7cd93c939ed482ece5f5091b"
ROLES = ("sender", "recipient", "beneficiary")


def rpc(url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(url, body, headers={
        "Content-Type": "application/json", "User-Agent": "eth-execution-proof-fixture/1.0",
    })
    with urllib.request.urlopen(request, timeout=30) as response:
        payload = json.load(response)
    if "error" in payload:
        raise ValueError(f"{method} failed: {payload['error']}")
    return payload["result"]


def fetch(archive, independent):
    def block(endpoint, height, include_transactions=False):
        return rpc(endpoint, "eth_getBlockByNumber", [hex(height), include_transactions])

    child = block(archive, HEIGHT, True)
    parent = block(archive, HEIGHT - 1)
    tx, = child["transactions"]
    data = {
        "child": child, "parent": parent,
        "confirmed_child": block(independent, HEIGHT),
        "confirmed_parent": block(independent, HEIGHT - 1),
        "receipt": rpc(archive, "eth_getTransactionReceipt", [tx["hash"]]),
    }
    for role, address in zip(ROLES, (tx["from"], tx["to"], child["miner"])):
        for phase, height in (("before", HEIGHT - 1), ("after", HEIGHT)):
            data[role + "_" + phase] = rpc(archive, "eth_getProof", [address, [], hex(height)])
    return data


def binary(value):
    return bytes.fromhex(value.removeprefix("0x"))


def header(record):
    order = ("parentHash", "sha3Uncles", "miner", "stateRoot", "transactionsRoot",
             "receiptsRoot", "logsBloom", "difficulty", "number", "gasLimit",
             "gasUsed", "timestamp", "extraData", "mixHash", "nonce", "baseFeePerGas")
    integers = {"difficulty", "number", "gasLimit", "gasUsed", "timestamp", "baseFeePerGas"}
    fields = [int(record[k], 16) if k in integers else binary(record[k]) for k in order]
    result = rlp.decode(rlp.encode(fields), sedes=ParisBlockHeader)
    assert result.hash == binary(record["hash"])
    return result


def build(records):
    assert records["confirmed_child"]["hash"] == records["child"]["hash"] == EXPECTED_BLOCK
    assert records["confirmed_parent"]["hash"] == records["parent"]["hash"] == EXPECTED_PARENT
    child, parent = header(records["child"]), header(records["parent"])
    assert child.parent_hash == parent.hash and child.block_number == HEIGHT
    tx, = records["child"]["transactions"]
    assert int(tx["type"], 16) == 0 and not records["child"]["uncles"]
    signed_fields = [int(tx[k], 16) if k not in ("to", "input") else binary(tx[k])
                     for k in ("nonce", "gasPrice", "gas", "to", "value", "input", "v", "r", "s")]
    block_rlp = rlp.encode([child, [signed_fields], []])
    block = rlp.decode(block_rlp, sedes=ParisBlock)
    signed, = block.transactions
    assert signed.hash == binary(tx["hash"]) and signed.chain_id == 1
    signing_hash = keccak(signed.get_message_for_signing())
    signature = keys.Signature(vrs=((signed.v - 35) % 2, signed.r, signed.s))
    public_key = signature.recover_public_key_from_msg_hash(signing_hash)
    assert public_key.to_canonical_address() == binary(tx["from"]) == signed.sender

    # Import the real block into the Paris execution client. Only nodes from the
    # parent proofs populate this database, so post-state nodes cannot supply an answer.
    db = AtomicDB()
    for role in ROLES:
        for encoded_node in records[role + "_before"]["accountProof"]:
            node = binary(encoded_node)
            db[keccak(node)] = node
    ParisChain.get_chaindb_class()(db).persist_checkpoint_header(parent, HEIGHT - 1)
    chain = ParisChain(db)
    imported = chain.import_block(block, perform_validation=True).imported_block
    assert rlp.encode(imported) == block_rlp
    receipt, = imported.get_receipts(chain.chaindb)
    rpc_receipt = records["receipt"]
    assert rpc_receipt["logs"] == [] and rpc_receipt["transactionHash"] == tx["hash"]
    receipt_rlp = rlp.encode([int(rpc_receipt["status"], 16), int(rpc_receipt["cumulativeGasUsed"], 16),
                              binary(rpc_receipt["logsBloom"]), []])
    assert receipt_rlp == rlp.encode(receipt)
    accounts = {}
    for role, address in zip(ROLES, (signed.sender, signed.to, child.coinbase)):
        accounts[role] = {"address": address.hex()}
        for name, root in (("before", parent.state_root), ("after", child.state_root)):
            witness = account_witness(db, root, address)
            result = records[role + "_" + name]
            assert witness["proof"] == [binary(n).hex() for n in result["accountProof"]]
            assert (int(witness["balance"]), int(witness["nonce"])) == (int(result["balance"], 16), int(result["nonce"], 16))
            assert witness["storage_root"] == binary(result["storageHash"]).hex()
            assert witness["code_hash"] == binary(result["codeHash"]).hex()
            accounts[role][name] = witness

    return {
        "source": "Ethereum mainnet execution block; independently replayed using py-evm 0.10.0b4",
        "block_number": HEIGHT, "fork": "Paris", "chain_id": 1,
        "public_sources": [
            "https://etherscan.io/block/16899880", "https://etherscan.io/block/16899879",
            "https://eth-mainnet.public.blastapi.io", "https://rpc.flashbots.net",
        ],
        "parent_header": rlp.encode(parent).hex(), "header": rlp.encode(child).hex(),
        "parent_hash": parent.hash.hex(), "block_hash": child.hash.hex(),
        "parent_state_root": parent.state_root.hex(), "state_root": child.state_root.hex(),
        "transactions_root": child.transaction_root.hex(), "receipts_root": child.receipt_root.hex(),
        "block": block_rlp.hex(), "transaction": rlp.encode(signed).hex(),
        "receipt": receipt_rlp.hex(), "transaction_hash": signed.hash.hex(),
        "signing_hash": signing_hash.hex(), "public_key": public_key.to_bytes().hex(),
        **{role: accounts[role]["address"] for role in ROLES}, "accounts": accounts,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    parser.add_argument("independent")
    args = parser.parse_args()
    print(json.dumps(build(fetch(args.archive, args.independent)), indent=2))
