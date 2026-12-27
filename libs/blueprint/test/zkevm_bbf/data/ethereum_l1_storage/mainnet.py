"""Reproduce the mainnet storage witness with py-evm==0.10.0b4.

python mainnet.py capture ARCHIVE_RPC_URL INDEPENDENT_RPC_URL [--height HEIGHT] > mainnet.json
python mainnet.py replay mainnet.json

Replay starts from the parent header, parent account/storage branches and code.
It executes the signed transaction, checks the entire imported block and receipt,
and derives every trace row locally. The trace is an execution witness.
"""

import argparse
import json
import sys
from pathlib import Path

import eth
import rlp
from eth.db.atomic import AtomicDB
from eth.vm.forks.paris import ParisVM
from eth.vm.forks.paris.blocks import ParisBlock, ParisBlockHeader
from eth.vm.forks.paris.computation import ParisComputation
from eth.vm.forks.paris.state import ParisState
from eth.vm.forks.paris.transactions import ParisTransactionBuilder
from eth_hash.auto import keccak
from eth_keys import keys
from trie import HexaryTrie

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ethereum_l1_transfer"))
from fetch_mainnet import binary, header, rpc
from generate import ParisChain, account_witness


# Reference captures are pinned independently of the block verifier.
CAPTURES = {
    15_761_305: (
        "293ef33062b33d4cee85734059c883d35e1c06e2a05de63720bbf967fb987edf",
        bytes.fromhex("01bd6e1e4cb33c9705d92a176400cacc7d077043a794c5f86552dd52d8d480a5"),
    ),
    15_762_523: (
        "25097b7b9af4009e9e007b07a02ed6e3c06feffc8cc962706b5b0211a0c1a82d",
        bytes.fromhex("77be8e1183984a3c2b86a77df1c032b445e45b7428c2602e8142597b5e90f487"),
    ),
}
ROLES = ("sender", "recipient", "beneficiary")


def traced_chain(trace):
    def instrument(opcode, implementation):
        def step(computation):
            stack = [
                hex(item if isinstance(item, int) else int.from_bytes(item, "big"))
                for item in computation._stack.values
            ]
            trace.append({
                "pc": computation.code.program_counter - 1, "opcode": opcode,
                "stack": stack, "gas": computation.get_gas_remaining(),
                "depth": computation.msg.depth,
            })
            return implementation(computation=computation)
        return step

    class Computation(ParisComputation):
        opcodes = {op: instrument(op, fn) for op, fn in ParisComputation.opcodes.items()}

    class State(ParisState):
        computation_class = Computation

    class VM(ParisVM):
        _state_class = State

    class Chain(ParisChain):
        vm_configuration = ((0, VM),)

    return Chain


def replay(parent, block, code, account_paths, storage_path):
    assert eth.__version__ == "0.10.0b4"
    height = block.header.block_number
    block_hash, slot = CAPTURES[height]
    assert block.header.hash.hex() == block_hash
    assert block.header.parent_hash == parent.hash and parent.block_number + 1 == height
    assert not block.uncles
    signed, = block.transactions
    assert signed.chain_id == 1
    roles = dict(zip(ROLES, (signed.sender, signed.to, block.header.coinbase)))

    db = AtomicDB()
    for path in [*account_paths.values(), storage_path]:
        for raw in path:
            db[keccak(raw)] = raw
    db[keccak(code)] = code
    trace = []
    chain_class = traced_chain(trace)
    chain_class.get_chaindb_class()(db).persist_checkpoint_header(parent, height - 1)
    chain = chain_class(db)
    imported = chain.import_block(block, perform_validation=True).imported_block
    assert rlp.encode(imported) == rlp.encode(block)
    receipt, = imported.get_receipts(chain.chaindb)

    accounts = {}
    storage = {"address": signed.to.hex(), "slot": slot.hex(), "secure_key": keccak(slot).hex()}
    for phase, root in (("before", parent.state_root), ("after", imported.header.state_root)):
        for role, address in roles.items():
            account = accounts.setdefault(role, {"address": address.hex()})
            account[phase] = account_witness(db, root, address)
        storage_root = bytes.fromhex(accounts["recipient"][phase]["storage_root"])
        trie = HexaryTrie(db, root_hash=storage_root)
        path = trie.get_proof(keccak(slot))
        raw = HexaryTrie.get_from_proof(storage_root, keccak(slot), path)
        value = rlp.decode(raw, sedes=rlp.sedes.big_endian_int) if raw else 0
        storage[phase] = {"value": str(value), "proof": [rlp.encode(n).hex() for n in path]}

    writes = [row for row in trace if row["opcode"] == 0x55]
    assert len(writes) == 1 and int(writes[0]["stack"][-1], 16) == int.from_bytes(slot, "big")
    assert storage["before"]["value"] == "0"
    assert int(storage["after"]["value"]) == int(writes[0]["stack"][-2], 16) == 2**256 - 1
    signing_hash = keccak(signed.get_message_for_signing())
    public_key = keys.Signature(vrs=(signed.y_parity, signed.r, signed.s)).recover_public_key_from_msg_hash(signing_hash)
    assert public_key.to_canonical_address() == roles["sender"]

    child = imported.header
    return {
        "source": "Ethereum mainnet execution block, imported locally by py-evm 0.10.0b4 from authenticated parent state",
        "block_number": height, "chain_id": 1, "fork": "Paris",
        "parent_header": rlp.encode(parent).hex(), "header": rlp.encode(child).hex(),
        "parent_hash": parent.hash.hex(), "block_hash": child.hash.hex(),
        "parent_state_root": parent.state_root.hex(), "state_root": child.state_root.hex(),
        "transactions_root": child.transaction_root.hex(), "receipts_root": child.receipt_root.hex(),
        "block": rlp.encode(imported).hex(), "transaction_hash": signed.hash.hex(),
        "signing_hash": signing_hash.hex(), "public_key": public_key.to_bytes().hex(),
        "transaction": signed.encode().hex(), "receipt": receipt.encode().hex(),
        "code": code.hex(), "accounts": accounts, "storage": [storage], "trace": trace,
        **{role: address.hex() for role, address in roles.items()},
    }


def capture(archive, independent, height=15_761_305):
    block_hash, slot = CAPTURES[height]

    def block(endpoint, number, include_transactions=False):
        return rpc(endpoint, "eth_getBlockByNumber", [hex(number), include_transactions])

    child = block(archive, height, True)
    parent = header(block(archive, height - 1))
    assert child["hash"] == block(independent, height)["hash"] == "0x" + block_hash
    assert parent.hash == header(block(independent, height - 1)).hash
    tx, = child["transactions"]
    assert int(tx["type"], 16) == 2 and not tx["accessList"]
    def number(field):
        return int(tx[field], 16)
    signed = ParisTransactionBuilder.new_dynamic_fee_transaction(
        number("chainId"), number("nonce"), number("maxPriorityFeePerGas"), number("maxFeePerGas"),
        number("gas"), binary(tx["to"]), number("value"), binary(tx["input"]), [],
        number("v"), number("r"), number("s"),
    )
    assert tx["hash"] == "0x" + signed.hash.hex() and signed.sender == binary(tx["from"])
    assert not child["uncles"]
    block_body = ParisBlock(header(child), [signed], [])
    code = binary(rpc(archive, "eth_getCode", [tx["to"], hex(height - 1)]))
    records = {}
    for phase, number in (("before", height - 1), ("after", height)):
        for role, address in zip(ROLES, (tx["from"], tx["to"], child["miner"])):
            slots = ["0x" + slot.hex()] if role == "recipient" else []
            records[role, phase] = rpc(archive, "eth_getProof", [address, slots, hex(number)])
    paths = {r: [binary(node) for node in records[r, "before"]["accountProof"]] for r in ROLES}
    storage_path = [binary(node) for node in records["recipient", "before"]["storageProof"][0]["proof"]]
    result = replay(parent, block_body, code, paths, storage_path)

    for (role, phase), record in records.items():
        local = result["accounts"][role][phase]
        assert local["proof"] == [binary(n).hex() for n in record["accountProof"]]
        assert int(local["balance"]) == int(record["balance"], 16) and int(local["nonce"]) == int(record["nonce"], 16)
        assert local["storage_root"] == binary(record["storageHash"]).hex()
        assert local["code_hash"] == binary(record["codeHash"]).hex()
        if role == "recipient":
            local_slot = result["storage"][0][phase]
            rpc_slot, = record["storageProof"]
            assert int(local_slot["value"]) == int(rpc_slot["value"], 16)
            assert local_slot["proof"] == [binary(n).hex() for n in rpc_slot["proof"]]
    rpc_receipt = rpc(archive, "eth_getTransactionReceipt", [tx["hash"]])
    receipt_payload = [
        int(rpc_receipt["status"], 16), int(rpc_receipt["cumulativeGasUsed"], 16),
        binary(rpc_receipt["logsBloom"]),
        [[binary(log["address"]), [binary(t) for t in log["topics"]], binary(log["data"])]
         for log in rpc_receipt["logs"]],
    ]
    assert binary(result["receipt"]) == b"\x02" + rlp.encode(receipt_payload)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    fetch = modes.add_parser("capture")
    fetch.add_argument("archive")
    fetch.add_argument("independent")
    fetch.add_argument("--height", type=int, choices=CAPTURES, default=15_761_305)
    check = modes.add_parser("replay")
    check.add_argument("fixture", type=Path)
    args = parser.parse_args()
    if args.mode == "capture":
        print(json.dumps(capture(args.archive, args.independent, args.height), indent=2))
    else:
        saved = json.loads(args.fixture.read_text())
        parent = rlp.decode(binary(saved["parent_header"]), sedes=ParisBlockHeader)
        block = rlp.decode(binary(saved["block"]), sedes=ParisBlock)
        paths = {r: [binary(node) for node in saved["accounts"][r]["before"]["proof"]] for r in ROLES}
        path = [binary(n) for n in saved["storage"][0]["before"]["proof"]]
        computed = replay(parent, block, binary(saved["code"]), paths, path)
        if computed != saved:
            raise ValueError("fixture differs from the locally executed block")
        print(f"Replayed mainnet block {block.header.block_number}, {len(computed['trace'])} instructions, state root {computed['state_root']}")
