"""Generate block.json using py-evm==0.10.0b4 (python generate.py > block.json).

A synthetic Paris checkpoint with mainnet's chain ID supplies the parent state.
The child is built and independently imported using fresh databases. It is an
execution-layer test vector, not a block observed on the Ethereum mainnet.
"""

import json

import eth
import rlp
from eth.chains.base import MiningChain
from eth.db.atomic import AtomicDB
from eth.rlp.accounts import Account
from eth.vm.forks.paris import ParisVM
from eth_hash.auto import keccak
from eth_keys import keys
from trie import HexaryTrie


class ParisChain(MiningChain):
    chain_id = 1
    vm_configuration = ((0, ParisVM),)


# Public development key used only in this deterministic test vector.
TEST_KEY = keys.PrivateKey(bytes.fromhex("11" * 32))
SENDER = TEST_KEY.public_key.to_canonical_address()
RECIPIENT = bytes.fromhex("22" * 20)
BENEFICIARY = bytes.fromhex("33" * 20)
TIMESTAMP = 1_670_000_000


def checkpoint(extra_accounts=None):
    db = AtomicDB()
    alloc = {
        addr: {"nonce": nonce, "balance": balance, "code": b"", "storage": {}}
        for addr, nonce, balance in (
            (SENDER, 7, 10**18),
            (RECIPIENT, 0, 2 * 10**17),
            (BENEFICIARY, 0, 3 * 10**17),
        )
    }
    if extra_accounts:
        alloc.update(extra_accounts)
    chain = ParisChain.from_genesis(db, {
        "difficulty": 0, "timestamp": TIMESTAMP, "gas_limit": 30_000_000,
        "base_fee_per_gas": 10**9, "coinbase": BENEFICIARY,
    }, alloc)
    parent = chain.get_canonical_head().copy(
        block_number=16_000_000, parent_hash=keccak(b"fixture checkpoint predecessor"),
        mix_hash=keccak(b"fixture parent prevRandao"),
    )
    chain.chaindb.persist_checkpoint_header(parent, 16_000_000)
    chain.header = chain.create_header_from_parent(
        parent, timestamp=TIMESTAMP + 12, coinbase=BENEFICIARY, gas_limit=parent.gas_limit,
        mix_hash=keccak(b"fixture block prevRandao"),
    )
    return chain, db, parent


def account_witness(db, root, address):
    key = keccak(address)
    path = HexaryTrie(db, root_hash=root).get_proof(key)
    raw = HexaryTrie.get_from_proof(root, key, path)
    account = rlp.decode(raw, sedes=Account)
    return {
        "nonce": str(account.nonce), "balance": str(account.balance),
        "storage_root": account.storage_root.hex(), "code_hash": account.code_hash.hex(),
        "account_rlp": raw.hex(), "proof": [rlp.encode(node).hex() for node in path],
    }


def generate():
    assert eth.__version__ == "0.10.0b4"
    producer, _, parent = checkpoint()
    unsigned = producer.get_vm().create_unsigned_transaction(
        nonce=7, gas_price=1_100_000_000, gas=21_000,
        to=RECIPIENT, value=12_345, data=b"",
    )
    tx = unsigned.as_signed_transaction(TEST_KEY, chain_id=producer.chain_id)
    mined, receipts, computations = producer.mine_all([tx])
    block = mined.imported_block
    assert len(receipts) == len(computations) == 1 and computations[0].is_success
    assert tx.sender == SENDER and tx.chain_id == 1 and block.header.gas_used == 21000
    verifier, db, same_parent = checkpoint()
    assert same_parent.hash == parent.hash
    decoded = rlp.decode(rlp.encode(block), sedes=type(block))
    imported = verifier.import_block(decoded, perform_validation=True).imported_block
    assert imported.hash == block.hash
    child = imported.header
    addresses = {"sender": SENDER, "recipient": RECIPIENT, "beneficiary": BENEFICIARY}
    accounts = {
        role: {
            "address": address.hex(),
            "before": account_witness(db, parent.state_root, address),
            "after": account_witness(db, child.state_root, address),
        }
        for role, address in addresses.items()
    }
    for role in addresses:
        assert len(accounts[role]["before"]["proof"]) == len(accounts[role]["after"]["proof"]) == 2
    assert int(accounts["sender"]["after"]["nonce"]) == int(accounts["sender"]["before"]["nonce"]) + 1
    for role, change in (
        ("sender", -tx.value - child.gas_used * tx.gas_price),
        ("recipient", tx.value),
        ("beneficiary", child.gas_used * (tx.gas_price - child.base_fee_per_gas)),
    ):
        assert int(accounts[role]["after"]["balance"]) - int(accounts[role]["before"]["balance"]) == change
    return {
        "source": "py-evm 0.10.0b4 reference-generated Paris execution block, imported from a synthetic checkpoint",
        "fork": "Paris", "chain_id": producer.chain_id,
        "parent_header": rlp.encode(parent).hex(), "header": rlp.encode(child).hex(),
        "parent_hash": parent.hash.hex(), "block_hash": child.hash.hex(),
        "parent_state_root": parent.state_root.hex(), "state_root": child.state_root.hex(),
        "transactions_root": child.transaction_root.hex(), "receipts_root": child.receipt_root.hex(),
        "block": rlp.encode(imported).hex(), "transaction": rlp.encode(tx).hex(),
        "receipt": rlp.encode(receipts[0]).hex(), "transaction_hash": tx.hash.hex(),
        "signing_hash": keccak(tx.get_message_for_signing()).hex(),
        "public_key": TEST_KEY.public_key.to_bytes().hex(),
        **{role: address.hex() for role, address in addresses.items()}, "accounts": accounts,
    }


if __name__ == "__main__":
    print(json.dumps(generate(), indent=2))
