"""Generate calldata_transfers.json with the pinned Paris py-evm reference."""
import json

import eth
import rlp
from trie import HexaryTrie
from eth_hash.auto import keccak

from generate import BENEFICIARY, RECIPIENT, SENDER, TEST_KEY, checkpoint


def generate():
    assert eth.__version__ == "0.10.0b4"
    producer, _, parent = checkpoint()
    vm = producer.get_vm()
    builder = vm.get_transaction_builder()
    legacy = vm.create_unsigned_transaction(nonce=7, gas_price=1_100_000_000, gas=21024, to=RECIPIENT,
                                            value=17, data=b'\x00\x01\x00').as_signed_transaction(TEST_KEY, chain_id=1)
    entries = [(RECIPIENT, (7, 7)), (RECIPIENT, (7,)), (BENEFICIARY, ())]
    access = builder.new_unsigned_access_list_transaction(
        1, 8, 1_100_000_000, 34000, SENDER, 2, b'\x00\xff', entries).as_signed_transaction(TEST_KEY)
    dynamic = builder.new_unsigned_dynamic_fee_transaction(
        1, 9, 17, 1_000_000_000, 50000, RECIPIENT, 5, b'\x00A\x00BC', [(SENDER, (7,))]).as_signed_transaction(TEST_KEY)
    txs = [legacy, builder.decode(access.encode()), builder.decode(dynamic.encode())]
    mined, receipts, outcomes = producer.mine_all(txs)
    assert all(call.is_success for call in outcomes)
    intrinsic = [tx.intrinsic_gas for tx in txs]
    assert intrinsic == [21024, 33920, 25356]
    assert [r.gas_used for r in receipts] == [sum(intrinsic[:i + 1]) for i in range(len(txs))]
    other, db, checkpoint_header = checkpoint()
    assert checkpoint_header.hash == parent.hash
    block = mined.imported_block
    imported = other.import_block(rlp.decode(rlp.encode(block), sedes=type(block)), perform_validation=True).imported_block
    assert imported.hash == block.hash
    trie = HexaryTrie(db, root_hash=parent.state_root)
    nodes = sorted({rlp.encode(node).hex() for address in (SENDER, RECIPIENT, BENEFICIARY)
                    for node in trie.get_proof(keccak(address))})
    # A deduplicated access list would miss one address charge and two key charges.
    # Commit to those incorrect cumulative totals independently for the negative test.
    bad_receipts = HexaryTrie({})
    for i, receipt in enumerate(receipts):
        raw = receipt.encode()
        if i:
            parts = rlp.decode(raw[1:])
            parts[1] = rlp.sedes.big_endian_int.serialize(receipt.gas_used - 6200)
            raw = raw[:1] + rlp.encode(parts)
        bad_receipts[rlp.encode(i)] = raw
    return dict(source="py-evm 0.10.0b4 Paris synthetic block independently imported from its parent checkpoint",
                parent_hash=parent.hash.hex(), block_hash=block.hash.hex(), parent_header=rlp.encode(parent).hex(),
                block=rlp.encode(block).hex(), receipts=[r.encode().hex() for r in receipts], parent_nodes=nodes,
                intrinsic_gas=intrinsic, deduplicated_receipts_root=bad_receipts.root_hash.hex())


if __name__ == '__main__':
    print(json.dumps(generate(), indent=2))
