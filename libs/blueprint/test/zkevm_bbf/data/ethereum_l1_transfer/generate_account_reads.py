"""Reproduce the Paris account and block read fixture with py-evm 0.10.0b4."""
import json

import eth
import rlp
from eth.db.atomic import AtomicDB
from eth.exceptions import InvalidInstruction
from eth_hash.auto import keccak
from trie import HexaryTrie

from generate import BENEFICIARY, SENDER, TEST_KEY, ParisChain, checkpoint


def word(value):
    return value.to_bytes(32, 'big')


def generate():
    assert eth.__version__ == '0.10.0b4'
    contract, external, absent = (bytes([b]) * 20 for b in (0x44, 0x55, 0x66))
    target_code = bytes.fromhex('602a60005260206000f3')
    code = bytes.fromhex(
        '36156006575e5b'  # Nonempty calldata reaches 0x5e, undefined in Paris.
        '3031600052 47602052 3331604052'  # BALANCE(ADDRESS), SELFBALANCE, BALANCE(CALLER).
        '73' + external.hex() +
        '8031606052 803b608052 803f60a052'  # Balance, code size and code hash.
        '60001960c052 6020600160c0833c50'  # Copy 32 bytes from offset 1 over nonzero memory.
        '73' + absent.hex() +
        '803160e052 803b61010052 803f61012052'  # Repeat all reads for a missing account.
        '60001961014052 60206000610140833c50'
        '333f61016052'  # The nonempty sender account has empty code.
        '600143034061018052 43406101a052'  # BLOCKHASH(number - 1), BLOCKHASH(number).
        '41316101c052 6004316101e052'  # Cold beneficiary and warm identity precompile.
        '6102006000a000')  # LOG0 with all 16 words, STOP.
    genesis = {contract: dict(nonce=1, balance=1000, storage={}, code=code),
               external: dict(nonce=1, balance=98765, storage={}, code=target_code)}
    chain, db, parent = checkpoint(genesis)
    vm = chain.get_vm()
    builder = vm.get_transaction_builder()

    def legacy(nonce, data):
        return vm.create_unsigned_transaction(nonce=nonce, gas_price=1_100_000_000, gas=60000, to=contract,
                                              value=17, data=data).as_signed_transaction(TEST_KEY, chain_id=1)

    # Pay once to warm the external address with no storage keys. The first legacy call reads it cold.
    warm = builder.new_unsigned_dynamic_fee_transaction(
        1, 8, 17, 1_000_000_000, 60000, contract, 23, b'', [(external, ())]).as_signed_transaction(TEST_KEY)
    txs = [legacy(7, b''), builder.decode(warm.encode()), legacy(9, b'\x01')]
    trie = HexaryTrie(db, root_hash=parent.state_root)
    nodes = {rlp.encode(node) for address in (SENDER, contract, external, absent, BENEFICIARY, (4).to_bytes(20, 'big'))
             for node in trie.get_proof(keccak(address))}
    mined, receipts, executions = chain.mine_all(txs)
    block = mined.imported_block

    # A fresh execution database gets only the checkpoint, authenticated paths and code.
    replay_db = AtomicDB()
    for preimage in (*nodes, code, target_code):
        replay_db[keccak(preimage)] = preimage
    ParisChain.get_chaindb_class()(replay_db).persist_checkpoint_header(parent, parent.block_number)
    replay = ParisChain(replay_db)
    decoded = rlp.decode(rlp.encode(block), sedes=type(block))
    imported = replay.import_block(decoded, perform_validation=True).imported_block
    assert imported.hash == block.hash
    assert [r.encode() for r in imported.get_receipts(replay.chaindb)] == [r.encode() for r in receipts]
    assert [r.gas_used for r in receipts] == [34576, 69052, 129052]
    assert [e.get_gas_used() for e in executions] == [13576, 11076, 38984]

    before = replay.get_vm(at_header=parent).state
    sender, recipient, beneficiary = (before.get_balance(a) for a in (SENDER, contract, BENEFICIARY))
    cumulative = 0
    base_fee = block.header.base_fee_per_gas
    for i, (tx, receipt, execution) in enumerate(zip(txs, receipts, executions)):
        price = min(tx.max_fee_per_gas, base_fee + tx.max_priority_fee_per_gas)
        if i < 2:
            assert execution.is_success and receipt.state_root == b'\x01'
            recipient += tx.value
            sender -= tx.value
            # Gas prepayment uses the effective price. The beneficiary receives this call's tip later.
            expected = [word(recipient), word(recipient), word(sender - tx.gas * price),
                        word(98765), word(len(target_code)), keccak(target_code), target_code[1:].ljust(32, b'\0'),
                        word(0), word(0), word(0), word(0), keccak(b''), parent.hash, word(0),
                        word(beneficiary), word(0)]
            event, = receipt.logs
            assert event.address == contract and not event.topics and event.data == b''.join(expected)
        else:
            assert isinstance(execution.error, InvalidInstruction)
            assert receipt.state_root == b'' and not receipt.logs
        gas = receipt.gas_used - cumulative
        assert gas == tx.intrinsic_gas + execution.get_gas_used()
        sender -= gas * price
        beneficiary += gas * (price - base_fee)
        cumulative = receipt.gas_used

    state = replay.get_vm(at_header=imported.header).state
    assert block.header.gas_used == cumulative and state.get_nonce(SENDER) == 10
    assert state.get_balance(SENDER) == sender and state.get_balance(BENEFICIARY) == beneficiary
    assert state.get_balance(contract) == recipient == 1040 and state.get_code(contract) == code
    assert state.get_balance(external) == 98765 and state.get_code(external) == target_code
    assert not state.account_exists(absent)
    return dict(source='py-evm 0.10.0b4 Paris independent block import', parent_hash=parent.hash.hex(),
                block_hash=block.hash.hex(), parent_header=rlp.encode(parent).hex(), block=rlp.encode(block).hex(),
                receipts=[r.encode().hex() for r in receipts], parent_nodes=sorted(node.hex() for node in nodes),
                codes=[code.hex(), target_code.hex()])


if __name__ == '__main__':
    print(json.dumps(generate(), indent=2))
