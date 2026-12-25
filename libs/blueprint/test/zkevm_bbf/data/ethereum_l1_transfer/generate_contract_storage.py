"""Reproduce the ordered storage and log fixture with py-evm 0.10.0b4."""
import json

import eth
import rlp
from eth.db.atomic import AtomicDB
from eth.exceptions import InvalidInstruction, Revert
from eth.rlp.accounts import Account
from eth_hash.auto import keccak
from trie import HexaryTrie

from generate import BENEFICIARY, SENDER, TEST_KEY, ParisChain, checkpoint


def word(number):
    return number.to_bytes(32, 'big')


def generate():
    assert eth.__version__ == '0.10.0b4'
    contract = bytes.fromhex('44' * 20)
    code = bytes.fromhex(
        '600754'          # Read slot 7, keeping its old value as the event topic.
        '600035600755'    # Write the first calldata word to slot 7.
        '600754600052'    # Read the new value back into memory.
        '60206000a1'      # LOG1 with 32 bytes of data.
        '6020358015602957'  # Second calldata word selects STOP (0),
        '600114602357'      # REVERT (1), or INVALID (2) after the write and log.
        'fe5b60006000fd5b00')
    genesis = {contract: dict(nonce=1, balance=1000, storage={7: 53}, code=code)}
    chain, db, parent = checkpoint(genesis)
    vm = chain.get_vm()
    builder = vm.get_transaction_builder()
    # New value, mode, expected old value, execution gas before refunds, refund.
    cases = [(71, 0, 53, 6162, 0),
             (0, 1, 71, 6187, 0),     # Revert the write, clear refund, event and value transfer.
             (98, 2, 71, 38720, 0),   # Exceptional halt consumes all remaining gas.
             (123, 0, 71, 4162, 0),   # Access list warms the first SLOAD.
             (0, 0, 123, 6162, 4800),
             (256, 0, 0, 23262, 0)]
    txs = []
    for i, (new, mode, _, _, _) in enumerate(cases):
        data = word(new) + word(mode)
        if i == 3:
            tx = builder.new_unsigned_access_list_transaction(
                1, 7+i, 1_100_000_000, 60000, contract, 17, data, [(contract, (7,))]).as_signed_transaction(TEST_KEY)
        else:
            tx = vm.create_unsigned_transaction(nonce=7+i, gas_price=1_100_000_000, gas=60000, to=contract,
                                                value=17, data=data).as_signed_transaction(TEST_KEY, chain_id=1)
        txs.append(builder.decode(tx.encode()))

    trie = HexaryTrie(db, root_hash=parent.state_root)
    nodes = {rlp.encode(node) for address in (SENDER, contract, BENEFICIARY)
             for node in trie.get_proof(keccak(address))}
    account = rlp.decode(trie[keccak(contract)], sedes=Account)
    storage = HexaryTrie(db, root_hash=account.storage_root)
    nodes.update(rlp.encode(node) for node in storage.get_proof(keccak(word(7))))

    mined, receipts, executions = chain.mine_all(txs)
    block = mined.imported_block
    # Reimport with only the parent witness and public code available to the verifier.
    replay_db = AtomicDB()
    for node in nodes:
        replay_db[keccak(node)] = node
    replay_db[keccak(code)] = code
    ParisChain.get_chaindb_class()(replay_db).persist_checkpoint_header(parent, parent.block_number)
    replay = ParisChain(replay_db)
    decoded = rlp.decode(rlp.encode(block), sedes=type(block))
    imported = replay.import_block(decoded, perform_validation=True).imported_block
    assert imported.hash == block.hash
    assert [r.encode() for r in imported.get_receipts(replay.chaindb)] == [r.encode() for r in receipts]
    assert len(receipts) == len(executions) == len(cases)
    cumulative = 0
    for tx, receipt, execution, (new, mode, old, gas, refund) in zip(txs, receipts, executions, cases):
        assert execution.get_gas_used() == gas and execution.get_gas_refund() == refund
        cumulative += tx.intrinsic_gas + gas - refund
        assert receipt.gas_used == cumulative
        if mode == 0:
            assert execution.is_success and receipt.state_root == b'\x01'
            event, = receipt.logs
            assert event.address == contract and event.topics == (old,) and event.data == word(new)
        else:
            assert isinstance(execution.error, Revert if mode == 1 else InvalidInstruction)
            assert receipt.state_root == b'' and not receipt.logs
    assert block.header.gas_used == cumulative == 211763
    state = replay.get_vm(at_header=imported.header).state
    before = replay.get_vm(at_header=parent).state
    assert state.get_storage(contract, 7) == 256 and before.get_storage(contract, 7) == 53
    assert state.get_nonce(contract) == 1 and state.get_code(contract) == code
    assert state.get_balance(contract) == 1000 + 4 * 17
    assert state.get_nonce(SENDER) == 7 + len(txs)
    assert state.get_balance(SENDER) == before.get_balance(SENDER) - cumulative * 1_100_000_000 - 4 * 17
    tips = cumulative * (1_100_000_000 - block.header.base_fee_per_gas)
    assert state.get_balance(BENEFICIARY) == before.get_balance(BENEFICIARY) + tips
    return dict(source='py-evm 0.10.0b4 Paris independent block import', parent_hash=parent.hash.hex(),
                block_hash=block.hash.hex(), parent_header=rlp.encode(parent).hex(), block=rlp.encode(block).hex(),
                receipts=[r.encode().hex() for r in receipts], parent_nodes=sorted(node.hex() for node in nodes),
                codes=[code.hex()])


if __name__ == '__main__':
    print(json.dumps(generate(), indent=2))
