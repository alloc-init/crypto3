"""Reproduce the Paris contract-creation block with py-evm 0.10.0b4."""
import json

import eth
import rlp
from eth.rlp.accounts import Account
from eth._utils.address import generate_contract_address
from eth_hash.auto import keccak
from trie import HexaryTrie

from generate import BENEFICIARY, RECIPIENT, SENDER, TEST_KEY, checkpoint


def literal(length, offset=10, data=b''):
    return bytes.fromhex('3d60') + bytes([length, 0x80, 0x60, offset]) + bytes.fromhex('3d3981f3') + data


def generate():
    assert eth.__version__ == '0.10.0b4'
    proxy = bytes.fromhex('363d3d373d3d3d363d73') + RECIPIENT + bytes.fromhex('5af43d82803e903d91602b57fd5bf3')
    # Each entry specifies initcode, gas after intrinsic charges, and the expected deployed code.
    # None denotes an exceptional halt; all calls are endowed with 17 wei.
    cases = [(b'', 0, b''), (literal(len(proxy), data=proxy), 9031, proxy),
             (literal(3, data=b'\xfd'), 625, b'\xfd\x00\x00'), (literal(2, data=b'ab'), 424, None),
             (literal(1, data=b'\xef'), 500, None), (b'\x00', 1234, None),
             (b'', 2345, None), (b'\x00\xfe', 0, b''), (literal(254), 15, None),
             (literal(0, 255), 19, b''), (literal(255, 255), 51067, bytes(255))]
    addresses = [generate_contract_address(SENDER, 7 + i) for i in range(len(cases))]

    def account(balance, nonce=0, code=b''):
        return dict(nonce=nonce, balance=balance, code=code, storage={})

    genesis = {addresses[0]: account(113), addresses[5]: account(101, nonce=1),
               addresses[6]: account(202, code=b'\x00')}
    chain, _, parent = checkpoint(genesis)
    vm = chain.get_vm()
    builder = vm.get_transaction_builder()
    transactions = []
    for i, (init, extra, _) in enumerate(cases):
        def unsigned(gas):
            entries = [(addresses[i], (7, 7))]
            if i % 3 == 1:
                return builder.new_unsigned_access_list_transaction(1, 7+i, 1_100_000_000, gas, b'', 17, init, entries)
            if i % 3 == 2:
                return builder.new_unsigned_dynamic_fee_transaction(1, 7+i, 17, 1_000_000_000, gas, b'', 17, init, entries)
            return vm.create_unsigned_transaction(nonce=7+i, gas_price=1_100_000_000, to=b'', gas=gas, value=17, data=init)

        tx = unsigned(unsigned(100000).intrinsic_gas + extra)
        signed = tx.as_signed_transaction(TEST_KEY, chain_id=1) if i % 3 == 0 else tx.as_signed_transaction(TEST_KEY)
        transactions.append(builder.decode(signed.encode()))
    mined, receipts, executions = chain.mine_all(transactions)
    block = mined.imported_block
    replay, db, reference_parent = checkpoint(genesis)
    assert reference_parent.hash == parent.hash
    imported = replay.import_block(rlp.decode(rlp.encode(block), sedes=type(block)), perform_validation=True)
    assert imported.imported_block.hash == block.hash
    state = replay.get_vm(at_header=block.header).state
    for address, (_, _, runtime), execution in zip(addresses, cases, executions):
        assert execution.is_success == (runtime is not None)
        old = genesis.get(address, account(0))
        assert state.get_code(address) == (old['code'] if runtime is None else runtime)
        assert state.get_nonce(address) == (old['nonce'] if runtime is None else 1)
        assert state.get_balance(address) == old['balance'] + (0 if runtime is None else 17)
    trie = HexaryTrie(db, root_hash=parent.state_root)
    nodes = sorted({rlp.encode(node).hex() for address in [SENDER, BENEFICIARY, *addresses]
                    for node in trie.get_proof(keccak(address))})
    altered = HexaryTrie(db, root_hash=block.header.state_root)
    key = keccak(addresses[1])
    deployed = rlp.decode(altered[key], sedes=Account)
    altered[key] = rlp.encode(deployed.copy(code_hash=keccak(b'')))
    return dict(source='py-evm 0.10.0b4 Paris independent block import', parent_hash=parent.hash.hex(),
                block_hash=block.hash.hex(), parent_header=rlp.encode(parent).hex(), block=rlp.encode(block).hex(),
                receipts=[r.encode().hex() for r in receipts], parent_nodes=nodes,
                missing_runtime_state_root=altered.root_hash.hex())


if __name__ == '__main__':
    print(json.dumps(generate(), indent=2))
