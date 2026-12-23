"""Reproduce the direct Paris precompile block with the pinned reference client."""
import argparse
import json

import eth
import rlp
from eth_hash.auto import keccak
from trie import HexaryTrie

from generate import BENEFICIARY, SENDER, TEST_KEY, checkpoint


def generate(touches=False):
    assert eth.__version__ == '0.10.0b4'
    message = keccak(b'Paris ECRecover direct call')
    v, r, s = TEST_KEY.sign_msg_hash(message).vrs
    order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141

    def recovery(parity, scalar):
        return message + b''.join(x.to_bytes(32, 'big') for x in (27 + parity, r, scalar))

    # Additional gas is supplied after intrinsic gas. The second SHA256 call
    # is one gas short and must roll back its signed nonzero value.
    cases = [(1, recovery(v, s) + b'extra', 3000), (1, recovery(1-v, order-s), 3000),
             (1, message, 3000), (2, bytes(range(33)), 84), (2, bytes(range(33)), 83),
             (3, b'', 600), (4, bytes(range(65)), 24)]
    word = lambda n: n.to_bytes(32, 'big')
    generator = word(1) + word(2)
    cases.extend([(5, word(1)*3 + bytes((7, 5, 23)), 200),
                  (6, generator*2, 150), (6, word(1)*2, 1499),
                  (7, generator + word(2), 6000), (8, b'', 45000),
                  (8, bytes(1), 47000), (9, (12).to_bytes(4, 'big') + bytes(208) + b'\x01', 12),
                  (9, bytes(212) + b'\x02', 100)])
    accounts = {}
    if touches:
        for i in (2, 3, 4):
            accounts[i.to_bytes(20, 'big')] = dict(nonce=0, balance=0, storage={}, code=b'' if i < 4 else bytes([0xfe]))
        # Failed calls revert the touch, with the historical exception for address 3.
        # The precompile at 4 takes precedence even with code in the parent state.
        cases = [(2, b'', 59), (3, b'', 599), (4, b'a', 18)]
    chain, _, parent = checkpoint(accounts)
    vm = chain.get_vm()
    txs = []
    for i, (precompile, data, exec_gas) in enumerate(cases):
        common = dict(nonce=7+i, gas_price=1_100_000_000, to=precompile.to_bytes(20, 'big'), value=17, data=data)
        intrinsic = vm.create_unsigned_transaction(**common, gas=100000).intrinsic_gas
        txs.append(vm.create_unsigned_transaction(**common, gas=intrinsic+exec_gas)
                   .as_signed_transaction(TEST_KEY, chain_id=chain.chain_id))
    mined, receipts, calls = chain.mine_all(txs)
    if touches:
        assert [c.is_success for c in calls] == [False, False, True]
        assert calls[2].output == b'a'
    else:
        failures = {4, 9, 12, 14}
        assert [c.is_success for c in calls] == [i not in failures for i in range(len(txs))]
        assert calls[0].output == calls[1].output == bytes(12) + SENDER and calls[2].output == b''
        assert calls[6].output == cases[6][1] and calls[7].output == bytes((7**5 % 23,))
        assert calls[8].output == calls[10].output and calls[11].output == word(1)
    block = mined.imported_block
    other, db, checkpoint_header = checkpoint(accounts)
    assert checkpoint_header.hash == parent.hash
    imported = other.import_block(rlp.decode(rlp.encode(block), sedes=type(block)), perform_validation=True)
    assert imported.imported_block.hash == block.hash
    trie = HexaryTrie(db, root_hash=parent.state_root)
    if touches:
        child_trie = HexaryTrie(db, root_hash=block.header.state_root)
        sha, ripemd = [keccak(i.to_bytes(20, 'big')) for i in (2, 3)]
        assert trie[sha] and trie[ripemd] and child_trie[sha] == trie[sha] and not child_trie[ripemd]
    addresses = {SENDER, BENEFICIARY} | {tx.to for tx in txs}
    nodes = sorted({rlp.encode(node).hex() for address in addresses for node in trie.get_proof(keccak(address))})
    return dict(source='py-evm 0.10.0b4 Paris independent block import', parent_hash=parent.hash.hex(),
                block_hash=block.hash.hex(), parent_header=rlp.encode(parent).hex(), block=rlp.encode(block).hex(),
                receipts=[r.encode().hex() for r in receipts], parent_nodes=nodes,
                outputs=[c.output.hex() if c.is_success else None for c in calls])


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--touches', action='store_true')
    print(json.dumps(generate(parser.parse_args().touches), indent=2))
