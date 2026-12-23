"""Verify an ordered batch of Paris ETH transfers with one Crypto3 settlement proof."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'ethereum_l1_storage_vm'))
from native_crypto import configure, keccak, rlp_decode, rlp_encode


def main(tool):
    configure(tool.parent)
    fixture = HERE / 'data' / 'ethereum_l1_transfer' / 'transfers.json'
    original = json.loads(fixture.read_bytes())
    parent = 'e5a54fe24ddad72a6e68c945119a1cd6e078854caf04f98c1f6089b881b78e2c'
    child = 'a1117916cbd65b5c3e0bb025dde8621a39fe9c0837731177daebc89e28ecb26f'
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        candidate, proof = work / 'block.json', work / 'transfers.proof'

        def check(action, file, block_hash=child, capacity=4, valid=True, diagnostic=None, precompile_limits=(),
                  parent_hash=parent):
            run = subprocess.run([tool, action, file, parent_hash, block_hash, proof, str(capacity),
                                  *map(str, precompile_limits)],
                                 capture_output=True, text=True)
            if run.returncode != (0 if valid else 1):
                raise AssertionError(f'{action}, exit {run.returncode}: {run.stdout}{run.stderr}')
            if diagnostic and diagnostic not in run.stderr:
                raise AssertionError(f'Expected {diagnostic!r}: {run.stderr}')

        check('prove-transfers', fixture)
        check('verify-transfers', fixture)
        check('verify-transfers', fixture, capacity=3, valid=False)
        for field in ('parent_nodes', 'receipts'):
            candidate.write_text(json.dumps({**original, field: original[field][:-1]}))
            check('verify-transfers', candidate, valid=False)
        candidate.write_text(json.dumps({**original, 'receipts': list(reversed(original['receipts']))}))
        check('verify-transfers', candidate, valid=False)
        header, transactions, ommers = rlp_decode(bytes.fromhex(original['block']))
        # A verifier given a different, internally hashed header still requires
        # the complete state transition and the exact signed transaction order.
        bad_header = list(header)
        bad_header[3] = bytes(32)
        candidate.write_text(json.dumps({**original, 'block': rlp_encode([bad_header, transactions, ommers]).hex()}))
        check('verify-transfers', candidate, keccak(rlp_encode(bad_header)).hex(), valid=False)
        other_header = list(header)
        other_header[13] = bytes(byte ^ 1 for byte in header[13])
        candidate.write_text(json.dumps({**original, 'block': rlp_encode([other_header, transactions, ommers]).hex()}))
        check('verify-transfers', candidate, keccak(rlp_encode(other_header)).hex(), valid=False)
        candidate.write_text(json.dumps({**original, 'block': rlp_encode([header, transactions[::-1], ommers]).hex()}))
        check('verify-transfers', candidate, valid=False)
        proof.write_bytes(proof.read_bytes()[:-1])
        check('verify-transfers', fixture, valid=False)

        # With no transactions, Paris leaves the parent state root intact.
        empty = dict(original, receipts=[], parent_nodes=[])
        empty_header = list(header)
        empty_header[3] = rlp_decode(bytes.fromhex(original['parent_header']))[3]
        empty_header[4] = empty_header[5] = keccak(rlp_encode(b''))
        empty_header[10] = b''
        empty['block'] = rlp_encode([empty_header, [], []]).hex()
        candidate.write_text(json.dumps(empty))
        empty_hash = keccak(rlp_encode(empty_header)).hex()
        check('prove-transfers', candidate, empty_hash, capacity=0)
        check('verify-transfers', candidate, empty_hash, capacity=0)
        empty_header[3] = header[3]
        empty['block'] = rlp_encode([empty_header, [], []]).hex()
        candidate.write_text(json.dumps(empty))
        check('verify-transfers', candidate, keccak(rlp_encode(empty_header)).hex(), capacity=0, valid=False)

        metered = fixture.with_name('calldata_transfers.json')
        data = json.loads(metered.read_bytes())
        metered_hash = 'e428f905f8b8a18cb0fbae6c5787bc73d874210cea10d65a9bfe33d1b96e19cc'
        check('prove-transfers', metered, metered_hash, capacity=3)
        check('verify-transfers', metered, metered_hash, capacity=3)
        header, transactions, ommers = rlp_decode(bytes.fromhex(data['block']))
        # All three signed envelopes charge intrinsic gas. Typed access lists
        # charge every occurrence even if the same address/key is already warm.
        used = 0
        bad_receipts = []
        for i, (gas, record) in enumerate(zip((21024, 33920, 25356), data['receipts'])):
            wire = bytes.fromhex(record)
            parts = rlp_decode(wire[1:] if i else wire)
            used += gas
            assert int.from_bytes(parts[1], 'big') == used
            if i:
                parts[1] = used - 6200
                wire = wire[:1] + rlp_encode(parts)
            bad_receipts.append(wire.hex())
        bad_header = list(header)
        bad_header[5] = bytes.fromhex(data['deduplicated_receipts_root'])
        bad_header[10] = used - 6200
        candidate.write_text(json.dumps({**data, 'receipts': bad_receipts,
                                         'block': rlp_encode([bad_header, transactions, ommers]).hex()}))
        check('prove-transfers', candidate, keccak(rlp_encode(bad_header)).hex(), capacity=3, valid=False,
              diagnostic='Incorrect cumulative gas or receipt')

        # These invalid envelopes fail before recovery of a signature or trie verification.
        legacy = transactions[0].copy()
        legacy[2] = 21023
        candidate.write_text(json.dumps({**data, 'block': rlp_encode([header, [legacy, *transactions[1:]], ommers]).hex()}))
        check('prove-transfers', candidate, metered_hash, capacity=3, valid=False, diagnostic='Intrinsic gas exceeds')
        tx = rlp_decode(transactions[1][1:])
        tx[7][0][1][0] = bytes(31)
        broken = [transactions[0], b'\x01' + rlp_encode(tx), transactions[2]]
        candidate.write_text(json.dumps({**data, 'block': rlp_encode([header, broken, ommers]).hex()}))
        check('prove-transfers', candidate, metered_hash, capacity=3, valid=False, diagnostic='Invalid width')

        calls = fixture.with_name('precompiles.json')
        data = json.loads(calls.read_bytes())
        block_hash = 'df5eba19eb16a3929a391d67790baca424f00b0c925ca99532cc0d85dc27950a'
        check('prove-transfers', calls, block_hash, capacity=15)
        check('verify-transfers', calls, block_hash, capacity=15, precompile_limits=(1, 12))
        check('verify-transfers', calls, block_hash, capacity=15, precompile_limits=(0, 12),
              valid=False, diagnostic='prover byte capacity')
        check('verify-transfers', calls, block_hash, capacity=15, precompile_limits=(1, 11),
              valid=False, diagnostic='prover round capacity')
        header, transactions, ommers = rlp_decode(bytes.fromhex(data['block']))
        native = tool.with_name('blueprint_ethereum_l1_public_data' + tool.suffix)
        for tx, output in zip(transactions, data['outputs']):
            if output is not None:
                result = subprocess.run([native, 'paris-precompile'], input=tx[3][-1:] + tx[5],
                                        check=True, capture_output=True)
                assert result.stdout == bytes.fromhex(output)
        receipts = data['receipts'].copy()
        failed = rlp_decode(bytes.fromhex(receipts[4]))
        assert failed[0] == b''
        failed[0] = 1
        receipts[4] = rlp_encode(failed).hex()
        candidate.write_text(json.dumps({**data, 'receipts': receipts}))
        check('verify-transfers', candidate, block_hash, capacity=15, valid=False)

        # A failed SHA256 call leaves a pre-existing empty account untouched.
        # A failed RIPEMD160 call deletes it. A deployed byte at address 4
        # does not override the Paris identity precompile.
        touched = fixture.with_name('touched_precompiles.json')
        touch_parent = '5ca77dca9a697df5bc9a75d912945e45a7aab7b61a9ddce3433e13e1e1404677'
        touch_child = 'c3123d76edda42f4423f51cc103ebd2bf007833a00bb00dbda81d0eb61f4d0ca'
        check('prove-transfers', touched, touch_child, capacity=3, parent_hash=touch_parent)
        check('verify-transfers', touched, touch_child, capacity=3, parent_hash=touch_parent)

        deployments = fixture.with_name('contract_creations.json')
        create_parent = '7df15a877b1024ee38b63fe586188bfb41e9b218f499025d1edb3fca0c2d24f4'
        create_child = '209f2c3a3e798c4fc9871d96524d70e1386bf5fb0cfe54a2b81c277d17942c12'
        check('prove-transfers', deployments, create_child, capacity=11, parent_hash=create_parent)
        check('verify-transfers', deployments, create_child, capacity=11, parent_hash=create_parent)
        creation = json.loads(deployments.read_bytes())
        receipts = creation['receipts'].copy()
        # A failed legacy deployment ran out of gas while depositing its runtime.
        bad = rlp_decode(bytes.fromhex(receipts[3]))
        assert bad[0] == b''
        bad[0] = 1
        receipts[3] = rlp_encode(bad).hex()
        candidate.write_text(json.dumps({**creation, 'receipts': receipts}))
        check('verify-transfers', candidate, create_child, capacity=11, parent_hash=create_parent, valid=False)
        # This alternative header deletes only the newly installed minimal proxy runtime.
        header, transactions, ommers = rlp_decode(bytes.fromhex(creation['block']))
        header[3] = bytes.fromhex(creation['missing_runtime_state_root'])
        other_hash = keccak(rlp_encode(header)).hex()
        candidate.write_text(json.dumps({**creation, 'block_hash': other_hash,
                                         'block': rlp_encode([header, transactions, ommers]).hex()}))
        check('prove-transfers', candidate, other_hash, capacity=11, parent_hash=create_parent, valid=False)


if __name__ == '__main__':
    main(Path(sys.argv[1]).resolve())
