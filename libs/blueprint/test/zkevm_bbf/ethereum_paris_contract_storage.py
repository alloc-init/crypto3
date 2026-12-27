"""Replay public Paris code from parent paths and verify the resulting settlement proofs."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'ethereum_l1_storage_vm'))
from native_crypto import configure, keccak, rlp_decode, rlp_encode
from paris_settlement_bundle import archived_inputs

DATA = HERE / 'data'
ARCHIVES = (
    ('ethereum_l1_storage', 'd6a87cc498b4e664d4405e402ea8fc47f08dca643c9a1a7203281688728255d3',
     '293ef33062b33d4cee85734059c883d35e1c06e2a05de63720bbf967fb987edf'),
    ('ethereum_l1_storage/15762523', 'da7d81fde7743327552015576a55360367c72fb2b4321c963b9a5c159b025123',
     '25097b7b9af4009e9e007b07a02ed6e3c06feffc8cc962706b5b0211a0c1a82d'),
)


def main(tool):
    configure(tool.parent)
    with tempfile.TemporaryDirectory() as work:
        source, proof = Path(work) / 'block.json', Path(work) / 'settlement.proof'

        def run(mode, bundle, parent, child, diagnostic=None):
            source.write_text(json.dumps(bundle))
            result = subprocess.run([tool, mode, source, parent, child, proof, str(len(bundle['receipts']))],
                                    text=True, capture_output=True)
            if result.returncode != (1 if diagnostic else 0) or (diagnostic and diagnostic not in result.stderr):
                raise AssertionError(f'{mode} returned {result.returncode}: {result.stdout}{result.stderr}')

        for directory, parent, child in ARCHIVES:
            data = json.loads((DATA / directory / 'mainnet.json').read_bytes())
            # Use neither the recorded trace nor any post-state trie nodes.
            bundle = archived_inputs(data)
            run('prove-transfers', bundle, parent, child)
            run('verify-transfers', bundle, parent, child)
            missing = archived_inputs(dict(data, storage=[]))
            run('verify-transfers', missing, parent, child, 'verification failed')
            run('prove-transfers', missing, parent, child, 'Missing authenticated Ethereum trie node')

            # Rehash the singleton receipt trie and header after changing the event data.
            # Only execution of the signed call can establish the expected log.
            header, txs, ommers = rlp_decode(bytes.fromhex(bundle['block']))
            changed = bytearray.fromhex(data['receipt'])
            changed[-1] ^= 1
            header[5] = keccak(rlp_encode([b'\x20\x80', bytes(changed)]))
            altered = dict(bundle, receipts=[changed.hex()], header=rlp_encode(header).hex(),
                           block=rlp_encode([header, txs, ommers]).hex())
            wrong_child = keccak(rlp_encode(header)).hex()
            run('verify-transfers', altered, parent, wrong_child, 'verification failed')
            run('prove-transfers', altered, parent, wrong_child, 'Incorrect cumulative gas or receipt')

        # A six-transaction py-evm import covers warm reads, rollback, clearing and re-insertion.
        bundle = json.loads((DATA / 'ethereum_l1_transfer/contract_storage.json').read_bytes())
        parent = '5f2cbff5bf495b9d33749d7f83cc6d14f92145442fa10c6aa32e0debb37ca869'
        child = 'e043b4aaddaf78f66d1e723e9aedb328f8516b3e410b51d56bbd8892f3a8c504'
        for profile in ('transfers', 'transfers-dfri', 'transfers-dfri-192'):
            run('prove-' + profile, bundle, parent, child)
            run('verify-' + profile, bundle, parent, child)
        for index in (3, 6):
            header, txs, ommers = rlp_decode(bytes.fromhex(bundle['block']))
            header[index] = bytes(len(header[index]))
            altered = dict(bundle, block=rlp_encode([header, txs, ommers]).hex())
            run('prove-transfers', altered, parent, keccak(rlp_encode(header)).hex(), 'disagrees with a Paris header')

        # A second independent import records 16 account and header reads per successful call.
        bundle = json.loads((DATA / 'ethereum_l1_transfer/account_reads.json').read_bytes())
        parent = '3c24900d0c4204db96caed7ba72ea3d338afe104483b96604155aeffc757059d'
        child = 'cdcf038b836400853429a72ee4e7b6c51a520036055d9dd72f187af7bbdf8694'
        run('prove-transfers', bundle, parent, child)
        run('verify-transfers', bundle, parent, child)
        runtime, external = bundle['codes']
        external_hash = keccak(bytes.fromhex(external)).hex()
        remaining = [node for node in bundle['parent_nodes'] if not node.endswith(external_hash)]
        if len(remaining) != len(bundle['parent_nodes']) - 1:
            raise AssertionError('Expected exactly one external account leaf')
        for altered, reason in (
                (dict(bundle, codes=[runtime]), 'Missing authenticated Paris external code'),
                (dict(bundle, parent_nodes=remaining), 'Missing authenticated Ethereum trie node'),
                (dict(bundle, ancestors=[bundle['parent_header']]), 'Broken Ethereum ancestor hash link')):
            run('verify-transfers', altered, parent, child, 'verification failed')
            run('prove-transfers', altered, parent, child, reason)


if __name__ == '__main__':
    main(Path(sys.argv[1]).resolve())
