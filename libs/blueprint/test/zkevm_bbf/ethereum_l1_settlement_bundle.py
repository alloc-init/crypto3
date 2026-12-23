"""Verify a two-field Crypto3 bundle against the archived Paris block 16,899,880."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
TOOLS = HERE / 'ethereum_l1_storage_vm'
sys.path.insert(0, str(TOOLS))
from native_crypto import configure, keccak, rlp_decode, rlp_encode
from paris_settlement_bundle import MAGIC, pack, unpack

PARENT = 'f0e97e1cf7a7d7935d24be7746918ce2751ea81f7cd93c939ed482ece5f5091b'
CHILD = '2030f0f12bfc64e7b50e381089b9902f9ccbfebae659dfaf0cbe020f09fd0dc3'


def main(settlement_tool, queries):
    configure(settlement_tool.parent)
    archived = json.loads((HERE / 'data/ethereum_l1_transfer/mainnet.json').read_bytes())
    public = dict(parent_header=archived['parent_header'], block=archived['block'], receipts=[archived['receipt']],
                  parent_nodes=sorted({n for a in archived['accounts'].values() for n in a['before']['proof']}))
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        source, proof = root / 'block.json', root / 'block.proof'
        source.write_text(json.dumps(archived))

        def run(action, child=CHILD, valid=True, blocks=16, expected_queries=queries, capacity=1):
            cmd = [sys.executable, '-S', '-B', TOOLS / 'paris_settlement_bundle.py', action, source, PARENT, child, proof,
                   '--transactions', str(capacity), '--keccak-blocks', str(blocks), '--bin-dir', settlement_tool.parent]
            if expected_queries != 192:
                cmd.extend(('--queries', str(expected_queries)))
            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.returncode != (0 if valid else 1):
                raise AssertionError(f'{action}, exit {result.returncode}: {result.stdout}{result.stderr}')

        run('prove')
        run('verify')
        body, settlement = root / 'body', root / 'settlement'
        unpack(proof, body, settlement, queries)
        expected_tag = b'C3KFP8\x00' + (b'\x01' if queries == 64 else b'\x02')
        if body.read_bytes()[:8] != expected_tag:
            raise AssertionError(f'Expected the {queries}-query FP8 body format tag')
        other_queries = 192 if queries == 64 else 64
        run('verify', expected_queries=other_queries, valid=False)
        body_tool = settlement_tool.with_name('blueprint_ethereum_l1_native_keccak_fp8' + settlement_tool.suffix)
        other_mode = 'verify-anchored-body-192' if other_queries == 192 else 'verify-anchored-body'
        relabeled = root / 'relabeled.body'
        wire = bytearray(body.read_bytes())
        wire[7] = 2 if other_queries == 192 else 1
        relabeled.write_bytes(wire)
        for path in (body, relabeled):
            rejected = subprocess.run([body_tool, other_mode, source, CHILD, path, '16'], capture_output=True)
            if rejected.returncode != 1:
                raise AssertionError(f'{other_mode} returned {rejected.returncode} for {path.name}, expected rejection')
        # Changing the outer version alone cannot change either trusted child setup.
        with proof.open('r+b') as out:
            out.write(MAGIC[other_queries])
        run('verify', expected_queries=other_queries, valid=False)
        pack(proof, body, settlement, queries)
        run('verify', blocks=1, valid=False)
        with proof.open('ab') as out:
            out.write(b'\x00')
        run('verify', valid=False)

        # Both candidate headers commit to exactly the same ordered transactions,
        # receipts and state roots. The original FP8 body must still bind its own header.
        header, transactions, ommers = rlp_decode(bytes.fromhex(public['block']))
        header[13] = bytes(byte ^ 1 for byte in header[13])
        other = keccak(rlp_encode(header)).hex()
        source.write_text(json.dumps({**public, 'block': rlp_encode([header, transactions, ommers]).hex()}))
        suffix = '-192' if queries == 192 else ''
        for action in ('prove-transfers-dfri' + suffix, 'verify-transfers-dfri' + suffix):
            subprocess.run([settlement_tool, action, source, PARENT, other, settlement, '1'], check=True)
        pack(proof, body, settlement, queries)
        run('verify', child=other, valid=False)

        if queries == 192:
            header[3] = rlp_decode(bytes.fromhex(public['parent_header']))[3]
            header[4] = header[5] = keccak(rlp_encode(b''))
            header[6], header[10] = bytes(256), b''
            empty_child = keccak(rlp_encode(header)).hex()
            source.write_text(json.dumps(dict(parent_header=public['parent_header'], parent_nodes=[],
                                              receipts=[], block=rlp_encode([header, [], []]).hex())))
            run('prove', child=empty_child, capacity=0)
            run('verify', child=empty_child, capacity=0)
            run('verify', child=empty_child, capacity=0, expected_queries=64, valid=False)


if __name__ == '__main__':
    main(Path(sys.argv[1]).resolve(), int(sys.argv[2]))
