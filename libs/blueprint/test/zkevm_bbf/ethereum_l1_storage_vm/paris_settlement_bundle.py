"""Prove or verify a Paris block's authenticated body and ordered settlements with Crypto3."""

import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from native_block import read_length, unique_fields


MAGIC = {64: b'C3PARBL1', 192: b'C3PARBL2'}
BODY_LIMIT = 32 << 20
SETTLEMENT_LIMIT = {64: 32 << 20, 192: 96 << 20}
MAX_PUBLIC_FILE = 32 << 20


def read_bounded(path, limit):
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    if not 0 < len(data) <= limit:
        raise ValueError(f'Invalid size for {path.name}')
    return data


def unpack(source, body, settlement, queries, empty=False):
    with source.open('rb') as inp:
        expected = MAGIC[queries]
        if inp.read(len(expected)) != expected:
            raise ValueError('Paris block proof version differs from the selected query profile')
        limit_settlement = 16 << 20 if empty else SETTLEMENT_LIMIT[queries]
        for path, limit in ((body, BODY_LIMIT), (settlement, limit_settlement)):
            size = read_length(inp, limit)
            data = inp.read(size)
            if len(data) != size:
                raise ValueError('Incomplete Paris block proof')
            path.write_bytes(data)
        if inp.read(1):
            raise ValueError('Unexpected trailing proof data')


def pack(target, body, settlement, queries, empty=False):
    with tempfile.TemporaryDirectory(dir=target.parent) as work:
        staged = Path(work) / 'bundle'
        with staged.open('wb') as out:
            out.write(MAGIC[queries])
            limit_settlement = 16 << 20 if empty else SETTLEMENT_LIMIT[queries]
            for path, limit in ((body, BODY_LIMIT), (settlement, limit_settlement)):
                data = read_bounded(path, limit)
                out.write(struct.pack('>I', len(data)))
                out.write(data)
        os.replace(staged, target)


def archived_inputs(archive):
    """Reduce a single-transaction capture to public inputs, without traces or post-state paths."""
    if 'receipts' in archive or 'parent_nodes' in archive or not isinstance(archive.get('accounts'), dict):
        raise ValueError('Ambiguous or incomplete archived Paris block')
    if 'code' in archive and 'codes' in archive:
        raise ValueError('Ambiguous archived Paris runtime')
    try:
        nodes = {node for account in archive['accounts'].values() for node in account['before']['proof']}
        nodes.update(node for slot in archive.get('storage', []) for node in slot['before']['proof'])
        public = dict(parent_header=archive['parent_header'], block=archive['block'],
                      receipts=[archive['receipt']], parent_nodes=sorted(nodes))
    except (KeyError, TypeError) as error:
        raise ValueError('Invalid archived account or storage path') from error
    for field in ('header', 'transaction', 'transactions', 'codes', 'ancestors'):
        if field in archive:
            public[field] = archive[field]
    if 'code' in archive:
        public['codes'] = [archive['code']]
    return public


def process(args):
    raw = read_bounded(args.public, MAX_PUBLIC_FILE)
    public = json.loads(raw, object_pairs_hook=unique_fields)
    if isinstance(public, dict) and 'receipt' in public:
        public = archived_inputs(public)
        raw = json.dumps(public).encode()
    receipts = public.get('receipts') if isinstance(public, dict) else None
    if not isinstance(receipts, list) or not len(receipts) <= args.transactions <= 16:
        raise ValueError('Block exceeds the selected settlement capacity or lacks its receipt list')
    if args.keccak_blocks <= 0:
        raise ValueError('A positive Keccak permutation capacity is required')
    if any(n < 0 for n in args.precompile_limits):
        raise ValueError('Precompile capacities must be nonnegative')
    suffix = '.exe' if os.name == 'nt' else ''
    settlement_tool = args.bin_dir / ('blueprint_ethereum_l1_block' + suffix)
    body_tool = args.bin_dir / ('blueprint_ethereum_l1_native_keccak_fp8' + suffix)
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        snapshot, body, settlement = root / 'block.json', root / 'body', root / 'settlement'
        snapshot.write_bytes(raw)
        if args.action == 'verify':
            unpack(args.proof, body, settlement, args.queries, empty=not receipts)
        if args.queries == 192:
            settlement_mode = args.action + ('-transfers-dfri-192' if receipts else '-transfers-empty-192')
            body_mode = args.action + '-anchored-body-192'
        else:
            settlement_mode = args.action + ('-transfers-dfri' if receipts else '-transfers')
            body_mode = args.action + '-anchored-body'
        subprocess.run([settlement_tool, settlement_mode, snapshot, args.parent_hash, args.block_hash,
                        settlement, str(args.transactions), *map(str, args.precompile_limits)], check=True)
        subprocess.run([body_tool, body_mode, snapshot, args.block_hash,
                        body, str(args.keccak_blocks)], check=True)
        if args.action == 'prove':
            pack(args.proof, body, settlement, args.queries, empty=not receipts)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prove', 'verify'))
    parser.add_argument('public', type=Path)
    parser.add_argument('parent_hash')
    parser.add_argument('block_hash')
    parser.add_argument('proof', type=Path)
    parser.add_argument('--transactions', required=True, type=int)
    parser.add_argument('--keccak-blocks', required=True, type=int)
    parser.add_argument('--queries', choices=(64, 192), type=int, default=192,
                        help='FRI query draws per child (default: 192)')
    parser.add_argument('--precompile-limits', nargs=2, type=int, default=(), metavar=('MODEXP_BYTES', 'BLAKE2_ROUNDS'))
    parser.add_argument('--bin-dir', required=True, type=Path)
    try:
        process(parser.parse_args())
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f'{error}\n')
