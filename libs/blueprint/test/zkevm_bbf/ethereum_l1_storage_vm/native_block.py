"""Prove and verify a single-call Paris storage block using native Blueprint circuits."""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from native_crypto import configure

from native_state import prove_state, verify_state
from paris_block import paris_context

MAGIC = b'BPNL1ST1'
REUSABLE = b'BPNL1ST2'
MAX_MANIFEST = 64 * 1024
MAX_PUBLIC_BLOCK = 256 * 1024
MAX_SHARDS = 80
MAX_EXECUTION = 4 << 20
MAX_SHARD = 32 << 20
MAX_PROOF = 512 << 20
FIELDS = dict(parent_hash=32, block_hash=32, parent_state_root=32, final_state_root=32,
              contract=20, slot=32, before=32, after=32)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_fields(items):
    obj = dict(items)
    require(len(obj) == len(items), 'Duplicate JSON field')
    return obj


def read_statement(path):
    require(path.stat().st_size <= 4096, 'Oversized block statement')
    obj = json.loads(path.read_bytes(), object_pairs_hook=unique_fields)
    require(isinstance(obj, dict) and obj.keys() == FIELDS.keys(), 'Unexpected block statement fields')
    result = {}
    for key, width in FIELDS.items():
        value = obj[key]
        require(isinstance(value, str), f'Expected hex for {key}')
        value = value.removeprefix('0x')
        require(len(value) == 2 * width and all(c in '0123456789abcdefABCDEF' for c in value),
                f'Expected {width} bytes for {key}')
        result[key] = value.lower()
    return result


def read_length(stream, limit):
    prefix = stream.read(4)
    require(len(prefix) == 4, 'Incomplete native proof header')
    size, = struct.unpack('>I', prefix)
    require(0 < size <= limit, 'Invalid native proof section size')
    return size


def manifest_bytes(obj):
    return json.dumps(obj, separators=(',', ':'), sort_keys=True, allow_nan=False).encode('ascii')


def block_context(public, statement):
    context = paris_context(public)
    require(all(bytes.fromhex(statement[field]) == value for field, value in context.identities().items()),
            'Statement disagrees with public block or contract')
    return context


def run_shard(mode, job, backend):
    directory, (plan, public, private) = job
    directory.mkdir(exist_ok=True)
    plan_path, public_path = directory / 'schema', directory / 'inputs.hex'
    plan_path.write_text(plan, encoding='ascii')
    public_path.write_text(public.hex(), encoding='ascii')
    args = [backend, mode, plan_path, public_path]
    if mode == 'prove':
        require(isinstance(private, bytes), 'Missing Keccak shard witness')
        witness_path = directory / 'private.hex'
        witness_path.write_text(private.hex(), encoding='ascii')
        args.append(witness_path)
    else:
        require(private is None, 'Verifier requested private Keccak bytes')
    result = subprocess.run([*args, directory / 'proof'], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    if result.returncode:
        raise ValueError(f'Native Keccak {directory.name} {mode} failed\n{result.stdout[-2000:]}')
    if mode == 'verify' and plan.startswith('pair '):
        keys = [line for line in result.stdout.splitlines() if line.startswith('Blueprint Keccak VK ')]
        require(len(keys) == 1, 'Expected one native Keccak verification key')
        return plan.strip(), keys[0].removeprefix('Blueprint Keccak VK ')


def run_shards(mode, work, shards, backend, jobs):
    require(0 < len(shards) <= MAX_SHARDS, 'Unexpected number of native Keccak proofs')
    tasks = [(work / f'shard-{i:02d}', shard) for i, shard in enumerate(shards)]
    action = 'Proved' if mode == 'prove' else 'Verified'
    keys = {}
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = [pool.submit(run_shard, mode, task, backend) for task in tasks]
        try:
            for count, future in enumerate(as_completed(futures), 1):
                key = future.result()
                if key:
                    shape, digest = key
                    require(keys.setdefault(shape, digest) == digest, 'Different verification keys for one capacity')
                print(f'{action} {count}/{len(tasks)} native Keccak proofs', flush=True)
        finally:
            for future in futures:
                future.cancel()
    for shape, digest in sorted(keys.items()):
        print(f'Keccak verification key ({shape}) {digest}', flush=True)


def component_paths(work, count, magic=MAGIC):
    yield work / 'execution.proof', MAX_EXECUTION if magic == MAGIC else MAX_SHARD
    if magic == REUSABLE:
        yield work / 'settlement.proof', MAX_EXECUTION
    for i in range(count):
        yield work / f'shard-{i:02d}' / 'proof', MAX_SHARD


def pack(path, manifest, work, count, magic=MAGIC):
    encoded = manifest_bytes(manifest)
    limit = MAX_MANIFEST if magic == MAGIC else MAX_PUBLIC_BLOCK
    require(0 < len(encoded) <= limit, 'Oversized native proof manifest')
    # Replace the destination only after all components have been produced.
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        scratch = Path(out.name)
        try:
            out.write(magic + struct.pack('>I', len(encoded)) + encoded)
            for name, limit in component_paths(work, count, magic):
                size = name.stat().st_size
                require(0 < size <= limit, 'Oversized generated proof component')
                require(out.tell() + 4 + size <= MAX_PROOF, 'Oversized block proof')
                out.write(struct.pack('>I', size))
                with name.open('rb') as src:
                    shutil.copyfileobj(src, out)
            out.close()
            scratch.replace(path)
        finally:
            scratch.unlink(missing_ok=True)


def verify(path, statement, work, binaries, jobs):
    require(path.stat().st_size <= MAX_PROOF, 'Oversized block proof')
    with path.open('rb') as src:
        magic = src.read(len(MAGIC))
        require(magic in (MAGIC, REUSABLE), 'Invalid native block proof format')
        size = read_length(src, MAX_MANIFEST if magic == MAGIC else MAX_PUBLIC_BLOCK)
        encoded = src.read(size)
        require(len(encoded) == size, 'Incomplete native proof manifest')
        manifest = json.loads(encoded, object_pairs_hook=unique_fields)
        require(manifest_bytes(manifest) == encoded, 'Noncanonical native proof manifest')
        if magic == REUSABLE:
            from reusable_catalogue import mapping_recipe
            from uniform_state import uniform_shards
            require(type(manifest) is dict and set(manifest) == {'public', 'state'}, 'Invalid public block manifest')
            context = block_context(manifest['public'], statement)
            state = manifest['state']
            recipes = verify_state(state, context, statement)
            shards = uniform_shards([*recipes, mapping_recipe(context, statement)])
        else:
            from native_execution import execution_context, execution_hash_shards
            context = execution_context(statement)
            state = manifest
            shards = verify_state(state, context, statement) + execution_hash_shards(context)
        require(0 < len(shards) <= MAX_SHARDS, 'Unexpected native Keccak proof count')
        for name, limit in component_paths(work, len(shards), magic):
            size = read_length(src, limit)
            data = src.read(size)
            require(len(data) == size, 'Incomplete native component proof')
            name.parent.mkdir(exist_ok=True)
            name.write_bytes(data)
        require(not src.read(1), 'Trailing data after the last native proof')
    if magic == REUSABLE:
        from paris_settlement import settlement
        from reusable_execution import verify_execution
        verify_execution(context, statement, binaries / 'blueprint_ethereum_l1_reusable_execution',
                         work / 'execution.proof')
        settlement('verify', context, state['accounts'], binaries / 'blueprint_ethereum_l1_execution_path',
                   work / 'settlement.proof')
    else:
        from native_execution import native_execution
        native_execution('verify', statement, state['accounts'], binaries / 'blueprint_ethereum_l1_execution_path',
                         work / 'execution.proof')
    run_shards('verify', work, shards, binaries / 'blueprint_ethereum_l1_native_keccak', jobs)
    return len(shards)


def run(args):
    statement = read_statement(args.statement)
    binaries = args.bin_dir.resolve()
    configure(binaries)
    require(1 <= args.jobs <= 16, 'Expected 1 to 16 parallel workers')
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        if args.action == 'prove':
            archive = json.loads(args.witness.read_bytes(), object_pairs_hook=unique_fields)
            if args.fixed_path:
                from native_execution import execution_context, execution_hash_shards, native_execution
                magic = MAGIC
                context = execution_context(statement)
                manifest, shards = prove_state(archive, context, statement)
                shards.extend(execution_hash_shards(context, proving=True))
                native_execution('prove', statement, manifest['accounts'], binaries / 'blueprint_ethereum_l1_execution_path',
                                 work / 'execution.proof')
            else:
                from paris_settlement import settlement
                from reusable_catalogue import mapping_recipe
                from reusable_execution import prove_execution
                from uniform_state import uniform_shards
                magic = REUSABLE
                public = {key: archive[key] for key in ('parent_header', 'block', 'receipt', 'code')}
                context = block_context(public, statement)
                state, recipes = prove_state(archive, context, statement)
                shards = uniform_shards([*recipes, mapping_recipe(context, statement, proving=True)])
                manifest = {'public': public, 'state': state}
                prove_execution(context, statement, binaries / 'blueprint_ethereum_l1_reusable_execution',
                                work / 'execution.proof')
                settlement('prove', context, state['accounts'], binaries / 'blueprint_ethereum_l1_execution_path',
                           work / 'settlement.proof')
            run_shards('prove', work, shards, binaries / 'blueprint_ethereum_l1_native_keccak', args.jobs)
            candidate = work / 'block.proof'
            pack(candidate, manifest, work, len(shards), magic)
            # Keep the verification directory free of proving inputs.
            clean = work / 'verify'
            clean.mkdir()
            count = verify(candidate, statement, clean, binaries, args.jobs)
            # The temp directory can live on a different filesystem to the destination.
            pack(args.proof, manifest, clean, count, magic)
        else:
            count = verify(args.proof, statement, work, binaries, args.jobs)
    print(f'Verified native Blueprint execution and {count} native Keccak proofs for block {statement["block_hash"]}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    cmds = parser.add_subparsers(dest='action', required=True)
    for action in ('prove', 'verify'):
        command = cmds.add_parser(action)
        command.add_argument('statement', type=Path)
        command.add_argument('proof', type=Path)
        command.add_argument('--bin-dir', type=Path, required=True)
        command.add_argument('--jobs', type=int, default=1)
        if action == 'prove':
            command.add_argument('--witness', type=Path, required=True)
            command.add_argument('--fixed-path', action='store_true', help='Use the original block 15,761,305 circuit')
    try:
        run(parser.parse_args())
    except (ValueError, KeyError, TypeError, IndexError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f'{error}\n')
