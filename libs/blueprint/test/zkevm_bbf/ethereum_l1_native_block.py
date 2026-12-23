"""Prove Paris block 15,761,305 offline and verify its fixed-path proof in isolation."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
FIXTURE = HERE / 'data' / 'ethereum_l1_storage'
VERIFIER = HERE / 'ethereum_l1_storage_vm'
SOURCES = ('native_crypto.py', 'native_block.py', 'native_state.py', 'native_execution.py', 'execution.py', 'bit_program.py',
           'paris_block.py', 'paris_15761305.json', 'paris_15761305.circuit.gz')
BINARIES = ('blueprint_ethereum_l1_execution_path', 'blueprint_ethereum_l1_native_keccak',
            'blueprint_ethereum_l1_public_data')


def check(command, work, env, description, rejection=None):
    result = subprocess.run(command, cwd=work, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    if rejection is None:
        valid = result.returncode == 0
    else:
        valid = result.returncode > 0 and rejection in result.stdout
    if not valid:
        raise AssertionError(f'{description} (exit {result.returncode}):\n{result.stdout[-3000:]}')
    print(f'PASS {description}', flush=True)


def section_regressions(work, env, verify_cmd, statement):
    # Import the installed verifier itself to obtain its node grammar and file
    # format. The only deserialized inputs are the public statement and proof.
    sys.path.insert(0, str(work))
    try:
        import native_block as native
        from native_execution import execution_context
    finally:
        sys.path.pop(0)
    native.configure(work / 'bin')
    public = native.read_statement(statement)
    ctx = execution_context(public)
    with (work / 'block.proof').open('rb') as f:
        if f.read(len(native.MAGIC)) != native.MAGIC:
            raise AssertionError('Expected a fixed-path block proof')
        manifest = json.loads(f.read(native.read_length(f, native.MAX_MANIFEST)))
        shards = native.verify_state(manifest, ctx, public)
        execution_length = native.read_length(f, native.MAX_EXECUTION)
        # Truncate *inside* the first proof, after its complete length and the
        # valid trie geometry. The failure should come from section framing.
        prefix = f.tell()
        f.seek(0)
        (work / 'truncated.proof').write_bytes(f.read(prefix + 1))
        f.seek(prefix + execution_length)
        # Select the branch giving the parent state root. An input source in
        # this recipe names a linked child digest. Neither its preimage nor
        # any of the private sibling references is needed for this check.
        root_digest = bytes.fromhex(public['parent_state_root'])
        for plan, instance, witness in shards:
            if witness is not None:
                raise AssertionError('Verifier requested a private node assignment')
            lines = plan.splitlines()
            output, size, *wires = lines[1].split()
            start = int(output)
            n = native.read_length(f, native.MAX_SHARD)
            if instance[start:start + 32] != root_digest:
                f.seek(n, os.SEEK_CUR)
                continue
            if len(wires) != int(size) or not any(w.startswith('w') for w in wires):
                raise AssertionError('Expected a root branch with private sibling wires')
            child_link = next(int(w[1:]) for w in wires if w.startswith('p'))
            (work / 'branch.schema').write_text(plan)
            (work / 'branch.proof').write_bytes(f.read(n))
            altered = bytearray(instance)
            altered[child_link] ^= 1
            (work / 'changed-child.hex').write_text(altered.hex())
            break
        else:
            raise AssertionError('No paired node proof opens the parent state root')
    check(verify_cmd('statement.json', 'truncated.proof'), work, env, 'truncated component proof rejected',
          'Incomplete native component proof')
    check([work / 'bin' / BINARIES[1], 'verify', 'branch.schema', 'changed-child.hex', 'branch.proof'],
          work, env, 'changed child digest rejected by the native root-branch proof', 'Invalid native Keccak proof')


def run(args):
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp).resolve()
        # Stage only the modules and binaries needed by the native verifier.
        for name in SOURCES:
            shutil.copyfile(VERIFIER / name, work / name)
        (work / 'bin').mkdir()
        for name in BINARIES:
            if os.name == 'nt':
                name += '.exe'
            shutil.copy2(args.bin_dir / name, work / 'bin' / name)
        shutil.copyfile(FIXTURE / 'statement.json', work / 'statement.json')
        env = os.environ.copy()
        env.pop('PYTHONPATH', None)
        env['PYTHONDONTWRITEBYTECODE'] = '1'
        print('Generating fresh fixed-path proof for block 15761305', flush=True)
        with tempfile.TemporaryDirectory(prefix='blueprint-prover-') as prover:
            shutil.copyfile(FIXTURE / 'mainnet.json', Path(prover) / 'witness.json')
            subprocess.run([sys.executable, '-S', '-B', VERIFIER / 'native_block.py', 'prove',
                            FIXTURE / 'statement.json', work / 'block.proof', '--fixed-path',
                            '--witness', 'witness.json', '--bin-dir', work / 'bin', '--jobs', str(args.jobs)],
                           cwd=prover, env=env, check=True)

        def verify_cmd(statement, proof):
            return [sys.executable, '-S', '-B', 'native_block.py', 'verify', statement, proof,
                    '--bin-dir', 'bin', '--jobs', str(args.jobs)]
        check(verify_cmd('statement.json', 'block.proof'), work, env, 'native statement-only block verification')
        original = json.loads((work / 'statement.json').read_text())
        for field, failure in [('final_state_root', 'Statement disagrees with the public Paris block'),
                               ('after', 'Execution proof rejected')]:
            altered = dict(original)
            altered[field] = (int(original[field], 16) ^ 1).to_bytes(32, 'big').hex()
            (work / 'changed-statement.json').write_text(json.dumps(altered))
            check(verify_cmd('changed-statement.json', 'block.proof'), work, env,
                  f'changed {field} rejected', failure)
        section_regressions(work, env, verify_cmd, work / 'statement.json')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bin-dir', type=Path, required=True)
    parser.add_argument('--jobs', type=int, default=1)
    args = parser.parse_args()
    run(args)
