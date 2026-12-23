"""Check two different private trie byte layouts against one native Keccak circuit."""

import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'ethereum_l1_storage_vm'))
from native_crypto import configure, keccak
from native_state import NodeProof
from uniform_state import uniform_shards


def recipe(pre, post, suffix, proving):
    node = NodeProof(proving)
    shared = node.private(len(suffix), suffix if proving else None)
    a = node.public(pre) + shared
    b = shared + node.public(post)
    node.hash(a, keccak(pre + suffix))
    node.hash(b, keccak(suffix + post))
    return uniform_shards([node.finish()])[0]


def check(args, good=True):
    run = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if (run.returncode == 0) != good:
        raise AssertionError(run.stdout[-3000:])
    keys = [line for line in run.stdout.splitlines() if line.startswith('Blueprint Keccak VK ')]
    if good and len(keys) != 1:
        raise AssertionError('Expected the native verification key in the backend output')
    return keys


def run(backend):
    configure(backend.parent)
    # A private index may be copied within one proof only. Refusing this
    # recipe prevents independent, unbound assignments on either side.
    cross = NodeProof(False)
    hidden = cross.private(1)
    for _ in range(3):
        cross.hash(hidden, bytes(32))
    try:
        uniform_shards([cross.finish()])
    except ValueError as error:
        if 'crosses native Keccak pairs' not in str(error):
            raise
    else:
        raise AssertionError('Accepted a private source shared between proofs')
    public_instances = []
    keys = []
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        plan = work / 'pair'
        for i, size in enumerate((136, 170)):
            # One message ends in the second rate block, the other in the first.
            inputs = (bytes(range(size)), b'tail' * (3+i), bytes(range(33 + 7*i)))
            spec, public, secret = recipe(*inputs, True)
            assert recipe(*inputs, False) == (spec, public, None)
            assert spec == 'pair 2\n'
            plan.write_text(spec)
            (work / 'pub').write_text(public.hex())
            (work / 'private').write_text(secret.hex())
            proof = work / f'{i}.proof'
            keys.extend(check([backend, 'prove', plan, work / 'pub', work / 'private', proof]))
            (work / 'private').unlink()
            keys.extend(check([backend, 'verify', plan, work / 'pub', proof]))
            public_instances.append(public)
        if len(set(keys)) != 1:
            raise AssertionError('Paired messages produced different native verification keys')
        # Reusing a proof for a different message pair must fail with the same setup.
        (work / 'pub').write_text(public_instances[0].hex())
        check([backend, 'verify', plan, work / 'pub', work / '1.proof'], good=False)
        # Alter only the second message's binding to the first private byte.
        mutated = bytearray(public_instances[1])
        stride = len(mutated) // 2
        mutated[stride + 2 + 32] ^= 1
        (work / 'pub').write_text(mutated.hex())
        check([backend, 'verify', plan, work / 'pub', work / '1.proof'], good=False)
        print('Verified two byte layouts under pair 2 and rejected a different instance and altered sibling routing')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('backend', type=Path)
    run(parser.parse_args().backend.resolve())
