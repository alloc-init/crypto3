"""Exercise native Keccak sponge padding and private shared bytes in a fresh verifier."""

import argparse
from pathlib import Path
import subprocess
import tempfile

# Ethereum Keccak-256 of the first n bytes of (17 + 91*i) mod 256.
VECTORS = {
    0: 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470',
    135: '2b15811bb75a9ae5695a9ac7cb7dacc6b3b3e10cbb5719e93b25792d76a94b9b',
    136: '3dcbf73f2b40d18a7baa722a9ee15362a7ac1b23b9a2f4b8dbf264ccb6f24eba',
    137: '483ad4016a22a0d2ae8ff31c0b53b8f416c442110a7ce6d6c9f97de6147b501e',
}


def run(tool, root, *args, valid=True):
    r = subprocess.run([tool, *args], cwd=root, capture_output=True, text=True)
    expected = 0 if valid else 1
    if r.returncode != expected:
        raise AssertionError(f'{args[0]} returned {r.returncode}, expected {expected}: {r.stdout}{r.stderr}')


def test(tool, root):
    messages = [f'{32*i} {n} ' + ' '.join(f'w{x}' for x in range(n)) for i, n in enumerate(VECTORS)]
    (root/'plan').write_text('128 137 4\n' + '\n'.join(messages))
    (root/'public').write_text(''.join(VECTORS.values()))
    (root/'private').write_text(bytes((17 + 91*i) % 256 for i in range(137)).hex())
    run(tool, root, 'prove', 'plan', 'public', 'private', 'proof')
    (root/'private').unlink()
    run(tool, root, 'verify', 'plan', 'public', 'proof')
    (root/'public').write_text('ff' + ''.join(VECTORS.values())[2:])
    run(tool, root, 'verify', 'plan', 'public', 'proof', valid=False)


def test_fp8(tool, legacy, root):
    (root/'plan').write_text('32 0 1\n0 0\n')
    (root/'public').write_text(VECTORS[0])
    (root/'private').write_bytes(b'')
    run(tool, root, 'prove', 'plan', 'public', 'private', 'proof')
    (root/'private').unlink()
    run(tool, root, 'verify', 'plan', 'public', 'proof')
    run(legacy, root, 'verify', 'plan', 'public', 'proof', valid=False)
    tagged = (root/'proof').read_bytes()
    if tagged[:8] != b'C3KFP8\x00\x01':
        raise AssertionError('The FP8 proof must carry the 64-query format tag')
    (root/'proof').write_bytes(tagged[8:])
    run(tool, root, 'verify', 'plan', 'public', 'proof', valid=False)
    (root/'proof').write_bytes(tagged)
    (root/'public').write_text('00' * 32)
    run(tool, root, 'verify', 'plan', 'public', 'proof', valid=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('backend', type=Path)
    parser.add_argument('--check-fp8-against', type=Path, metavar='LEGACY_BACKEND')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        if args.check_fp8_against:
            test_fp8(args.backend.resolve(), args.check_fp8_against.resolve(), Path(work))
        else:
            test(args.backend.resolve(), Path(work))
