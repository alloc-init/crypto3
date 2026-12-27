"""Prove a pinned-node refund block and verify it using only accepted public inputs."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

binary, fixture = map(lambda value: Path(value).resolve(), sys.argv[1:])
data = json.loads(fixture.read_text())
parent = '0001a284e54d042d2998d373444cc8e53b46d2ca39a70d22d1b4dfc20e0509c6'
child = '0001b300be34605253b3932969925a3647f00c78c323ea3e16a78a85cfb170f4'
# The Go fixture has a 59-nibble extension, occupied branch slots 11 and 12,
# and a four-nibble leaf. Its three recipients take slots 11, 12, 11.
layout = fixture.with_suffix('.layout').read_text()


def run(cwd, args, expected):
    completed = subprocess.run([binary, *args], cwd=cwd, capture_output=True, text=True)
    if completed.returncode != expected:
        raise RuntimeError(f'{args[0]} returned {completed.returncode}, expected {expected}\n'
                           f'{completed.stdout[-1500:]}\n{completed.stderr[-1500:]}')


with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    prover = root / 'prover'
    verifier = root / 'verifier'
    prover.mkdir()
    verifier.mkdir()
    keys = ('proposal_parent_hash', 'proposal_parent_height', 'proposal_main_chain_hash',
            'shard_hashes', 'proposal_inbound', 'forwarded')
    proposal = {key: data[key] for key in keys}
    public = ['proposal.json', '1', parent, child, '0.5', 'block.layout']
    for directory in (prover, verifier):
        (directory / 'proposal.json').write_text(json.dumps(proposal))
        (directory / 'block.layout').write_text(layout)
    run(prover, ['profile', fixture, *public[:-1], 'derived.layout'], 0)
    if (prover / 'derived.layout').read_text() != layout:
        raise RuntimeError('Unexpected layout for pinned Go fixture')
    run(prover, ['prove', fixture, *public, 'block.proof'], 0)
    proof = (prover / 'block.proof').read_bytes()
    (verifier / 'block.proof').write_bytes(proof)
    run(verifier, ['verify', *public, 'block.proof'], 0)
    run(prover, ['prove-192', fixture, *public, 'candidate.proof'], 0)
    candidate = (prover / 'candidate.proof').read_bytes()
    tag = b'C3NILBLK\x01\xc0'
    assert candidate.startswith(tag)
    (verifier / 'candidate.proof').write_bytes(candidate)
    run(verifier, ['verify-192', *public, 'candidate.proof'], 0)
    run(verifier, ['verify-192', *public, 'block.proof'], 1)
    run(verifier, ['verify', *public, 'candidate.proof'], 1)
    # Changing the file header alone cannot change the Crypto3 parameters.
    for mode, invalid in [('verify-192', tag + proof), ('verify', candidate[len(tag):]),
                          ('verify-192', candidate[:-1]), ('verify-192', candidate + b'\x00')]:
        (verifier / 'changed.proof').write_bytes(invalid)
        run(verifier, [mode, *public, 'changed.proof'], 1)
    for i, value in ((1, '2'), (2, child), (3, parent), (4, '-1')):
        changed = list(public)
        changed[i] = value
        run(verifier, ['verify', *changed, 'block.proof'], 1)
        run(verifier, ['verify-192', *changed, 'candidate.proof'], 1)
    # Preserve the same dimensions, but verify the wrong ordered transactions.
    wrong = dict(proposal)
    wrong['proposal_inbound'] = list(reversed(proposal['proposal_inbound']))
    (verifier / 'proposal.json').write_text(json.dumps(wrong))
    run(verifier, ['verify', *public, 'block.proof'], 1)
    run(verifier, ['verify-192', *public, 'candidate.proof'], 1)
    (verifier / 'proposal.json').write_text(json.dumps(proposal))
    # Use the equally deep route to the other occupied branch child.
    (verifier / 'block.layout').write_text(layout.replace('6144 11', '6144 12', 1))
    run(verifier, ['verify', *public, 'block.proof'], 1)
    run(verifier, ['verify-192', *public, 'candidate.proof'], 1)
    (verifier / 'block.layout').write_text(layout.replace('0 3', '0 17', 1))
    run(verifier, ['verify', *public, 'block.proof'], 1)
    (verifier / 'block.layout').write_text(layout)
    for invalid in (proof[:-1], proof + b'\x00'):
        (verifier / 'block.proof').write_bytes(invalid)
        run(verifier, ['verify', *public, 'block.proof'], 1)
    print(f'Verified a {len(proof)}-byte 64-query proof and a {len(candidate)}-byte 192-query proof '
          'of the three-refund block in separate processes')
