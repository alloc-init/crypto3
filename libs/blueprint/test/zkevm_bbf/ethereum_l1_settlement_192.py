"""Cross-check both verifier-selected Paris query profiles on the same public blocks."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'ethereum_l1_storage_vm'))
from native_crypto import configure, keccak, rlp_decode, rlp_encode

tool = Path(sys.argv[1]).resolve()
configure(tool.parent)
source = HERE / 'data/ethereum_l1_transfer/transfers.json'
parent = 'e5a54fe24ddad72a6e68c945119a1cd6e078854caf04f98c1f6089b881b78e2c'
child = 'a1117916cbd65b5c3e0bb025dde8621a39fe9c0837731177daebc89e28ecb26f'


def run(mode, public, expected_child, proof, limit, *, valid=True):
    result = subprocess.run([tool, mode, public, parent, expected_child, proof, str(limit)], capture_output=True, text=True)
    if result.returncode != (0 if valid else 1):
        raise AssertionError(f'{mode} returned {result.returncode}\n{result.stdout[-1400:]}\n{result.stderr[-1400:]}')


with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    old, candidate, edited = (root / name for name in ('standard.proof', 'experimental.proof', 'changed.proof'))
    public = json.loads(source.read_text())
    header, _, _ = rlp_decode(bytes.fromhex(public['block']))
    header[3] = rlp_decode(bytes.fromhex(public['parent_header']))[3]
    header[4] = header[5] = keccak(rlp_encode(b''))
    header[10] = b''
    empty_hash = keccak(rlp_encode(header)).hex()
    empty = root / 'empty.json'
    empty.write_text(json.dumps(dict(public, block=rlp_encode([header, [], []]).hex(), receipts=[], parent_nodes=[])))
    for src, anchor, cap, legacy, stronger in (
            (source, child, 4, 'transfers-dfri', 'transfers-dfri-192'),
            (empty, empty_hash, 0, 'transfers', 'transfers-empty-192')):
        run('prove-' + legacy, src, anchor, old, cap)
        run('verify-' + legacy, src, anchor, old, cap)
        run('prove-' + stronger, src, anchor, candidate, cap)
        run('verify-' + stronger, src, anchor, candidate, cap)
        run('verify-' + stronger, src, anchor, old, cap, valid=False)
        run('verify-' + legacy, src, anchor, candidate, cap, valid=False)
        previous, current = old.read_bytes(), candidate.read_bytes()
        if cap:
            assert previous[:9] == b'C3PARDFR\x01' and current[:9] == b'C3PARDFR\x02'
            retagged_old = current[:9] + previous[9:]
            retagged_new = previous[:9] + current[9:]
        else:
            assert current[:9] == b'C3PAREMP\x02'
            retagged_old = current[:9] + previous
            retagged_new = current[9:]
        assert len(current) > 2 * len(previous)
        edited.write_bytes(retagged_old)
        run('verify-' + stronger, src, anchor, edited, cap, valid=False)
        edited.write_bytes(retagged_new)
        run('verify-' + legacy, src, anchor, edited, cap, valid=False)
        for malformed in (current[:-1], current + b'\x00'):
            edited.write_bytes(malformed)
            run('verify-' + stronger, src, anchor, edited, cap, valid=False)
        print(f'{stronger} verified {len(current)} proof bytes; legacy verified {len(previous)} bytes')
    run('prove-transfers-empty-192', source, child, edited, 4, valid=False)
    run('prove-transfers-dfri-192', empty, empty_hash, edited, 0, valid=False)
