"""Verify Paris contract gas, explicit reverts and state roots from an independent block import."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'ethereum_l1_storage_vm'))
from native_crypto import configure, keccak, rlp_decode, rlp_encode

PARENT = '59856bf6944b8c53c6ca92aa3810b3bb7b5c7a9eb5d6231b3d0b5e126bc5de3f'
CHILD = 'c96c5f7c27e866a988d9edab0a5b2d802da565f194e890f5ce5b3b5c740c8541'


def main(tool):
    configure(tool.parent)
    source = HERE / 'data/ethereum_l1_transfer/contract_calls.json'
    public = json.loads(source.read_text())
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        proof, altered = root / 'block.proof', root / 'block.json'

        def run(mode, block=source, child=CHILD, valid=True, diagnostic='', parent=PARENT):
            proc = subprocess.run([tool, mode, block, parent, child, proof, '12'], text=True, capture_output=True)
            if proc.returncode != (0 if valid else 1) or diagnostic not in proc.stderr:
                raise AssertionError(f'{mode} returned {proc.returncode}\n{proc.stdout[-800:]}\n{proc.stderr[-800:]}')

        for suffix, version in (('transfers', None), ('transfers-dfri', 3), ('transfers-dfri-192', 4)):
            run('prove-' + suffix)
            run('verify-' + suffix)
            if version:
                raw = proof.read_bytes()
                assert raw[:9] == b'C3PARDFR' + bytes([version])
                proof.write_bytes(raw[:8] + bytes([version - 2]) + raw[9:])
                run('verify-' + suffix, valid=False)
                proof.write_bytes(raw)
            # The signed failure returns value to the sender and unused gas to its fee balance.
            header, txs, ommers = rlp_decode(bytes.fromhex(public['block']))
            header[3] = bytes.fromhex(public['reverted_value_state_root'])
            other_child = keccak(rlp_encode(header)).hex()
            altered.write_text(json.dumps(dict(public, block=rlp_encode([header, txs, ommers]).hex())))
            run('prove-' + suffix, altered, other_child, valid=False, diagnostic='disagrees with a Paris header root')
            # Every fetched program has to hash to the recipient account on the authenticated parent path.
            altered.write_text(json.dumps(dict(public, codes=[*public['codes'][:-1], '00'])))
            run('verify-' + suffix, altered, valid=False)

        # A plain transfer block is valid under either settlement relation.
        # Changing only the file tag cannot change the proved verification key.
        transfers = source.with_name('transfers.json')
        plain = json.loads(transfers.read_text())
        parent = 'e5a54fe24ddad72a6e68c945119a1cd6e078854caf04f98c1f6089b881b78e2c'
        child = 'a1117916cbd65b5c3e0bb025dde8621a39fe9c0837731177daebc89e28ecb26f'
        altered.write_text(json.dumps(dict(plain, codes=[])))
        run('prove-transfers-dfri', transfers, child, parent=parent)
        run('verify-transfers-dfri', transfers, child, parent=parent)
        raw = proof.read_bytes()
        proof.write_bytes(raw[:8] + bytes([3]) + raw[9:])
        run('verify-transfers-dfri', altered, child, valid=False, parent=parent)


if __name__ == '__main__':
    main(Path(sys.argv[1]).resolve())
