"""Cross-process proof files for the fixed Paris BN254 settlement dFRI protocol."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'ethereum_l1_storage_vm'))
from native_crypto import configure, keccak, rlp_decode, rlp_encode

FIXTURES = HERE / 'data' / 'ethereum_l1_transfer'
PARENT = 'e5a54fe24ddad72a6e68c945119a1cd6e078854caf04f98c1f6089b881b78e2c'
CHILD = 'a1117916cbd65b5c3e0bb025dde8621a39fe9c0837731177daebc89e28ecb26f'
MIXED_CHILD = '7f21b8d083080b69e4e101d5558dc5f738d02e65a0c47700eebaef1a5519ed7e'
BN254_SCALAR_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617


def main(tool):
    configure(tool.parent)
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        public = FIXTURES / 'transfers.json'
        proof = work / 'block.dfri'

        def run(mode, source=public, parent=PARENT, child=CHILD, capacity=4, expect=True, path=proof):
            result = subprocess.run([tool, mode, source, parent, child, path, str(capacity)],
                                    capture_output=True, text=True)
            if result.returncode != (0 if expect else 1):
                raise AssertionError(f'{mode} returned {result.returncode}: {result.stdout}{result.stderr}')

        prove, verify = 'prove-transfers-dfri', 'verify-transfers-dfri'
        run(prove)
        run(verify)
        run(verify, capacity=3, expect=False)
        canonical = proof.read_bytes()
        assert canonical[:10] == b'C3PARDFR\x01\x04' and len(canonical) < 32 * 1024**2
        assert canonical[11:43] == bytes.fromhex(PARENT) and canonical[43:75] == bytes.fromhex(CHILD)
        print(f'Four-settlement dFRI file: {len(canonical)} bytes')

        def reject(change):
            altered = bytearray(canonical)
            change(altered)
            proof.write_bytes(altered)
            run(verify, expect=False)

        # Header/shape failures and fixed-width canonical field encoding.
        for offset, value in ((0, 0), (8, 2), (9, 0), (9, 17), (9, 255), (10, 0), (10, 255)):
            reject(lambda data, i=offset, v=value: data.__setitem__(i, v))
        # The 512-row circuit uses eight unit FRI rounds. Its first final
        # coefficient follows the eight Keccak commitments in the v1 file.
        scalar = 75 + 8 * 32
        reject(lambda data: data.__setitem__(slice(scalar, scalar + 32), BN254_SCALAR_MODULUS.to_bytes(32, 'big')))
        reject(lambda data: data.__setitem__(slice(scalar, scalar + 32), b'\xff' * 32))
        reject(lambda data: data.__setitem__(75, data[75] ^ 1))
        reject(lambda data: data.__setitem__(-1, data[-1] ^ 1))
        reject(lambda data: data.extend(b'\x00'))
        reject(lambda data: data.pop())
        proof.write_bytes(canonical[:75])
        run(verify, expect=False)
        with proof.open('wb') as out:
            out.truncate(32 * 1024**2 + 1)
        run(verify, expect=False)

        # Same signed transactions and state transition under a distinct,
        # correctly rehashed child. Relabeling the outer file must still fail.
        candidate = work / 'other.json'
        other = json.loads(public.read_bytes())
        header, transactions, ommers = rlp_decode(bytes.fromhex(other['block']))
        header[13] = bytes(byte ^ 1 for byte in header[13])
        assert keccak(rlp_encode(header)).hex() == MIXED_CHILD
        other['block'] = rlp_encode([header, transactions, ommers]).hex()
        other['block_hash'] = MIXED_CHILD
        candidate.write_text(json.dumps(other))
        alternate = work / 'other.dfri'
        run(prove, source=candidate, child=MIXED_CHILD, path=alternate)
        run(verify, source=candidate, child=MIXED_CHILD, path=alternate)
        proof.write_bytes(canonical[:43] + bytes.fromhex(MIXED_CHILD) + canonical[75:])
        run(verify, source=candidate, child=MIXED_CHILD, expect=False)
        proof.write_bytes(canonical)
        run(verify, source=candidate, child=MIXED_CHILD, expect=False)
        run('verify-transfers', expect=False)
        other = json.loads(public.read_bytes())
        other['receipts'].reverse()
        candidate.write_text(json.dumps(other))
        run(verify, source=candidate, expect=False)

        # Check that the ordinary multi-step proof format and command still work.
        regular = work / 'ordinary.proof'
        run('prove-transfers', path=regular)
        run('verify-transfers', path=regular)
        run(verify, path=regular, expect=False)

        calls = FIXTURES / 'precompiles.json'
        calls_child = 'df5eba19eb16a3929a391d67790baca424f00b0c925ca99532cc0d85dc27950a'
        calls_proof = work / 'precompiles.dfri'
        run(prove, source=calls, child=calls_child, capacity=15, path=calls_proof)
        run(verify, source=calls, child=calls_child, capacity=15, path=calls_proof)
        run(verify, source=calls, child=calls_child, capacity=14, path=calls_proof, expect=False)

        creations = FIXTURES / 'contract_creations.json'
        create_parent = '7df15a877b1024ee38b63fe586188bfb41e9b218f499025d1edb3fca0c2d24f4'
        create_child = '209f2c3a3e798c4fc9871d96524d70e1386bf5fb0cfe54a2b81c277d17942c12'
        creation_proof = work / 'contracts.dfri'
        run(prove, source=creations, parent=create_parent, child=create_child, capacity=11, path=creation_proof)
        run(verify, source=creations, parent=create_parent, child=create_child, capacity=11, path=creation_proof)
        run(verify, source=creations, parent=create_parent, child=create_child, capacity=11, path=calls_proof, expect=False)


if __name__ == '__main__':
    main(Path(sys.argv[1]).resolve())
