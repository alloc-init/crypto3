"""Use the Crypto3 public-data verifier and canonical Ethereum wire encodings."""

import json
import os
from functools import lru_cache
from pathlib import Path
import subprocess


PROGRAM = 'blueprint_ethereum_l1_public_data' + ('.exe' if os.name == 'nt' else '')
_directory = None


def configure(directory):
    global _directory
    _directory = Path(directory).resolve()


def _call(program, operation, payload):
    result = subprocess.run([program, operation], input=payload, capture_output=True)
    if result.returncode:
        raise ValueError(f'Crypto3 {operation}: {result.stderr.decode(errors="replace").strip()}')
    return result.stdout


_cached_call = lru_cache(maxsize=256)(_call)


def run(operation, payload):
    directory = _directory or Path(os.environ.get('BLUEPRINT_ETHEREUM_BIN_DIR', 'build/libs/blueprint/test/zkevm_bbf')).resolve()
    # Trie nodes and header fields recur across calls. Whole block and witness
    # records can be much larger and are only needed for their current call.
    invoke = _cached_call if len(payload) <= 4096 else _call
    return invoke(directory / PROGRAM, operation, bytes(payload))


def keccak(payload):
    return run('keccak', payload)


def sha256(payload):
    return run('sha256', payload)


def rlp_encode(value):
    if isinstance(value, (tuple, list)):
        return run('rlp-list', b''.join(rlp_encode(element) for element in value))
    if type(value) is int:
        value = value.to_bytes((value.bit_length() + 7) // 8, 'big')
    if not isinstance(value, bytes):
        raise TypeError('Expected RLP bytes, an unsigned integer or a list')
    return run('rlp-string', value)


def rlp_decode(raw):
    def unpack(node):
        if isinstance(node, list):
            return [unpack(child) for child in node]
        return bytes.fromhex(node)
    return unpack(json.loads(run('rlp-decode', raw)))
