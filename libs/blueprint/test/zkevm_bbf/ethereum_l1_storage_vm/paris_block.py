"""Public Ethereum data authenticated by the Crypto3 Paris approval verifier."""

from dataclasses import dataclass
import json

from native_crypto import rlp_decode, rlp_encode, run, sha256


def require(condition, message):
    if not condition:
        raise ValueError(message)


@dataclass(frozen=True)
class Transaction:
    sender: bytes
    to: bytes
    data: bytes
    nonce: int
    gas: int
    value: int
    effective_gas_price: int
    max_fee_per_gas: int

    @property
    def intrinsic_gas(self):
        return 21000 + sum(4 if byte == 0 else 16 for byte in self.data)


@dataclass(frozen=True)
class Header:
    block_number: int
    base_fee_per_gas: int
    gas_used: int


@dataclass(frozen=True)
class Log:
    address: bytes
    topics: tuple
    data: bytes


@dataclass(frozen=True)
class Receipt:
    gas_used: int
    logs: tuple


@dataclass(frozen=True)
class Context:
    header: Header
    tx: Transaction
    receipt: Receipt
    code: bytes
    code_hash: bytes
    addresses: tuple
    profile_hash: str
    commitments: dict

    def identities(self):
        return self.commitments


def paris_context(data):
    limits = {'parent_header': 2048, 'block': 65536, 'receipt': 16384, 'code': 24576}
    require(type(data) is dict and data.keys() == limits.keys(), 'Unexpected execution profile data')
    profile = {}
    for name, limit in limits.items():
        value = data[name]
        require(type(value) is str and 0 < len(value) <= 2 * limit, f'Invalid {name} length')
        raw = bytes.fromhex(value)
        require(value == raw.hex(), f'Noncanonical {name} hex encoding')
        profile[name] = raw

    wire = rlp_encode(list(profile.values()))
    verified = json.loads(run('paris-approval', wire))
    commitments = {name: bytes.fromhex(verified[name]) for name in
                   ('parent_hash', 'block_hash', 'parent_state_root', 'final_state_root', 'contract')}
    sender, contract, beneficiary = (bytes.fromhex(verified[k]) for k in ('sender', 'contract', 'beneficiary'))
    tx = Transaction(sender, contract, bytes.fromhex(verified['calldata']), int(verified['nonce']),
                     int(verified['gas_limit']), int(verified['value']), int(verified['effective_gas_price']),
                     int(verified['max_fee_per_gas']))
    header = Header(int(verified['block_number']), int(verified['base_fee']), int(verified['gas_used']))
    # The native verifier has authenticated this exact typed receipt against
    # the signed transaction, the header Bloom and the ordered receipt root.
    _, _, _, logs = rlp_decode(profile['receipt'][1:])
    receipt = Receipt(header.gas_used, tuple(Log(address, tuple(int.from_bytes(t, 'big') for t in topics), payload)
                                             for address, topics, payload in logs))
    return Context(header, tx, receipt, profile['code'], bytes.fromhex(verified['code_hash']),
                   (sender, contract, beneficiary), sha256(wire).hex(), commitments)
