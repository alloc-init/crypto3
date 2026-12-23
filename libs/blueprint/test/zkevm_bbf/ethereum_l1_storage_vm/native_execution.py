"""Blueprint execution and settlement for the single Paris call in block 15,761,305.

The verifier uses a fixed gate template compiled from public block data and the
contract bytecode. The prover supplies no control-flow, hash or wiring choices.
The state circuit authenticates the same account summaries and code hash.
"""

import argparse
from functools import lru_cache
import gzip
import json
from pathlib import Path
import subprocess
import tempfile

from native_crypto import configure, keccak, sha256

from bit_program import Program
from execution import Execution, require
from paris_block import paris_context

DIRECTORY = Path(__file__).resolve().parent
PROFILE = DIRECTORY / 'paris_15761305.json'
TEMPLATE = DIRECTORY / 'paris_15761305.circuit.gz'
TEMPLATE_SHA256 = '833558ba046b32425b71bd166323a584836323ce39706a5bd47d7be288a99068'
ROLES = ('sender', 'recipient', 'beneficiary')
STATEMENT_WIDTHS = {'parent_hash': 32, 'block_hash': 32, 'parent_state_root': 32,
                    'final_state_root': 32, 'contract': 20, 'slot': 32, 'before': 32, 'after': 32}
ACCOUNT_WIDTHS = {'nonce_before': 8, 'nonce_after': 8, 'balance_before': 32, 'balance_after': 32}
# (preimage byte offset, length, digest byte offset) in this circuit's public column.
HASH_COLUMNS = ((244, 64, 308), (340, 64, 404))


@lru_cache(maxsize=1)
def _public_context():
    context = paris_context(json.loads(PROFILE.read_bytes()))
    require(context.header.block_number == 15_761_305, 'Unexpected fixed execution profile height')
    return context


def _statement_bytes(statement):
    require(set(statement) == set(STATEMENT_WIDTHS), 'Invalid public statement fields')
    out = {}
    for key, width in STATEMENT_WIDTHS.items():
        text = statement[key]
        require(isinstance(text, str), f'Expected hex for {key}')
        value = bytes.fromhex(text.removeprefix('0x'))
        require(len(value) == width, f'Invalid width for {key}')
        out[key] = value
    return out


def execution_context(statement):
    context = _public_context()
    claim = _statement_bytes(statement)
    require(all(claim[k] == value for k, value in context.identities().items()),
            'Statement disagrees with the public Paris block or contract')
    return context


class _SetupProgram(Program):
    """Record positions of statement and ledger bytes in the public column."""
    def __init__(self):
        super().__init__()
        self.positions = {}

    def input_bytes(self, data):
        start = len(self.public)
        result = super().input_bytes(data)
        self.positions.update((wires, start + i) for i, wires in enumerate(result))
        return result

    def byte_offset(self, little_endian_word):
        indices = [self.positions[w] for w in self.to_bytes(little_endian_word)]
        require(indices == list(range(indices[0], indices[0] + len(indices))), 'Noncontiguous instance word')
        return indices[0]


def _constrain_settlement(p, ctx, projected):
    accounts = []
    for role in ROLES:
        fields = {}
        for name, width in ACCOUNT_WIDTHS.items():
            word = p.from_bytes(p.input_bytes(bytes(width)))
            projected[f'{role}.{name}'] = p.byte_offset(word)
            fields[name] = word
        accounts.append(fields)

    tx, header = ctx.tx, ctx.header
    price = tx.effective_gas_price
    tip = (price - header.base_fee_per_gas) * ctx.receipt.gas_used
    charge = tx.value + price * ctx.receipt.gas_used
    required = tx.value + tx.gas * tx.max_fee_per_gas
    require(0 <= charge <= required < 1 << 256 and 0 <= tip < 1 << 256, 'Uint256 fee overflow')
    sender, recipient, beneficiary = accounts
    p.equal(sender['nonce_before'], p.constant(tx.nonce, 64))
    nonce, carry = p.add(sender['nonce_before'], p.constant(1, 64))
    p.equal(nonce, sender['nonce_after'])
    p.equal((carry,), (0,))
    for account in (recipient, beneficiary):
        p.equal(account['nonce_before'], account['nonce_after'])
    _, sufficient = p.add(sender['balance_before'], p.constant(required), sub=True)
    p.equal((sufficient,), (1,))
    for a, b, delta in ((sender['balance_after'], sender['balance_before'], charge),
                        (recipient['balance_before'], recipient['balance_after'], tx.value),
                        (beneficiary['balance_before'], beneficiary['balance_after'], tip)):
        result, carry = p.add(a, p.constant(delta))
        p.equal(result, b)
        p.equal((carry,), (0,))


def build_template():
    # This setup reads consensus RLP and public bytecode. All balances, nonces,
    # slot and allowance values supplied to this compiler are zero placeholders.
    ctx = _public_context()
    p = _SetupProgram()
    vm = Execution(p, ctx.tx, ctx.code, 0, 0, bytes(32), ctx.receipt)
    vm.run()
    require(vm.steps == 208 and vm.cost == ctx.header.gas_used,
            'Unexpected execution path or receipt gas in fixed circuit setup')
    # These Keccak calls have public preimages determined entirely by calldata,
    # sender, and compiler-visible constants. The EVM constrains the preimages
    # to its memory. The template pins their verified digests in the public column.
    require(tuple(vm.hash_columns) == HASH_COLUMNS and all(keccak(m) == d for m, d in vm.hashes),
            'Invalid public mapping hash projection')
    projected = {k: p.byte_offset(word) for k, word in (('slot', vm.slot), ('before', vm.before), ('after', vm.after))}
    for name, expected in ctx.identities().items():
        word = p.from_bytes(p.input_bytes(bytes(len(expected))))
        projected[name] = p.byte_offset(word)
        p.equal(word, p.constant(int.from_bytes(expected, 'big'), len(word)))
    _constrain_settlement(p, ctx, projected)
    gates = ''.join(f'{op} {lhs} {rhs}\n' for op, lhs, rhs in p.gates)
    return {'version': 1, 'profile_hash': ctx.profile_hash, 'public': bytes(p.public).hex(),
            'offsets': projected, 'gate_count': len(p.gates), 'gates': gates}


def _serialized_template():
    return json.dumps(build_template(), separators=(',', ':'), sort_keys=True).encode()


@lru_cache(maxsize=1)
def _load_template():
    raw = gzip.decompress(TEMPLATE.read_bytes())
    require(sha256(raw).hex() == TEMPLATE_SHA256, 'Unexpected fixed execution circuit')
    template = json.loads(raw)
    require(template['version'] == 1 and template['profile_hash'] == _public_context().profile_hash,
            'Fixed execution circuit disagrees with the public block or code')
    return template


def execution_hash_shards(ctx, proving=False):
    """Native Keccak statements linked to fixed EVM operands and the account code hash."""
    from native_state import NodeProof

    template = _load_template()
    require(ctx.profile_hash == template['profile_hash'], 'Unexpected Keccak execution profile')
    public = bytes.fromhex(template['public'])
    # Dynamic statement and ledger fields are the only bytes replaced by
    # native_execution. The KECCAK256 instances refer only to fixed bytes.
    mutable = {i for name, pos in template['offsets'].items()
               for i in range(pos, pos + (ACCOUNT_WIDTHS[name.split('.')[1]] if '.' in name else STATEMENT_WIDTHS[name]))}
    opcodes = NodeProof(proving)
    for pos, width, digest_pos in HASH_COLUMNS:
        require(digest_pos + 32 <= len(public) and pos + width == digest_pos
                and mutable.isdisjoint(range(pos, digest_pos + 32)), 'Invalid fixed KECCAK256 instance')
        opcodes.hash(opcodes.public(public[pos:digest_pos]), public[digest_pos:digest_pos + 32])
    bytecode = NodeProof(proving)
    bytecode.hash(bytecode.public(ctx.code), ctx.code_hash)
    return [opcodes.finish(), bytecode.finish()]


def native_execution(mode, statement, accounts, path_backend, proof_path):
    """Prove/check EVM, gas, and account arithmetic with only the fixed circuit and instance."""
    require(mode in ('prove', 'verify'), 'Unknown native execution mode')
    execution_context(statement)
    require(len(accounts) == len(ROLES), 'Wrong number of account summaries')
    assignment = _statement_bytes(statement)
    for role, account in zip(ROLES, accounts):
        require(set(account) == set(ACCOUNT_WIDTHS), 'Invalid linked account summary')
        for name, width in ACCOUNT_WIDTHS.items():
            value = account[name]
            require(type(value) is int and 0 <= value < 1 << (8 * width), 'Account scalar out of range')
            assignment[f'{role}.{name}'] = value.to_bytes(width, 'big')
    t = _load_template()
    public = bytearray.fromhex(t['public'])
    require(set(assignment) == set(t['offsets']), 'Fixed circuit instance layout differs')
    for name, value in assignment.items():
        offset = t['offsets'][name]
        public[offset:offset + len(value)] = value
    with tempfile.TemporaryDirectory() as work:
        plan = Path(work) / 'execution.path'
        with plan.open('w') as stream:
            stream.write(f"{len(public)} {t['gate_count']}\n")
            stream.write(' '.join(format(v, 'x') for v in public) + '\n')
            stream.write(t['gates'])
        subprocess.run([path_backend, mode, plan, proof_path], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('build-template', 'check-template'))
    parser.add_argument('--bin-dir', type=Path)
    args = parser.parse_args()
    if args.bin_dir:
        configure(args.bin_dir)
    raw = _serialized_template()
    if args.action == 'build-template':
        TEMPLATE.write_bytes(gzip.compress(raw, mtime=0))
    else:
        require(gzip.decompress(TEMPLATE.read_bytes()) == raw, 'Recompiled EVM circuit differs')
    print(f'Fixed Blueprint execution circuit {sha256(raw).hex()}')
