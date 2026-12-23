"""One fixed native Boolean circuit for Paris EIP-1559 fee and nonce settlement."""

from functools import lru_cache
from pathlib import Path
import subprocess
import tempfile

from bit_program import Program
from paris_block import require


@lru_cache(maxsize=1)
def settlement_template():
    p = Program()
    widths = {}

    def word(name, size):
        widths[name] = size
        return p.from_bytes(p.input_bytes(bytes(size)))

    accounts = []
    for role in ('sender', 'recipient', 'beneficiary'):
        fields = {}
        for phase in ('before', 'after'):
            for name, size in (('nonce', 8), ('balance', 32)):
                fields[name, phase] = word((role, name, phase), size)
        accounts.append(fields)
    nonce = word('signed_nonce', 8)
    maximum = word('upfront', 32)
    debit = word('debit', 32)
    value = word('value', 32)
    tip = word('tip', 32)

    def add_equals(a, b, expected):
        result, carry = p.add(a, b)
        p.equal(result, expected)
        p.equal((carry,), (0,))

    sender, recipient, beneficiary = accounts
    p.equal(nonce, sender['nonce', 'before'])
    add_equals(nonce, p.constant(1, 64), sender['nonce', 'after'])
    for account in (recipient, beneficiary):
        p.equal(account['nonce', 'before'], account['nonce', 'after'])
    _, sufficient = p.add(sender['balance', 'before'], maximum, sub=True)
    p.equal((sufficient,), (1,))
    add_equals(sender['balance', 'after'], debit, sender['balance', 'before'])
    add_equals(recipient['balance', 'before'], value, recipient['balance', 'after'])
    add_equals(beneficiary['balance', 'before'], tip, beneficiary['balance', 'after'])
    return widths, ''.join(f'{op} {lhs} {rhs}\n' for op, lhs, rhs in p.gates), len(p.gates)


def settlement(mode, ctx, accounts, backend, proof):
    tx, header = ctx.tx, ctx.header
    price = tx.effective_gas_price
    values = {
        'signed_nonce': tx.nonce,
        'upfront': tx.value + tx.gas * tx.max_fee_per_gas,
        'debit': tx.value + price * ctx.receipt.gas_used,
        'value': tx.value,
        'tip': (price - header.base_fee_per_gas) * ctx.receipt.gas_used,
    }
    require(len(accounts) == 3, 'Expected three authenticated accounts')
    for role, record in zip(('sender', 'recipient', 'beneficiary'), accounts):
        for name in ('nonce', 'balance'):
            for phase in ('before', 'after'):
                values[role, name, phase] = record[name + '_' + phase]
    widths, gates, count = settlement_template()
    instance = bytearray()
    for name, size in widths.items():
        n = values[name]
        require(type(n) is int and 0 <= n < 1 << (size * 8), 'Settlement value outside integer range')
        instance.extend(n.to_bytes(size, 'big'))
    with tempfile.TemporaryDirectory() as work:
        circuit = Path(work) / 'settlement.path'
        with circuit.open('w') as stream:
            stream.write(f'{len(instance)} {count}\n')
            stream.write(' '.join(format(v, 'x') for v in instance) + '\n')
            stream.write(gates)
        subprocess.run([backend, mode, circuit, proof], check=True)
