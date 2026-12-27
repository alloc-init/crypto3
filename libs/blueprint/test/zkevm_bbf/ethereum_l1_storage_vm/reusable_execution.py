"""A fixed single-frame Paris instruction circuit with private stack, memory and PC.

The prover assigns 256 step rows. The verifier fills a public lookup catalogue
from the entire bytecode, signed transaction, receipt and storage statement.
Every block uses the same row equations and the same table dimensions.
"""

from functools import lru_cache
from pathlib import Path
import subprocess
import tempfile

STEPS, TABLE_ROWS, TABLE_COLUMNS = 256, 512, 16
STACK, MEMORY = 24, 8
BASE, PAD_PC, PAD = 65536, 32768, 0xFE
MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617
MASK = (1 << 256) - 1
OPS = (
    0,
    1,
    3,
    0x10,
    0x11,
    0x12,
    0x14,
    0x15,
    0x16,
    0x1B,
    0x1C,
    0x20,
    0x33,
    0x34,
    0x35,
    0x36,
    0x50,
    0x51,
    0x52,
    0x55,
    0x56,
    0x57,
    0x5B,
    0x60,
    0x80,
    0x90,
    0xA3,
    0xF3,
    PAD,
)
BINARY = (1, 3, 0x10, 0x11, 0x12, 0x14, 0x16, 0x1B, 0x1C)
SOURCES = (0x33, 0x34, 0x36)
MEMOPS = (0x20, 0x51, 0x52, 0xA3, 0xF3)
GAS = {
    0: 0,
    1: 3,
    3: 3,
    0x10: 3,
    0x11: 3,
    0x12: 3,
    0x14: 3,
    0x15: 3,
    0x16: 3,
    0x1B: 3,
    0x1C: 3,
    0x20: 42,
    0x33: 2,
    0x34: 2,
    0x35: 3,
    0x36: 2,
    0x50: 2,
    0x51: 3,
    0x52: 3,
    0x55: 22100,
    0x56: 8,
    0x57: 10,
    0x5B: 1,
    0x60: 3,
    0x80: 3,
    0x90: 3,
    0xA3: 1756,
    0xF3: 0,
    PAD: 0,
}


class Expression:
    def __init__(self, schema, index):
        self.schema, self.index = schema, index

    def operation(self, op, other, reverse=False):
        if type(other) is int:
            other = self.schema.expression('c', other, 0)
        a, b = self.index, other.index
        return self.schema.expression(op, b if reverse else a, a if reverse else b)

    def __add__(self, other):
        return self.operation('+', other)

    __radd__ = __add__

    def __sub__(self, other):
        return self.operation('-', other)

    def __rsub__(self, other):
        return self.operation('-', other, True)

    def __mul__(self, other):
        return self.operation('*', other)

    __rmul__ = __mul__


class Schema:
    def __init__(self):
        self.columns = {}
        self.exprs = {}
        self.rules = []

    def expression(self, op, a, b):
        term = (op, a, b)
        i = self.exprs.setdefault(term, len(self.exprs))
        return Expression(self, i)

    def cell(self, name, delta=0):
        c = self.columns.setdefault(name, len(self.columns))
        return self.expression('v', c, delta)

    def rule(self, kind, value, first=0, end=STEPS):
        self.rules.append((kind, first, end, value.index))

    def text(self):
        lines = [(len(self.columns), len(self.exprs), len(self.rules)), *self.exprs, *self.rules]
        return ''.join(' '.join(map(str, row)) + '\n' for row in lines)


def packet(tag, *values):
    total = 0
    for v in reversed(values):
        total = total * BASE + v
    return total * BASE + tag


@lru_cache(maxsize=1)
def fixed_schema():
    s = Schema()
    v = s.cell

    def eq(e):
        s.rule('q', e)

    def byte(e):
        s.rule('b', e)

    def boolean(e):
        eq(e * (e - 1))

    def lookup(enabled, tag, *digits):
        s.rule('l', enabled * packet(tag, *digits))

    def bounded(name):
        e, h = v(name), v(name + '_high')
        byte(h)
        byte(e - 256 * h)
        return e

    pc, aux, imm, result, target = [bounded(k) for k in ('pc', 'aux', 'imm', 'result', 'target')]
    kind = v('kind')
    flags = {op: v('op' + str(op)) for op in OPS}

    def active(ops):
        return sum(flags[o] for o in ops)

    for f in flags.values():
        boolean(f)
    eq(sum(flags.values()) - 1)
    eq(kind - sum(op * flag for op, flag in flags.items()))
    lookup(1, 1, pc, kind, aux, imm)
    stack = [v(f'stack{i}') for i in range(STACK)]
    mem = [v(f'memory{i}') for i in range(MEMORY)]
    a, b = stack[:2]
    depth = v('depth')
    byte(depth)
    byte(STACK - depth)

    idx = [v(f'index{i}') for i in range(1, 17)]
    for bit in idx:
        boolean(bit)
    indexed = flags[0x80] + flags[0x90]
    eq(sum(idx) - indexed)
    eq(indexed * aux - sum((i + 1) * x for i, x in enumerate(idx)))
    need = active((0x15, 0x35, 0x50, 0x51, 0x56)) + 2 * active((*BINARY, 0x20, 0x52, 0x55, 0x57, 0xF3))
    need = need + 5 * flags[0xA3] + indexed * aux + flags[0x90]
    byte(depth - need)
    adds = active((0x60, 0x80, *SOURCES))
    pops = active((0x50, 0x56))
    pair = active((0x52, 0x55, 0x57, 0xF3))
    combine = active((*BINARY, 0x20))
    replace = active((0x15, 0x35, 0x51))
    preserve = active((0, 0x5B, 0x90, PAD))
    log = flags[0xA3]
    eq(v('depth', 1) - depth - adds + pops + 2 * pair + combine + 5 * log)
    dup = sum(x * stack[i] for i, x in enumerate(idx))
    swap = sum(x * stack[i + 1] for i, x in enumerate(idx))
    eq(flags[0x80] * (result - dup))
    eq(flags[0x60] * (result - imm))
    for k in range(STACK):

        def read(index):
            return stack[index] if index < STACK else 0

        if k:
            out = adds * stack[k - 1] + (combine + pops) * read(k + 1) + (replace + preserve) * stack[k]
            if k <= 16:
                out = out + flags[0x90] * idx[k - 1] * (a - stack[k])
        else:
            out = (
                (adds + combine + replace) * result + pops * read(1) + preserve * a + flags[0x90] * (swap - a)
            )
        eq(v(f'stack{k}', 1) - out - pair * read(k + 2) - log * read(k + 5))

    # Integer identifiers come from a unique sorted list of uint256 words.
    # Small integers [0,255] have their own numeric value as identifier.
    big = v('wide')
    boolean(big)
    arith = active((1, 3))
    eq(big * (1 - arith))
    small = arith - big
    for x in (a, b, result):
        byte(small * x)
    eq((flags[1] * (1 - big)) * (result - a - b))
    eq((flags[3] * (1 - big)) * (result - a + b))
    special = active((0x16, 0x1B, 0x1C)) + big
    lookup(special, 2, kind, a, b, result)

    comparison = active((0x10, 0x11, 0x12))
    byte(v('cmp_lo'))
    byte(v('cmp_hi'))
    boolean(comparison * result)
    # Strict order is checked by a nonnegative difference on the selected side.
    delta = (flags[0x10] + flags[0x12]) * (b - a) + flags[0x11] * (a - b)
    eq(comparison * ((2 * result - 1) * delta - result - v('cmp_lo') - 256 * v('cmp_hi')))
    for x in (a, b):
        lookup(flags[0x12], 4, x)  # This profile restricts SLT to nonnegative words.
    equality = flags[0x14] + flags[0x15]
    diff = a - flags[0x14] * b
    eq(equality * (diff * v('equal_inverse') - (1 - result)))
    eq(equality * diff * result)

    for op in SOURCES:
        lookup(flags[op], 5, op, result)
    lookup(flags[0x35], 6, a, result)

    taken = v('taken')
    boolean(taken)
    jump, conditional = flags[0x56], flags[0x57]
    eq(taken * (1 - jump - conditional))
    eq(jump * (taken - 1))
    eq(conditional * (b * v('jump_inverse') - taken))
    eq(conditional * b * (1 - taken))
    lookup(taken, 3, a, target)
    halt = flags[0] + flags[0xF3] + flags[PAD]
    eq(v('pc', 1) - halt * PAD_PC - taken * target - (1 - halt - taken) * (pc + 1 + flags[0x60] * aux))

    access = active(MEMOPS)
    indexes = [v(f'mem_index{i}') for i in range(MEMORY)]
    for flag in indexes:
        boolean(flag)
    eq(sum(indexes) - access)
    offset = sum(i * x for i, x in enumerate(indexes))
    eq(access * a - offset * 32)
    selected = sum(x * m for x, m in zip(indexes, mem))
    eq(flags[0x51] * (result - selected))
    for i, x in enumerate(indexes):
        eq(v(f'memory{i}', 1) - mem[i] - flags[0x52] * x * (b - mem[i]))
    eq(flags[0x20] * a)
    eq(flags[0x20] * (b - 64))
    eq((log + flags[0xF3]) * (b - 32))
    lookup(flags[0x20], 7, mem[0], mem[1], result)
    lookup(flags[0x55], 8, a, b)
    lookup(log, 9, stack[2], stack[3], stack[4], selected)
    memory_end = offset + access + flags[0x20]
    old, new = v('words'), v('words', 1)
    eq((new - old) * (new - memory_end))
    byte(new - old)
    byte(new - memory_end)
    byte(MEMORY - new)
    eq(v('gas', 1) - v('gas') + sum(GAS[o] * flags[o] for o in OPS) + 3 * (new - old))
    for name, inc, final in [('writes', flags[0x55], 1), ('logs', log, 1), ('hashes', flags[0x20], 2)]:
        eq(v(name, 1) - v(name) - inc)
        s.rule('q', v(name), 0, 1)
        s.rule('q', v(name, 1) - final, STEPS - 1, STEPS)
    for x in [pc, depth, old, *stack, *mem]:
        s.rule('q', x, 0, 1)
    # These scalars enter packed lookups. Bound them as integers before
    # comparing encodings in Fr, including the final padding-row value.
    for rotation, first, end in ((0, 0, 1), (1, STEPS - 1, STEPS)):
        packed = 0
        for i in reversed(range(8)):
            digit = v(f'gas_byte{i}', rotation)
            s.rule('b', digit, first, end)
            packed = 256 * packed + digit
        s.rule('q', v('gas', rotation) - packed, first, end)
    s.rule('l', packet(10, v('gas')), 0, 1)
    s.rule('l', packet(11, v('gas', 1)), STEPS - 1, STEPS)
    s.rule('q', v('pc', 1) - PAD_PC, STEPS - 1, STEPS)
    return s


def inverse(x):
    return pow(x, -1, MODULUS) if x else 0


def step_assignments(ctx, statement, program, words):
    """Populate private CPU registers by executing the supported Paris instructions."""
    from native_crypto import keccak

    ids = {word: i for i, word in enumerate(words)}
    result_rows = []
    pc = depth_words = writes = logs = hashes = 0
    tx = ctx.tx
    gas = tx.gas - 21000 - sum(4 if b == 0 else 16 for b in tx.data)
    stack, memory = [], [0] * MEMORY
    for _ in range(STEPS):
        row = dict(
            pc=pc, depth=len(stack), words=depth_words, gas=gas, writes=writes, logs=logs, hashes=hashes
        )
        for i, x in enumerate(reversed(stack)):
            row[f'stack{i}'] = ids[x]
        for i, x in enumerate(memory):
            row[f'memory{i}'] = ids[x]
        if pc not in program:
            raise ValueError(f'Unsupported Paris instruction fetch at bytecode offset {pc}')
        op, aux, imm = program[pc]
        row.update(kind=op, aux=aux, imm=imm)
        row[f'op{op}'] = 1
        pc_next = pc + 1 + (aux if op == 0x60 else 0)
        a, b = (stack[-i] if len(stack) >= i else 0 for i in (1, 2))
        value = 0
        if op in BINARY:
            stack.pop()
            stack.pop()
            if op == 1:
                value = (a + b) & MASK
            elif op == 3:
                value = (a - b) & MASK
            elif op in (0x10, 0x12):
                value = int(a < b)
            elif op == 0x11:
                value = int(a > b)
            elif op == 0x14:
                value = int(a == b)
            elif op == 0x16:
                value = a & b
            elif op == 0x1B:
                value = (b << a) & MASK if a < 256 else 0
            elif op == 0x1C:
                value = b >> a if a < 256 else 0
            if op in (1, 3):
                row['wide'] = int(max(a, b, value) > 255)
            if op in (0x10, 0x11, 0x12):
                if op == 0x12 and max(a, b) >= 1 << 255:
                    raise ValueError('Signed comparison exceeds supported nonnegative range')
                diff = (ids[b] - ids[a]) if op != 0x11 else (ids[a] - ids[b])
                delta = (2 * value - 1) * diff - value
                row['cmp_lo'], row['cmp_hi'] = delta % 256, delta // 256
            if op == 0x14:
                row['equal_inverse'] = inverse(ids[a] - ids[b])
            stack.append(value)
        elif op == 0x15:
            stack.pop()
            value = int(a == 0)
            stack.append(value)
            row['equal_inverse'] = inverse(ids[a])
        elif op == 0x60:
            value = words[imm]
            stack.append(value)
        elif op in (0x80, 0x90):
            row[f'index{aux}'] = 1
            if op == 0x80:
                value = stack[-aux]
                stack.append(value)
            else:
                stack[-1], stack[-aux - 1] = stack[-aux - 1], stack[-1]
        elif op in (0x56, 0x57):
            dest = stack.pop()
            taken = op == 0x56 or stack.pop() != 0
            row['taken'] = int(taken)
            if op == 0x57:
                row['jump_inverse'] = inverse(ids[b])
            if taken:
                pc_next = dest
                row['target'] = dest
        elif op == 0x50:
            stack.pop()
        elif op in SOURCES:
            value = {0x33: int.from_bytes(tx.sender, 'big'), 0x34: tx.value, 0x36: len(tx.data)}[op]
            stack.append(value)
        elif op == 0x35:
            pos = stack.pop()
            value = int.from_bytes(tx.data[pos : pos + 32].ljust(32, b'\0'), 'big')
            stack.append(value)
        elif op in MEMOPS:
            pos = stack.pop()
            if pos % 32 or pos >= 32 * MEMORY:
                raise ValueError('Memory operation exceeds aligned CPU profile')
            i = pos // 32
            row[f'mem_index{i}'] = 1
            end = i + (2 if op == 0x20 else 1)
            new_words = max(depth_words, end)
            gas -= 3 * (new_words - depth_words)
            depth_words = new_words
            if op == 0x51:
                value = memory[i]
                stack.append(value)
            elif op == 0x52:
                memory[i] = stack.pop()
            elif op == 0x20:
                n = stack.pop()
                if i or n != 64:
                    raise ValueError('Expected fixed two-word mapping hash')
                value = int.from_bytes(
                    keccak(memory[0].to_bytes(32, 'big') + memory[1].to_bytes(32, 'big')), 'big'
                )
                stack.append(value)
                hashes += 1
            elif op == 0xA3:
                size = stack.pop()
                if size != 32:
                    raise ValueError('Expected a word-sized log')
                for _topic in range(3):
                    stack.pop()
                logs += 1
            elif op == 0xF3:
                if stack.pop() != 32:
                    raise ValueError('Expected a word-sized RETURN')
                pc_next = PAD_PC
        elif op == 0x55:
            stack.pop()
            stack.pop()
            writes += 1
        elif op in (0, PAD):
            pc_next = PAD_PC
        elif op != 0x5B:
            raise ValueError(f'Unsupported instruction {op:#x}')
        if value not in ids:
            raise ValueError(f'Instruction at offset {pc} produced a word outside the public dictionary')
        row['result'] = ids[value]
        for name in ('pc', 'aux', 'imm', 'result', 'target'):
            row[name + '_high'] = row.get(name, 0) // 256
        result_rows.append(row)
        pc = pc_next
        gas -= GAS[op]
        if gas < 0:
            raise ValueError('Out of gas')
    if pc != PAD_PC:
        raise ValueError('Instruction budget exceeded')
    last = dict(pc=pc, depth=len(stack), words=depth_words, gas=gas, writes=writes, logs=logs, hashes=hashes)
    for i, x in enumerate(reversed(stack)):
        last[f'stack{i}'] = ids[x]
    for i, x in enumerate(memory):
        last[f'memory{i}'] = ids[x]
    result_rows.append(last)
    for row in (result_rows[0], result_rows[-1]):
        for i in range(8):
            row[f'gas_byte{i}'] = (row['gas'] >> (8 * i)) & 255
    return result_rows


def public_catalogue(ctx, statement):
    from reusable_catalogue import catalogue

    program, words, records = catalogue(ctx, statement)
    if len(records) > TABLE_ROWS * TABLE_COLUMNS or len(words) >= BASE:
        raise ValueError('Public program exceeds the fixed CPU capacity')
    return program, words, list(records) + [0] * (TABLE_ROWS * TABLE_COLUMNS - len(records))


def execute(mode, ctx, statement, backend, proof_path):
    schema = fixed_schema()
    program, words, records = public_catalogue(ctx, statement)
    with tempfile.TemporaryDirectory() as d:
        work = Path(d)
        (work / 'schema').write_text(schema.text())
        (work / 'catalogue').write_text(' '.join(format(n, 'x') for n in records))
        cmd = [backend, mode, work / 'schema', work / 'catalogue']
        if mode == 'prove':
            rows = step_assignments(ctx, statement, program, words)
            with (work / 'private').open('w') as stream:
                for row in rows:
                    stream.write(' '.join(format(row.get(name, 0), 'x') for name in schema.columns) + '\n')
            cmd.append(work / 'private')
        subprocess.run([*cmd, proof_path], check=True)


def prove_execution(ctx, statement, backend, proof_path):
    execute('prove', ctx, statement, backend, proof_path)


def verify_execution(ctx, statement, backend, proof_path):
    execute('verify', ctx, statement, backend, proof_path)
