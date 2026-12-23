"""Compile a successful, single-frame Paris storage call to Boolean constraints."""

from native_crypto import keccak
from bit_program import Program

ZERO_BYTE = (0,) * 8


def require(condition, message):
    if not condition:
        raise ValueError(message)


class Execution:
    def __init__(self, p, tx, code, old, new, slot, receipt):
        self.p = p
        self.code = code
        self.data = p.input_bytes(tx.data)
        self.caller = self.input_word(int.from_bytes(tx.sender, 'big'))
        self.value = self.input_word(tx.value)
        self.gas = self.input_word(tx.gas, 64)
        self.receipt_gas = self.input_word(receipt.gas_used, 64)
        self.before = self.input_word(old)
        self.after = self.input_word(new)
        self.slot = self.input_word(int.from_bytes(slot, 'big'))
        self.logs = list(receipt.logs)
        self.recipient = tx.to
        self.memory = []
        self.stack = []
        self.hashes = []
        self.hash_columns = []
        self.pc = 0
        self.cost = 21000
        self.wrote = False
        self.steps = 0
        self.jumpdests = set()
        for byte in self.data:
            nonzero = p.any(byte)
            self.cost += 4 + 12 * p.specialize((nonzero,), p.values[nonzero])
        i = 0
        while i < len(code):
            op = code[i]
            if op == 0x5b:
                self.jumpdests.add(i)
            i += 1 + (op - 0x5f if 0x60 <= op <= 0x7f else 0)

    def input_word(self, v, width=256):
        return self.p.from_bytes(self.p.input_bytes(v.to_bytes(width // 8, 'big')))

    def index(self, word):
        return self.p.specialize(word, self.p.value(word))

    def memory_range(self, start, size):
        if size == 0:
            return slice(0, 0)
        require(start + size <= 65536, 'Memory exceeds the supported call profile')
        before = len(self.memory) // 32
        after = max(before, (start + size + 31) // 32)
        self.cost += 3 * (after - before) + after * after // 512 - before * before // 512
        self.memory.extend([ZERO_BYTE] * (32 * (after - before)))
        return slice(start, start + size)

    def gas_at_least(self, amount):
        _, enough = self.p.add(self.gas, self.p.constant(amount, 64), sub=True)
        self.p.equal((enough,), (1,))

    def run(self):
        p = self.p
        constant, pop, push = p.constant, self.stack.pop, self.stack.append
        while True:
            require(self.pc < len(self.code) and self.steps < 4096, 'Unterminated or oversized call')
            self.steps += 1
            op = self.code[self.pc]
            self.pc += 1
            if 0x60 <= op <= 0x7f:
                n = op - 0x5f
                push(constant(int.from_bytes(self.code[self.pc:self.pc + n].ljust(n, b'\0'), 'big')))
                self.pc += n
                self.cost += 3
            elif 0x80 <= op <= 0x8f:
                push(self.stack[-1 - (op - 0x80)])
                self.cost += 3
            elif 0x90 <= op <= 0x9f:
                n = -2 - (op - 0x90)
                self.stack[-1], self.stack[n] = self.stack[n], self.stack[-1]
                self.cost += 3
            elif op in (0x01, 0x03):
                a, b = pop(), pop()
                push(p.add(a, b, sub=(op == 0x03))[0])
                self.cost += 3
            elif op in (0x10, 0x11, 0x12):
                a, b = pop(), pop()
                if op == 0x11:
                    a, b = b, a
                if op == 0x12:
                    a = a[:-1] + (p.gate('^', 1, a[-1]),)
                    b = b[:-1] + (p.gate('^', 1, b[-1]),)
                _, carry = p.add(a, b, sub=True)
                push((p.gate('^', 1, carry),) + (0,) * 255)
                self.cost += 3
            elif op in (0x14, 0x15):
                a = pop()
                if op == 0x14:
                    a = tuple(p.gate('^', x, y) for x, y in zip(a, pop()))
                push((p.gate('^', 1, p.any(a)),) + (0,) * 255)
                self.cost += 3
            elif op == 0x16:
                a, b = pop(), pop()
                push(tuple(p.gate('&', x, y) for x, y in zip(a, b)))
                self.cost += 3
            elif op in (0x1b, 0x1c):
                shift = min(self.index(pop()), 256)
                a = pop()
                push(((0,) * shift + a)[:256] if op == 0x1b else a[shift:] + (0,) * shift)
                self.cost += 3
            elif op == 0x20:
                offset, size = self.index(pop()), self.index(pop())
                mem = self.memory[self.memory_range(offset, size)]
                preimage = bytes(p.value(byte) for byte in mem)
                start = len(p.public)
                for x, y in zip(mem, p.input_bytes(preimage)):
                    p.equal(x, y)
                digest = keccak(preimage)
                self.hashes.append((preimage, digest))
                self.hash_columns.append((start, len(preimage), len(p.public)))
                push(p.from_bytes(p.input_bytes(digest)))
                self.cost += 30 + 6 * ((size + 31) // 32)
            elif op in (0x33, 0x34, 0x36):
                push({0x33: self.caller, 0x34: self.value, 0x36: constant(len(self.data))}[op])
                self.cost += 2
            elif op == 0x35:
                offset = self.index(pop())
                data = self.data[offset:offset + 32]
                push(p.from_bytes(data + [ZERO_BYTE] * (32 - len(data))))
                self.cost += 3
            elif op == 0x50:
                pop()
                self.cost += 2
            elif op in (0x51, 0x52):
                region = self.memory_range(self.index(pop()), 32)
                if op == 0x51:
                    push(p.from_bytes(self.memory[region]))
                else:
                    self.memory[region] = p.to_bytes(pop())
                self.cost += 3
            elif op == 0x55:
                # This profile admits exactly one cold, zero-to-nonzero write and
                # no SLOAD or access-list entries. Paris issues no refund here.
                require(not self.wrote, 'Expected exactly one fresh storage write')
                self.gas_at_least(self.cost + 2301)
                self.wrote = True
                p.equal(pop(), self.slot)
                p.equal(pop(), self.after)
                p.equal(self.before, constant(0))
                p.equal((p.any(self.after),), (1,))
                self.cost += 2100 + 20000
            elif op in (0x56, 0x57):
                dest = pop()
                taken = True
                if op == 0x57:
                    cond = p.any(pop())
                    taken = p.specialize((cond,), p.values[cond])
                if taken:
                    self.pc = self.index(dest)
                    require(self.pc in self.jumpdests, 'Invalid JUMPDEST')
                self.cost += 8 if op == 0x56 else 10
            elif op == 0x5b:
                self.cost += 1
            elif 0xa0 <= op <= 0xa4:
                offset, size = self.index(pop()), self.index(pop())
                memory = self.memory[self.memory_range(offset, size)]
                require(self.logs, 'Execution emitted an extra log')
                log = self.logs.pop(0)
                require(log.address == self.recipient and len(log.topics) == op - 0xa0
                        and len(log.data) == size, 'Mismatched receipt log')
                for topic in log.topics:
                    p.equal(pop(), self.input_word(topic))
                for x, y in zip(memory, p.input_bytes(log.data)):
                    p.equal(x, y)
                self.cost += 375 + 375 * (op - 0xa0) + 8 * size
            elif op in (0x00, 0xf3):
                if op == 0xf3:
                    self.memory_range(self.index(pop()), self.index(pop()))
                break
            else:
                raise ValueError(f'Unsupported Paris opcode {op:#x} at PC {self.pc - 1}')
            require(len(self.stack) <= 1024, 'EVM stack overflow')
        require(self.wrote and not self.logs, 'Storage write or receipt logs missing')
        p.equal(self.receipt_gas, constant(self.cost, 64))
        self.gas_at_least(self.cost)
