"""Boolean circuit compiler for a specialized Paris execution path.

Word bits are little endian. Node numbers describe wiring, independent of input
values. The verifier regenerates the circuit from authenticated code and path
geometry. A specialization on a runtime value always emits an equality gate.
"""

class Program:
    def __init__(self):
        self.gates = []
        self.values = [0, 1]
        self.public = []
        self.intern = {}

    def input_bytes(self, data):
        result = []
        for value in data:
            index = len(self.public)
            self.public.append(value)
            self.gates.append(('B', index, 0))
            wires = tuple(range(len(self.values), len(self.values) + 8))
            self.values.extend(value >> shift & 1 for shift in range(8))
            result.append(wires)
        return result

    @staticmethod
    def constant(x, width=256):
        return tuple((x >> i) & 1 for i in range(width))

    @staticmethod
    def from_bytes(data):
        return tuple(bit for byte in reversed(data) for bit in byte)

    @staticmethod
    def to_bytes(word):
        return [word[i:i + 8] for i in range(len(word) - 8, -1, -8)]

    def value(self, word):
        return sum(self.values[bit] << i for i, bit in enumerate(word))

    def gate(self, op, a, b):
        if a > b:
            a, b = b, a
        if a == 0:
            return 0 if op == '&' else b
        if a == b:
            return a if op == '&' else 0
        if a == 1 and op == '&':
            return b
        key = (op, a, b)
        if key not in self.intern:
            self.intern[key] = len(self.values)
            v, w = self.values[a], self.values[b]
            self.values.append(v & w if op == '&' else v ^ w)
            self.gates.append(key)
        return self.intern[key]

    def equal(self, a, b):
        if len(a) != len(b):
            raise ValueError('Different bit widths in circuit equality')
        for x, y in zip(a, b):
            if x != y:
                self.gates.append(('=', x, y))

    def specialize(self, a, value):
        self.equal(a, self.constant(value, len(a)))
        return value

    def any(self, a):
        r = 1
        for x in a:
            r = self.gate('&', r, self.gate('^', 1, x))
        return self.gate('^', r, 1)

    def add(self, a, b, sub=False):
        carry = int(sub)
        out = []
        for x, y in zip(a, b):
            if sub:
                y = self.gate('^', y, 1)
            xy = self.gate('^', x, y)
            out.append(self.gate('^', xy, carry))
            carry = self.gate('^', self.gate('&', x, y), self.gate('&', xy, carry))
        return tuple(out), carry

    def bind_slices(self, a, b):
        if len(a) != len(b):
            raise ValueError('Different byte widths in state equality')
        for pos in range(0, len(a), 31):
            index = len(self.public)
            self.public.extend(int.from_bytes(x[pos:pos + 31], 'big') for x in (a, b))
            self.gates.append(('P', index, index + 1))

    def encode(self, stream):
        stream.write(f'{len(self.public)} {len(self.gates)}\n')
        stream.write(' '.join(format(v, 'x') for v in self.public) + '\n')
        for op, a, b in self.gates:
            stream.write(f'{op} {a} {b}\n')
