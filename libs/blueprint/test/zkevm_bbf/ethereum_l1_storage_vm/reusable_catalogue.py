"""Public lookup rows for the bounded Paris approval-call circuit.

Disassemble every instruction boundary in the authenticated runtime. The
private PC selects its row during execution. Storage keys and Keccak tuples
are derived from signed calldata, the sender and the claimed storage slot.
"""

from native_crypto import keccak

from paris_block import require
from reusable_execution import BASE, MASK, OPS, PAD, PAD_PC, TABLE_COLUMNS, TABLE_ROWS, packet


ADDRESS_MASK = (1 << 160) - 1


def disassemble(code):
    program = {}
    pc = 0
    while pc < len(code):
        op = code[pc]
        width = 0
        if 0x60 <= op <= 0x7f:
            width = op - 0x5f
            immediate = code[pc + 1:pc + 1 + width].ljust(width, b'\0')
            program[pc] = (0x60, width, int.from_bytes(immediate, 'big'))
        elif 0x80 <= op <= 0x8f:
            program[pc] = (0x80, op - 0x7f, 0)
        elif 0x90 <= op <= 0x9f:
            program[pc] = (0x90, op - 0x8f, 0)
        elif op in OPS and op != PAD:
            program[pc] = (op, 0, 0)
        pc += 1 + width
    program[PAD_PC] = (PAD, 0, 0)
    return program


def mapping_hash(a, b):
    return int.from_bytes(keccak(a.to_bytes(32, 'big') + b.to_bytes(32, 'big')), 'big')


def approval_mapping(sender, spender, slot):
    # The base slot is usually a small Solidity state-variable index. Only
    # issue rows whose complete two-level hash agrees with the public key.
    for base in range(256):
        inner = mapping_hash(sender, base)
        if mapping_hash(spender, inner) == slot:
            return [(sender, base, inner), (spender, inner, slot)]
    raise ValueError('Slot does not match the supported nested allowance mapping')


def mapping_recipe(ctx, statement, proving=False):
    """Prove the two EVM hash-table entries with the shared native Keccak circuit."""
    from native_state import NodeProof

    sender = int.from_bytes(ctx.tx.sender, 'big')
    spender = int.from_bytes(ctx.tx.data[4:36], 'big')
    slot = int(statement['slot'], 16)
    node = NodeProof(proving)
    for left, right, digest in approval_mapping(sender, spender, slot):
        memory = left.to_bytes(32, 'big') + right.to_bytes(32, 'big')
        node.hash(node.public(memory), digest.to_bytes(32, 'big'))
    return node.finish()


def catalogue(ctx, statement):
    tx, data = ctx.tx, ctx.tx.data
    require(len(data) == 68 and data[:4] == keccak(b'approve(address,uint256)')[:4] and data[4:16] == bytes(12),
            'Expected canonical ERC-20 approve calldata')
    sender = int.from_bytes(tx.sender, 'big')
    spender = int.from_bytes(data[4:36], 'big')
    amount = int.from_bytes(data[36:], 'big')
    slot = int(statement['slot'], 16)
    require(0 < amount == int(statement['after'], 16) and int(statement['before'], 16) == 0,
            'Expected cold zero-to-nonzero allowance matching the signed calldata')
    require(len(ctx.receipt.logs) == 1, 'Expected one Approval log')
    log = ctx.receipt.logs[0]
    topics = (int.from_bytes(keccak(b'Approval(address,address,uint256)'), 'big'), sender, spender)
    require(log.address == tx.to and tuple(log.topics) == topics and log.data == data[36:],
            'Receipt disagrees with signed approval')
    mappings = approval_mapping(sender, spender, slot)
    static = disassemble(ctx.code)
    sources = {0x33: sender, 0x34: tx.value, 0x36: len(data)}
    calldata = {i: int.from_bytes(data[i:i + 32], 'big') for i in (0, 4, 36)}
    values = set(range(256))
    values.update(imm for _, _, imm in static.values())
    values.update(sources.values())
    values.update(topics)
    values.update((1 << 160, ADDRESS_MASK, slot, amount))
    for triple in mappings:
        values.update(triple)
    for word in calldata.values():
        values.update((word, word >> 224, word & ADDRESS_MASK))
    words = sorted(values)
    require(len(words) < BASE and words[-1] <= MASK, 'Exceeded native word catalogue capacity')
    ids = {w: i for i, w in enumerate(words)}
    program = {pc: (kind, aux, ids[imm]) for pc, (kind, aux, imm) in static.items()}

    # Every tuple is derived from exact uint256 operations on the public
    # dictionary. Small add/sub operands have separate arithmetic gates.
    rows = {0}
    for pc, (kind, aux, imm) in program.items():
        rows.add(packet(1, pc, kind, aux, imm))
        if kind == 0x5b and pc in ids:
            rows.add(packet(3, ids[pc], pc))
    for word in words:
        i = ids[word]
        if word < 1 << 255:
            rows.add(packet(4, i))
        masked = word & ADDRESS_MASK
        if masked in ids:
            rows.add(packet(2, 0x16, ids[ADDRESS_MASK], i, ids[masked]))
            rows.add(packet(2, 0x16, i, ids[ADDRESS_MASK], ids[masked]))
        shifted = word >> 224
        if shifted in ids:
            rows.add(packet(2, 0x1c, 224, i, ids[shifted]))
    rows.add(packet(2, 0x1b, 160, 1, ids[1 << 160]))
    rows.add(packet(2, 0x03, ids[1 << 160], 1, ids[ADDRESS_MASK]))
    rows.update(packet(5, op, ids[w]) for op, w in sources.items())
    rows.update(packet(6, i, ids[w]) for i, w in calldata.items())
    for first, second, result in mappings:
        rows.add(packet(7, ids[first], ids[second], ids[result]))
    rows.add(packet(8, ids[slot], ids[amount]))
    rows.add(packet(9, *(ids[w] for w in (*topics, amount))))
    entry_gas = tx.gas - tx.intrinsic_gas
    final_gas = tx.gas - ctx.receipt.gas_used
    require(0 <= final_gas <= entry_gas < 1 << 64, 'Invalid public gas bounds')
    rows.update((packet(10, entry_gas), packet(11, final_gas)))
    require(len(rows) <= TABLE_ROWS * TABLE_COLUMNS, 'Exceeded native lookup catalogue capacity')
    return program, words, sorted(rows)
