"""Check both private CPU assignments and altered rows against the fixed native equations."""

import copy
import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'ethereum_l1_storage_vm'))
from paris_block import paris_context
from reusable_execution import MODULUS, PAD_PC, STEPS, fixed_schema, public_catalogue, step_assignments

FIXTURE = HERE / 'data' / 'ethereum_l1_storage'


def check_rows(schema, records, assignments):
    """Evaluate the same equations that the native backend adds to Blueprint."""
    catalogue = set(records)
    names = list(schema.columns)
    for r in range(STEPS):
        nodes = []
        for op, a, b in schema.exprs:
            if op == 'v':
                value = assignments[r + b].get(names[a], 0)
            elif op == 'c':
                value = a
            elif op == '+':
                value = nodes[a] + nodes[b]
            elif op == '-':
                value = nodes[a] - nodes[b]
            else:
                value = nodes[a] * nodes[b]
            nodes.append(value % MODULUS)
        for k, lo, hi, idx in schema.rules:
            if lo <= r < hi:
                v = nodes[idx]
                if (k == 'q' and v != 0) or (k == 'l' and v not in catalogue) or (k == 'b' and v > 255):
                    raise ValueError(f'Invalid CPU rule {k} at step {r}, expression {idx}, value {v}')


def inputs(directory):
    archive = json.loads((directory / 'mainnet.json').read_bytes())
    # No instruction or trie records enter the CPU component.
    ctx = paris_context({k: archive[k] for k in ('block', 'parent_header', 'receipt', 'code')})
    statement = json.loads((directory / 'statement.json').read_bytes())
    program, words, records = public_catalogue(ctx, statement)
    return ctx, statement, records, step_assignments(ctx, statement, program, words)


class CPU(unittest.TestCase):
    def test_instruction_rows_match_py_evm(self):
        for directory in (FIXTURE, FIXTURE / '15762523'):
            ctx, statement, _, rows = inputs(directory)
            _, words, _ = public_catalogue(ctx, statement)
            trace = json.loads((directory / 'mainnet.json').read_bytes())['trace']
            for index, reference in enumerate(trace):
                with self.subTest(block=ctx.header.block_number, step=index):
                    row = rows[index]
                    self.assertEqual(row['pc'], reference['pc'])
                    self.assertEqual(ctx.code[row['pc']], reference['opcode'])
                    self.assertEqual(row['gas'], reference['gas'])
                    stack = [words[row[f'stack{i}']] for i in reversed(range(row['depth']))]
                    self.assertEqual(stack, [int(word, 16) for word in reference['stack']])
            self.assertTrue(all(row['pc'] == PAD_PC for row in rows[len(trace):]))

    def test_two_instruction_paths(self):
        for directory in (FIXTURE, FIXTURE / '15762523'):
            ctx, _, records, rows = inputs(directory)
            with self.subTest(block=ctx.header.block_number):
                check_rows(fixed_schema(), records, rows)
                self.assertEqual(rows[-1]['gas'], ctx.tx.gas - ctx.receipt.gas_used)
        first = inputs(FIXTURE)[-1]
        second = inputs(FIXTURE / '15762523')[-1]
        self.assertNotEqual([r['pc'] for r in first], [r['pc'] for r in second])

    def test_altered_private_rows(self):
        _, _, records, original = inputs(FIXTURE)
        store = next(i for i, row in enumerate(original) if row.get('kind') == 0x55)
        jump = next(i for i, row in enumerate(original) if row.get('kind') == 0x57)
        memory = next(i for i, row in enumerate(original) if row.get('kind') == 0x20)
        for row, name in ((store, 'stack1'), (jump + 1, 'pc'), (memory, 'memory0'), (STEPS, 'gas')):
            with self.subTest(row=row, field=name):
                changed = copy.deepcopy(original)
                changed[row][name] ^= 1
                with self.assertRaises(ValueError):
                    check_rows(fixed_schema(), records, changed)


if __name__ == '__main__':
    unittest.main()
