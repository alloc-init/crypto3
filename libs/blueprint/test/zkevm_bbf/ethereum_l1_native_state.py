"""Regressions for witness-independent native trie wiring. Run with Python and py-evm."""

import copy
import json
from pathlib import Path
import sys
import unittest

import rlp
from eth_hash.auto import keccak
from trie import HexaryTrie

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'ethereum_l1_storage_vm'))
from native_execution import execution_context
from native_state import branch_mask, insert_empty_child, prove_state, verify_state


def materialize(shard, secret):
    """Evaluate the public verifier's copy plan with a chosen private assignment."""
    plan, public, _ = shard
    header, *messages = plan.splitlines()
    npublic, nprivate, nmessages = map(int, header.split())
    if (len(public), len(secret), len(messages)) != (npublic, nprivate, nmessages):
        raise ValueError('Wrong native node dimensions')
    result = []
    for line in messages:
        output, size, *wires = line.split()
        if len(wires) != int(size):
            raise ValueError('Wrong message length')
        def read(w):
            if w.startswith('c'):
                return int(w[1:], 16)
            if w.startswith('p'):
                return public[int(w[1:])]
            return secret[int(w[1:])]
        start = int(output)
        result.append((bytes(map(read, wires)), public[start:start + 32]))
    return result


class NativeState(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = HERE / 'data' / 'ethereum_l1_storage'
        cls.statement = json.loads((folder / 'statement.json').read_text())
        cls.archive = json.loads((folder / 'mainnet.json').read_text())
        cls.ctx = execution_context(cls.statement)
        cls.manifest, cls.shards = prove_state(cls.archive, cls.ctx, cls.statement)

    def test_public_verifier_reconstructs_every_node(self):
        rebuilt = verify_state(self.manifest, self.ctx, self.statement)
        self.assertEqual(len(rebuilt), len(self.shards))
        for (plan, public, witness), shard in zip(self.shards, rebuilt):
            self.assertEqual(shard, (plan, public, None))
            for raw, digest in materialize(shard, witness):
                self.assertEqual(keccak(raw), digest)

    def test_untouched_root_siblings_share_private_cells(self):
        # The root is a full 16-way branch. The account updates touch only
        # three children. A distinct old/new value for any other child cannot
        # be expressed in its two paired Keccak messages.
        root = self.shards[3]
        before, after = materialize(root, root[2])
        leaves = [rlp.decode(data) for data, _ in (before, after)]
        active = {keccak(a)[0] >> 4 for a in self.ctx.addresses}
        hidden = [i for i in range(16) if i not in active]
        for i in hidden:
            self.assertEqual(leaves[0][i], leaves[1][i])
            self.assertNotIn(leaves[0][i].hex(), json.dumps(self.manifest))
        replacement = bytearray(root[2])
        replacement[0] ^= 1
        altered = materialize(root, replacement)
        first = hidden[0]
        old, new = [rlp.decode(data) for data, _ in altered]
        self.assertNotEqual(old[first], leaves[0][first])
        self.assertEqual(old[first], new[first])
        self.assertTrue(all(keccak(data) != expected for data, expected in altered))

    def test_split_retains_entire_colliding_leaf(self):
        # Rebuild the same storage update independently with py-trie's API.
        entry, = self.archive['storage']
        nodes = [bytes.fromhex(x) for x in entry['before']['proof']]
        trie = HexaryTrie({keccak(n): n for n in nodes}, root_hash=keccak(nodes[0]))
        key = keccak(bytes.fromhex(self.statement['slot']))
        self.assertEqual(trie[key], b'')
        trie[key] = rlp.encode(int(self.statement['after'], 16))
        self.assertEqual(trie.root_hash.hex(), self.manifest['storage_branches'][0]['hashes'][1])
        shard = self.shards[-1]
        original = materialize(shard, shard[2])
        self.assertEqual(original[0][0], nodes[-1])
        # Mutate both a retained private key nibble and the retained value;
        # both permutations must fail against their committed digests.
        for index in (0, len(shard[2]) - 1):
            secret = bytearray(shard[2])
            secret[index] ^= 1
            altered = materialize(shard, secret)
            self.assertTrue(all(keccak(raw) != digest for raw, digest in altered[:2]))
            self.assertEqual(altered[2:], original[2:])

    def test_insert_into_empty_branch(self):
        trie = HexaryTrie({})
        # The two original leaves and the inserted leaf occupy distinct root
        # children, as at the terminal branch of mainnet block 15,762,523.
        for child in (2, 11):
            trie[bytes([child << 4]) + bytes(31)] = rlp.encode(2**255 + child)
        key = b'\xf4' + bytes(31)
        root = trie.root_hash
        branch, = trie.get_proof(key)
        mask = branch_mask(branch)
        value = 2**256 - 1
        self.assertEqual(trie[key], b'')
        trie[key] = rlp.encode(value)
        digests = (root, trie.root_hash)
        shards = insert_empty_child(key.hex(), {'mask': mask}, digests, value, branch)
        public = insert_empty_child(key.hex(), {'mask': mask}, digests, value, None)
        self.assertEqual(public, [(plan, pi, None) for plan, pi, _ in shards])
        for plan, pi, witness in shards:
            for node, digest in materialize((plan, pi, None), witness):
                self.assertEqual(keccak(node), digest)
        with self.assertRaises(ValueError):
            insert_empty_child(key.hex(), {'mask': mask | (1 << 15)}, digests, value, None)
        wrong = insert_empty_child(key.hex(), {'mask': mask}, digests, value - 1, None)[0]
        before, after = materialize(wrong, shards[0][2])
        self.assertEqual(keccak(before[0]), root)
        self.assertNotEqual(keccak(after[0]), trie.root_hash)

    def test_wrong_public_slot_value_and_geometry(self):
        altered = dict(self.statement, after='00' * 31 + '01')
        shard = verify_state(self.manifest, self.ctx, altered)[-1]
        self.assertTrue(any(keccak(raw) != digest for raw, digest in materialize(shard, self.shards[-1][2])))
        bad = copy.deepcopy(self.manifest)
        bad['branches'][0]['mask'] = 1
        with self.assertRaises(ValueError):
            verify_state(bad, self.ctx, self.statement)
        for path in ((), ('accounts', 1), ('branches', 0), ('storage_branches', 0), ('split',)):
            bad = copy.deepcopy(self.manifest)
            node = bad
            for key in path:
                node = node[key]
            node['trie_nodes'] = ['00']
            with self.assertRaises(ValueError):
                verify_state(bad, self.ctx, self.statement)


if __name__ == '__main__':
    unittest.main()
