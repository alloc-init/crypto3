"""Private Ethereum MPT transition for the one-call Paris block profile.

Each node proof hashes both versions of a branch. The two encodings reuse
exactly the same witness cells for untouched children. Opened children are
linked by their digests to other proofs. The verifier constructs every RLP
frame and every wire from the public secure keys and checked trie geometry.
"""

from native_crypto import keccak, rlp_decode, rlp_encode


ROLES = ('sender', 'recipient', 'beneficiary')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def binary(text, size):
    require(isinstance(text, str), 'Expected a native state hexadecimal string')
    text = text.removeprefix('0x')
    require(len(text) == 2 * size, 'Invalid native state field width')
    result = bytes.fromhex(text)
    require(len(result) == size, 'Invalid native state hex')
    return result


def uint(value, bits):
    require(type(value) is int and 0 <= value < 1 << bits, 'Invalid native state integer')
    return value


def pair(item):
    require(isinstance(item, list) and len(item) == 2, 'Expected a pair of state commitments')
    return tuple(binary(v, 32) for v in item)


def compact(suffix):
    # Leaf hex-prefix encoding, with the terminal flag in the first high nibble.
    return bytes.fromhex(('3' if len(suffix) % 2 else '20') + suffix)


def rlp_prefix(n, offset):
    if n < 56:
        return bytes([offset + n])
    width = (n.bit_length() + 7) // 8
    return bytes([offset + 55 + width]) + n.to_bytes(width, 'big')


def const(data):
    return [f'c{x:02x}' for x in data]


def rlp_list(body):
    return const(rlp_prefix(len(body), 0xc0)) + body


def rlp_string(body):
    # All symbolic-string callers supply two or more bytes. A known singleton
    # may use RLP's literal encoding and is encoded before constructing wires.
    require(len(body) >= 2, 'Unexpected symbolic RLP string width')
    return const(rlp_prefix(len(body), 0x80)) + body


class NodeProof:
    def __init__(self, proving):
        self.proving = proving
        self.public_bytes = bytearray()
        self.private_bytes = bytearray()
        self.nprivate = 0
        self.messages = []

    def public(self, data):
        start = len(self.public_bytes)
        self.public_bytes.extend(data)
        return [f'p{i}' for i in range(start, start + len(data))]

    def private(self, n, data=None):
        start = self.nprivate
        self.nprivate += n
        if self.proving:
            require(data is not None and len(data) == n, 'Invalid private trie field')
            self.private_bytes.extend(data)
        return [f'w{i}' for i in range(start, start + n)]

    def hash(self, tokens, digest):
        if self.proving:
            def value(t):
                if t[0] == 'c':
                    return int(t[1:], 16)
                data = self.public_bytes if t[0] == 'p' else self.private_bytes
                return data[int(t[1:])]
            require(keccak(bytes(map(value, tokens))) == digest, 'Native state node hash mismatch')
        start = len(self.public_bytes)
        self.public_bytes.extend(digest)
        self.messages.append(f'{start} {len(tokens)} ' + ' '.join(tokens))

    def finish(self):
        plan = f'{len(self.public_bytes)} {self.nprivate} {len(self.messages)}\n'
        return (plan + '\n'.join(self.messages) + '\n', bytes(self.public_bytes),
                bytes(self.private_bytes) if self.proving else None)


def branch_mask(node):
    require(isinstance(node, list) and len(node) == 17 and node[16] == b'', 'Invalid secure trie branch')
    require(all(isinstance(x, bytes) and len(x) in (0, 32) for x in node[:16]),
            'Profile requires hashed branch children')
    return sum(1 << i for i in range(16) if node[i])


def branch_messages(mask, replacements, expected, witness):
    """The prover supplies sibling references once. Both messages use those wires."""
    uint(mask, 16)
    require(bin(mask).count('1') >= 2 and
            all(bool(mask & (1 << i)) == (before is not None) for i, (before, _) in replacements.items()),
            'Invalid occupied-child mask or selected branch')
    p = NodeProof(witness is not None)
    sides = [[], []]
    for i in range(16):
        if i in replacements:
            refs = [const(b'\x80') if d is None else const(b'\xa0') + p.public(d) for d in replacements[i]]
        elif mask & (1 << i):
            shared = const(b'\xa0') + p.private(32, None if witness is None else witness[i])
            refs = [shared, shared]
        else:
            refs = [const(b'\x80')] * 2
        for side in range(2):
            sides[side].extend(refs[side])
    for row, digest in zip(sides, expected):
        p.hash(rlp_list(row + const(b'\x80')), digest)
    return p.finish()


def account_leaf(suffix, role, amounts, storage_roots, code_hash, digests, witness):
    p = NodeProof(witness is not None)
    old = None if witness is None else witness[0]
    if role == 'recipient':
        storage = [p.public(root) for root in storage_roots]
    else:
        storage = [p.private(32, None if old is None else old[2])] * 2
    if role == 'beneficiary':
        code = p.private(32, None if old is None else old[3])
    else:
        code = p.public(keccak(b'') if role == 'sender' else code_hash)
    if role != 'sender':
        require(amounts['nonce_before'] == amounts['nonce_after'], 'Unexpected account nonce change')
    path = p.public(rlp_encode(compact(suffix)))
    for i, phase in enumerate(('before', 'after')):
        nonce = uint(amounts['nonce_' + phase], 64)
        balance = uint(amounts['balance_' + phase], 256)
        body = p.public(rlp_encode(nonce) + rlp_encode(balance))
        body += const(b'\xa0') + storage[i] + const(b'\xa0') + code
        p.hash(rlp_list(path + rlp_string(rlp_list(body))), digests[i])
    return p.finish()


def insertion(suffix, split, digests, new_value, witness):
    """Split a colliding storage leaf at the first unconsumed key nibble.

    The undisclosed colliding key suffix and 256-bit storage value are carried
    byte-for-byte into its normalized child. The other child is the new slot.
    """
    p = NodeProof(witness is not None)
    old_slot = uint(split['index'], 4)
    target = int(suffix[0], 16)
    require(old_slot != target, 'Expected an authenticated absence leaf')
    even = len(suffix) % 2 == 0
    low = uint(split['low'], 4)
    require(even or low == 0, 'Unused compact-path nibble')
    tail_len = (len(suffix) - 1) // 2
    tail = p.private(tail_len, None if witness is None else witness[0][(2 if even else 1):])
    old_path = ((const(bytes([0x20, 16 * old_slot + low])) if even else const(bytes([0x30 + old_slot]))) + tail)
    short_path = const(bytes([0x30 + low if even else 0x20])) + tail
    # The retained authenticated integer occupies 32 RLP payload bytes in this
    # profile. Its width and all enclosing string/list markers are fixed.
    require(witness is None or (len(witness[1]) == 33 and witness[1][0] == 0xa0),
            'Expected colliding leaf with 32-byte storage integer')
    secret_value = p.private(32, None if witness is None else witness[1][1:])
    encoded_value = rlp_string(const(b'\xa0') + secret_value)
    retained_digest = binary(split['retained'], 32)
    p.hash(rlp_list(rlp_string(old_path) + encoded_value), digests[0])
    p.hash(rlp_list(rlp_string(short_path) + encoded_value), retained_digest)
    new_leaf = rlp_encode([compact(suffix[1:]), rlp_encode(new_value)])
    new_digest = keccak(new_leaf)  # all bytes follow from the public slot and value
    p.hash(p.public(new_leaf), new_digest)
    children = [b''] * 17
    children[old_slot], children[target] = retained_digest, new_digest
    p.hash(p.public(rlp_encode(children)), digests[1])
    return p.finish()


def insert_empty_child(suffix, terminal, digests, new_value, witness):
    # The old and new parent share every other child. The selected child was
    # empty and becomes the hash of the leaf for the remaining secure key.
    target = int(suffix[0], 16)
    leaf = rlp_encode([compact(suffix[1:]), rlp_encode(new_value)])
    require(len(leaf) >= 32, 'Expected a hashed storage leaf')
    digest = keccak(leaf)
    parent = branch_messages(terminal['mask'], {target: (None, digest)}, digests, witness)
    p = NodeProof(witness is not None)
    p.hash(p.public(leaf), digest)
    return [parent, p.finish()]


def account_prefixes(keys, depths):
    require(isinstance(depths, list) and len(depths) == 3 and
            all(type(n) is int and 1 <= n <= 32 for n in depths), 'Invalid account path depths')
    branches = {k[:i] for k, n in zip(keys, depths) for i in range(n)}
    leaves = [k[:n] for k, n in zip(keys, depths)]
    require(len(set(leaves)) == 3 and not branches.intersection(leaves), 'Overlapping account leaf and branch')
    return sorted(branches, key=lambda x: (len(x), x)), leaves


def check_record(value, fields):
    require(type(value) is dict and set(value) == set(fields), 'Unexpected native state manifest fields')


def state_shards(manifest, ctx, statement, private=None):
    check_record(manifest, ('account_depths', 'accounts', 'leaves', 'branches', 'storage_branches', 'split'))
    terminal = manifest['split']
    empty_child = isinstance(terminal, dict) and terminal.get('kind') == 'empty_child'
    check_record(terminal, ('kind', 'mask', 'hashes') if empty_child else ('index', 'low', 'retained', 'hashes'))
    addresses = ctx.addresses
    require(len(addresses) == 3 and len(set(addresses)) == 3 and all(len(a) == 20 for a in addresses),
            'Expected distinct sender, recipient and beneficiary')
    require(binary(statement['contract'], 20) == addresses[1] and len(ctx.code_hash) == 32,
            'Storage proof address or code binding mismatch')
    key = keccak(binary(statement['slot'], 32)).hex()
    require(int.from_bytes(binary(statement['before'], 32), 'big') == 0, 'Expected a fresh storage insertion')
    new = int.from_bytes(binary(statement['after'], 32), 'big')
    require(new > 0, 'Expected nonzero storage write')
    roots = (binary(statement['parent_state_root'], 32), binary(statement['final_state_root'], 32))
    keys = [keccak(a).hex() for a in addresses]
    depths = manifest['account_depths']
    prefixes, leaves = account_prefixes(keys, depths)
    amounts = manifest['accounts']
    for array, expected in ((amounts, 3), (manifest['leaves'], 3), (manifest['branches'], len(prefixes))):
        require(type(array) is list and len(array) == expected, 'Wrong number of account trie nodes')
    for record in amounts:
        check_record(record, ('nonce_before', 'nonce_after', 'balance_before', 'balance_after'))
    for kind, branch in enumerate(manifest['branches']):
        check_record(branch, ('mask', 'hashes') if kind else ('mask',))
    leaf_hashes = dict(zip(leaves, map(pair, manifest['leaves'])))
    sb = manifest['storage_branches']
    require(isinstance(sb, list) and 1 <= len(sb) <= 32, 'Invalid storage path depth')
    for branch in sb:
        check_record(branch, ('mask', 'hashes'))
    depth = len(sb)
    storage_root = pair(sb[0]['hashes'])
    branch_hashes = {'': roots}
    for prefix, branch in zip(prefixes[1:], manifest['branches'][1:]):
        branch_hashes[prefix] = pair(branch['hashes'])
    result = []
    for i, role in enumerate(ROLES):
        witness = None if private is None else private['accounts'][i]
        result.append(account_leaf(keys[i][depths[i]:], role, amounts[i], storage_root, ctx.code_hash,
                                   leaf_hashes[leaves[i]], witness))
    opened = {**branch_hashes, **leaf_hashes}
    for prefix, branch in zip(prefixes, manifest['branches']):
        children = {int(k[len(prefix)], 16): h for k, h in opened.items()
                    if len(k) == 1 + len(prefix) and k.startswith(prefix)}
        witness = None if private is None else private['branches'][prefix]
        result.append(branch_messages(branch['mask'], children, branch_hashes[prefix], witness))
    nodes = [pair(b['hashes']) for b in sb] + [pair(manifest['split']['hashes'])]
    for i, branch in enumerate(sb):
        witness = None if private is None else private['storage'][i]
        result.append(branch_messages(branch['mask'], {int(key[i], 16): nodes[i + 1]}, nodes[i], witness))
    terminal_witness = None if private is None else private['collision']
    if empty_child:
        result.extend(insert_empty_child(key[depth:], terminal, nodes[-1], new, terminal_witness))
    else:
        result.append(insertion(key[depth:], terminal, nodes[-1], new, terminal_witness))
    return result


def verify_state(manifest, ctx, statement):
    """Compile verifier-owned hash/copy recipes using only public interfaces."""
    return state_shards(manifest, ctx, statement)


def prove_state(fixture, ctx, statement):
    """Extract the geometry, commitments and private field assignments from EIP-1186 openings."""
    manifest = {'accounts': [], 'account_depths': [], 'leaves': [], 'branches': [], 'storage_branches': []}
    private = {'accounts': [], 'branches': {}, 'storage': []}
    branch_meta = {}
    keys = [keccak(a).hex() for a in ctx.addresses]
    for role, key in zip(ROLES, keys):
        account = fixture['accounts'][role]
        paths = [[bytes.fromhex(x) for x in account[side]['proof']] for side in ('before', 'after')]
        before, after = paths
        require(len(before) == len(after) and 2 <= len(before) <= 33, 'Unsupported account trie layout')
        depth = len(before) - 1
        manifest['account_depths'].append(depth)
        values = [rlp_decode(x[-1]) for x in paths]
        for leaf in values:
            require(len(leaf) == 2 and leaf[0] == compact(key[depth:]), 'Account leaf key mismatch')
        accounts = [rlp_decode(leaf[1]) for leaf in values]
        require(all(len(a) == 4 for a in accounts), 'Invalid account record')
        private['accounts'].append(accounts)
        values = {}
        for phase, account_words in zip(('before', 'after'), accounts):
            values['nonce_' + phase] = int.from_bytes(account_words[0], 'big')
            values['balance_' + phase] = int.from_bytes(account_words[1], 'big')
        manifest['accounts'].append(values)
        manifest['leaves'].append([keccak(x[-1]).hex() for x in paths])
        for i in range(depth):
            prefix = key[:i]
            old = rlp_decode(before[i])
            mask = branch_mask(old)
            b = {'mask': mask}
            if i:
                b['hashes'] = [keccak(x[i]).hex() for x in paths]
            if prefix in branch_meta:
                require(b == branch_meta[prefix] and old == private['branches'][prefix], 'Conflicting shared branch')
            private['branches'][prefix] = old
            branch_meta[prefix] = b
    prefixes, _ = account_prefixes(keys, manifest['account_depths'])
    manifest['branches'] = [branch_meta[p] for p in prefixes]
    store, = fixture['storage']
    before, after = [[bytes.fromhex(x) for x in store[phase]['proof']] for phase in ('before', 'after')]
    depth = len(before) - 1
    require(1 <= depth <= 32 and len(after) == depth + 2, 'Expected a single-leaf storage insertion')
    for i in range(depth):
        old = rlp_decode(before[i])
        mask = branch_mask(old)
        private['storage'].append(old)
        manifest['storage_branches'].append({'mask': mask, 'hashes': [keccak(before[i]).hex(), keccak(after[i]).hex()]})
    old_node = rlp_decode(before[-1])
    private['collision'] = old_node
    hashes = [keccak(before[depth]).hex(), keccak(after[depth]).hex()]
    if isinstance(old_node, list) and len(old_node) == 17:
        manifest['split'] = {'kind': 'empty_child', 'mask': branch_mask(old_node), 'hashes': hashes}
    else:
        require(isinstance(old_node, list) and len(old_node) == 2, 'Invalid colliding leaf')
        packed = old_node[0]
        if depth % 2 == 0:
            index, low = divmod(packed[1], 16)
        else:
            index, low = packed[0] & 15, 0
        fork = rlp_decode(after[depth])
        branch_mask(fork)
        manifest['split'] = {'index': index, 'low': low, 'retained': fork[index].hex(), 'hashes': hashes}
    result = state_shards(manifest, ctx, statement, private)
    return manifest, result
