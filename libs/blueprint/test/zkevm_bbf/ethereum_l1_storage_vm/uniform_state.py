"""Route Ethereum trie hash/copy recipes into a fixed native Keccak circuit catalog.

For each paired sponge the public input selects a literal byte (0..255) or
a private table cell (256+index). Equal indices always read the same cell.
Capacity is the only circuit parameter. All message framing, digest routing
and Ethereum padding are supplied by the verifier from its checked trie grammar.
"""

from native_crypto import keccak


RATE = 136
CAPACITIES = (1, 2, 4)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def parse_shard(shard):
    plan, public, secret = shard
    header, *lines = plan.splitlines()
    npublic, nprivate, count = map(int, header.split())
    require(npublic == len(public) and (secret is None or nprivate == len(secret))
            and count == len(lines) and count > 0, 'Invalid native Keccak recipe')
    messages = []
    for line in lines:
        dest, length, *tokens = line.split()
        start = int(dest)
        require(0 <= start <= npublic - 32 and len(tokens) == int(length), 'Invalid native hash message')
        sources = []
        for token in tokens:
            kind = token[0]
            idx = int(token[1:], 16 if kind == 'c' else 10)
            if kind == 'c' and 0 <= idx < 256:
                sources.append(idx)
            elif kind == 'p' and 0 <= idx < npublic:
                sources.append(public[idx])
            elif kind == 'w' and 0 <= idx < nprivate:
                sources.append(256 + idx)
            else:
                raise ValueError('Invalid native Keccak byte source')
        messages.append((sources, public[start:start + 32]))
    return messages, secret


def pair_inputs(messages, secret, used):
    # Copy distinct private bytes to this pair's bank. An equality that crosses
    # pair boundaries cannot be authenticated, so fail if a recipe asks for one.
    ids = sorted({source for sources, _ in messages for source in sources if source >= 256})
    require(used.isdisjoint(ids), 'Shared private byte crosses native Keccak pairs')
    used.update(ids)
    bank = {source: 256 + i for i, source in enumerate(ids)}
    capacity = max(len(word) // RATE + 1 for word, _ in messages)
    capacity = next((c for c in CAPACITIES if c >= capacity), None)
    if capacity is None:
        # Long public runtime code and other public-only messages can be checked
        # directly by the verifier. Private material must use a supported circuit.
        require(not ids and all(keccak(bytes(msg)) == digest for msg, digest in messages),
                'Long Keccak preimage must be public and match its digest')
        return None
    if len(messages) == 1:
        messages = [*messages, ([], keccak(b''))]
    instance = bytearray()
    for msg, digest in messages:
        final = len(msg) // RATE
        padded = [bank.get(source, source) for source in msg]
        padded.append(1)
        padded.extend([0] * ((final + 1) * RATE - len(padded)))
        padded[-1] |= 128
        padded.extend([0] * (capacity * RATE - len(padded)))
        instance.extend(int(i == final) for i in range(capacity))
        instance.extend(digest)
        for source in padded:
            instance.extend(source.to_bytes(2, 'little'))
    private = None if secret is None else bytes(secret[source - 256] for source in ids).ljust(2 * capacity * RATE, b'\0')
    return f'pair {capacity}\n', bytes(instance), private


def uniform_shards(shards):
    result = []
    for shard in shards:
        messages, secret = parse_shard(shard)
        used = set()
        for start in range(0, len(messages), 2):
            pair = pair_inputs(messages[start:start + 2], secret, used)
            if pair is not None:
                result.append(pair)
    return result
