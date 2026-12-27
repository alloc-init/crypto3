"""Generate ordered-trie commitment vectors using py-trie's HexaryTrie.

The multi-record header is synthetic and exercises Paris envelope encodings.
It makes no execution or consensus validity claim.
"""
import json
from pathlib import Path

import rlp
from eth_hash.auto import keccak
from trie import HexaryTrie


def trie_root(records):
    trie = HexaryTrie({})
    for index, record in enumerate(records):
        trie[rlp.encode(index)] = record
    return trie.root_hash


def generate():
    data = Path(__file__).resolve().parents[1]
    legacy = json.loads((data / "ethereum_l1_transfer/mainnet.json").read_text())
    dynamic = json.loads((data / "ethereum_l1_storage/mainnet.json").read_text())
    # Different field layout and signature for the EIP-2930 envelope.
    from eth_keys import keys
    key = keys.PrivateKey(bytes([19]) * 32)
    access = [1, 0, 10**9, 50000, bytes([13]) * 20, 1, b"", [[bytes([11]) * 20, [bytes(32)]]]]
    sig = key.sign_msg_hash(keccak(b"\x01" + rlp.encode(access)))
    txs = [bytes.fromhex(legacy["transaction"]), b"\x01" + rlp.encode(access + list(sig.vrs)),
           bytes.fromhex(dynamic["transaction"])]
    last = rlp.decode(bytes.fromhex(dynamic["receipt"])[1:])
    last[1] = rlp.sedes.big_endian_int.serialize(50000 + int.from_bytes(last[1], "big"))
    receipts = [bytes.fromhex(legacy["receipt"]), b"\x01" + rlp.encode([1, 50000, bytes(256), []]),
                b"\x02" + rlp.encode(last)]
    header = rlp.decode(bytes.fromhex(legacy["header"]))
    def body(records, results, bloom, gas):
        header[4], header[5] = trie_root(records), trie_root(results)
        header[6], header[10] = bloom, gas
        encoded = rlp.encode(header)
        return dict(header=encoded.hex(), hash=keccak(encoded).hex(), transactions=[x.hex() for x in records],
                    receipts=[x.hex() for x in results])
    bodies = [body([], [], bytes(256), b""), body(txs, receipts, last[2], last[1])]
    # Each inconsistent header has a correct hash and both correct ordered roots.
    invalid = [body(txs, receipts, bytes(256), last[1]), body(txs, receipts, last[2], b"\x01")]
    bad = list(last)
    bad[2] = bytes(256)
    invalid.append(body(txs, receipts[:-1] + [b"\x02" + rlp.encode(bad)], bad[2], bad[1]))
    bad = list(last)
    bad[1] = rlp.sedes.big_endian_int.serialize(50000)
    invalid.append(body(txs, receipts[:-1] + [b"\x02" + rlp.encode(bad)], bad[2], bad[1]))
    raw = []
    # 31/32/33-byte nodes, 135/136/137-byte sponge inputs, RLP index 0x7f -> 0x8180.
    for sizes in ([28, 29, 30], [128], [129], [130], [1] * 130):
        records = [bytes((index + 17 * offset) % 256 for offset in range(size)) for index, size in enumerate(sizes)]
        raw.append(dict(sizes=sizes, root=trie_root(records).hex()))
    return dict(bodies=bodies, invalid=invalid, raw=raw)


if __name__ == "__main__":
    print(json.dumps(generate(), indent=2))
