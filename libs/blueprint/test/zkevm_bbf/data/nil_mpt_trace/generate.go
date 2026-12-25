// Run from Nil d67cbbe8 after generating its SSZ sources.
// Copy this file to nil/cmd/mpttracefixture/main.go and run
// go run ./nil/cmd/mpttracefixture > replacement.bin
// go run ./nil/cmd/mpttracefixture insert > insertion.bin
package main

import (
	"bytes"
	"encoding/binary"
	"os"

	"github.com/NilFoundation/nil/nil/common"
	"github.com/NilFoundation/nil/nil/internal/mpt"
	"github.com/NilFoundation/nil/nil/internal/types"
)

func must[T any](v T, e error) T {
	if e != nil {
		panic(e)
	}
	return v
}

func tree() *mpt.MerklePatriciaTrie {
	db := make(map[string][]byte)
	return mpt.NewMPT(mpt.NewMapSetter(db), mpt.NewReader(mpt.NewMapGetter(db)))
}

type record interface{ MarshalSSZ() ([]byte, error) }

func insert(t *mpt.MerklePatriciaTrie, key common.Hash, v record) {
	if e := t.Set(key.Bytes(), must(v.MarshalSSZ())); e != nil {
		panic(e)
	}
}

func postProof(t *mpt.MerklePatriciaTrie, key common.Hash, oldValue record, oldRoot common.Hash, existed bool) []byte {
	p := must(mpt.BuildProof(t.Reader, key.Bytes(), mpt.SetMPTOperation))
	// The tracer creates the proof after Set. Verify the reverse replacement
	// independently using the pinned node's own VerifySet and old root.
	if must(p.VerifySet(key.Bytes(), must(oldValue.MarshalSSZ()), t.RootHash(), oldRoot)) != existed {
		panic("invalid replacement")
	}
	raw := must(p.Encode())
	decoded := must(mpt.DecodeProof(raw))
	if !bytes.Equal(raw, must(decoded.Encode())) {
		panic("Set proof round trip failed")
	}
	return raw
}

// NMT1 stores fixed-width SSZ values followed by a self-delimiting Set proof.
func writeUpdate(w *bytes.Buffer, oldRoot, newRoot common.Hash, before, after record, proof []byte) {
	// The pinned tracer leaves the reported key zero. The proof carries the actual key.
	w.Write(common.EmptyHash.Bytes())
	w.Write(oldRoot.Bytes())
	w.Write(newRoot.Bytes())
	w.Write(must(before.MarshalSSZ()))
	w.Write(must(after.MarshalSSZ()))
	w.Write(proof)
}

func main() {
	accounts, slots := tree(), tree()
	addr, sibling := types.ShardAndHexToAddress(1, "1234"), types.ShardAndHexToAddress(1, "1334")
	key := common.HexToHash("a123bcde")
	prev := types.NewUint256(0)
	next := (*types.Uint256)(common.HexToHash("ffff112233445566778899aabbccddeeff1020304050607080912131415161718").Uint256())
	existing := len(os.Args) == 1
	if existing {
		insert(slots, key, prev)
	} else if len(os.Args) != 2 || os.Args[1] != "insert" {
		panic("expected insert or no argument")
	}
	insert(slots, common.HexToHash("a223bcde"), types.NewUint256(17))
	before := &types.SmartContract{Address: addr, StorageRoot: slots.RootHash(), Balance: types.NewValueFromUint64(321), Seqno: 2, ExtSeqno: 7, RequestId: 13}
	insert(accounts, addr.Hash(), before)
	insert(accounts, sibling.Hash(), &types.SmartContract{Address: sibling})
	prevAccountRoot, prevSlotRoot := accounts.RootHash(), slots.RootHash()
	pre := must(mpt.BuildProof(slots.Reader, key.Bytes(), mpt.SetMPTOperation))
	insert(slots, key, next)
	if !must(pre.VerifySet(key.Bytes(), must(next.MarshalSSZ()), prevSlotRoot, slots.RootHash())) {
		panic("forward Set failed")
	}
	after := *before
	after.StorageRoot = slots.RootHash()
	insert(accounts, addr.Hash(), &after)
	var wire bytes.Buffer
	wire.WriteString("NMT1")
	wire.Write(binary.LittleEndian.AppendUint64(nil, 7)) // trace index
	wire.Write(addr.Bytes())
	writeUpdate(&wire, prevAccountRoot, accounts.RootHash(), before, &after,
		postProof(accounts, addr.Hash(), before, prevAccountRoot, true))
	writeUpdate(&wire, prevSlotRoot, slots.RootHash(), prev, next,
		postProof(slots, key, prev, prevSlotRoot, existing))
	if _, err := wire.WriteTo(os.Stdout); err != nil {
		panic(err)
	}
}
