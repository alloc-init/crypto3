// Run from Nil d67cbbe8, after generating its SSZ and protobuf sources.
// Copy this file to nil/cmd/mpttracefixture/main.go and run
// go run ./nil/cmd/mpttracefixture > replacement.pb
// go run ./nil/cmd/mpttracefixture insert > insertion.pb
package main

import (
	"bytes"
	"os"

	"github.com/NilFoundation/nil/nil/common"
	"github.com/NilFoundation/nil/nil/internal/mpt"
	"github.com/NilFoundation/nil/nil/internal/types"
	pb "github.com/NilFoundation/nil/nil/services/synccommittee/prover/proto"
	"google.golang.org/protobuf/proto"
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
	return must(p.Encode())
}

func number(v *types.Uint256) *pb.Uint256 { return &pb.Uint256{WordParts: v[:]} }
func account(v *types.SmartContract) *pb.SmartContract {
	return &pb.SmartContract{Address: v.Address.Hex(), Initialized: v.Initialised,
		Balance: number(v.Balance.Uint256), StorageRoot: v.StorageRoot.Hex(), CodeHash: v.CodeHash.Hex(),
		TokenRoot: v.TokenRoot.Hex(), AsyncContextRoot: v.AsyncContextRoot.Hex(), Seqno: uint64(v.Seqno),
		ExtSeqno: uint64(v.ExtSeqno), RequestId: v.RequestId}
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
	// These are the fields produced by tracer/serialization.go:mptTracesToProto.
	// GetSlotUpdatesTraces/GetAccountTrieTraces leave the separate Key fields zero.
	trace := &pb.MPTTraces{ProtoHash: "e3ae43a88b195e9b52a55dbdd31d1f05754be052dfeef94560cfbf35e05fe83f", TraceIdx: 7,
		StorageTracesByAccount: map[string]*pb.StorageTrieUpdatesTraces{addr.Hex(): {
			UpdatesTraces: []*pb.StorageTrieUpdateTrace{{Key: common.EmptyHash.Hex(), RootBefore: prevSlotRoot.Hex(), RootAfter: slots.RootHash().Hex(),
				ValueBefore: number(prev), ValueAfter: number(next), SszProof: postProof(slots, key, prev, prevSlotRoot, existing)}}}},
		ContractTrieTraces: []*pb.ContractTrieUpdateTrace{{Key: common.EmptyHash.Hex(), RootBefore: prevAccountRoot.Hex(), RootAfter: accounts.RootHash().Hex(),
			ValueBefore: account(before), ValueAfter: account(&after), SszProof: postProof(accounts, addr.Hash(), before, prevAccountRoot, true)}}}
	wire := must(proto.MarshalOptions{Deterministic: true}.Marshal(trace))
	var parsed pb.MPTTraces
	if err := proto.Unmarshal(wire, &parsed); err != nil {
		panic(err)
	}
	if !bytes.Equal(wire, must(proto.MarshalOptions{Deterministic: true}.Marshal(&parsed))) {
		panic("protobuf round trip failed")
	}
	if _, err := os.Stdout.Write(wire); err != nil {
		panic(err)
	}
}
