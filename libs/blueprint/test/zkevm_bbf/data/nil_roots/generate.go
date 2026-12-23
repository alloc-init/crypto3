// Generate nil_roots.json from the Nil node at the revision below.
// In a clean checkout of that revision, with its Go code generation tools installed:
//
//	go generate ./nil/internal/types ./nil/internal/mpt
//	mkdir -p nil/cmd/rootvectors
//	cp /path/to/this/generate.go nil/cmd/rootvectors/main.go
//	go run ./nil/cmd/rootvectors > nil_roots.json
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/NilFoundation/nil/nil/common"
	"github.com/NilFoundation/nil/nil/internal/mpt"
	"github.com/NilFoundation/nil/nil/internal/types"
	"github.com/ethereum/go-ethereum/crypto"
)

const revision = "d67cbbe8e86d8703f29f2bdb26e106912ae78c01"

type vector struct {
	Entries []string `json:"entries"`
	Root    string   `json:"root"`
}

type block struct {
	Name      string        `json:"name"`
	In        vector        `json:"in_transactions"`
	Out       vector        `json:"out_transactions"`
	Receipts  vector        `json:"receipts"`
	BlockData string        `json:"block_data"`
	ShardID   types.ShardId `json:"shard_id"`
	BlockHash string        `json:"block_hash"`
}

type marshaler interface {
	MarshalSSZ() ([]byte, error)
}

type rawValue []byte

func (v rawValue) MarshalSSZ() ([]byte, error) { return v, nil }

// Mirrors execution.BaseMPT.UpdateBatch: the index is SSZ uint64, the value
// is the full SSZ entity, and an empty collection leaves the new trie empty.
func root(rows []marshaler) vector {
	storage := make(map[string][]byte)
	trie := mpt.NewMPT(mpt.NewMapSetter(storage), mpt.NewReader(mpt.NewMapGetter(storage)))
	v := vector{Entries: make([]string, len(rows))}
	keys, values := make([][]byte, len(rows)), make([][]byte, len(rows))
	for i, row := range rows {
		data, err := row.MarshalSSZ()
		if err != nil {
			panic(err)
		}
		keys[i], values[i] = types.TransactionIndex(i).Bytes(), data
		v.Entries[i] = hex.EncodeToString(data)
	}
	if len(rows) != 0 {
		if err := trie.SetBatch(keys, values); err != nil {
			panic(err)
		}
		for i, key := range keys {
			value, err := trie.Get(key)
			if err != nil || !bytes.Equal(value, values[i]) {
				panic(fmt.Sprintf("trie readback failed at %d: %v", i, err))
			}
		}
	}
	v.Root = hex.EncodeToString(trie.RootHash().Bytes())
	return v
}

func makeBlock(name string, count int) block {
	var in, out, receipts []marshaler
	var blockReceipts types.Receipts
	// Public test scalar used only to generate reproducible valid signatures.
	scalar := make([]byte, 32)
	scalar[31] = 1
	key, err := crypto.ToECDSA(scalar)
	if err != nil {
		panic(err)
	}
	for i := 0; i < count; i++ {
		contract := types.ShardAndHexToAddress(1, "1234")
		remote := types.ShardAndHexToAddress(2, "5678")
		external := types.ExternalTransaction{
			Kind: types.ExecutionTransactionKind, To: contract,
			Seqno: types.Seqno(i), FeeCredit: types.NewValueFromUint64(500000),
			Data: types.Code{0x12, 0x34, 0x56, byte(i)},
		}
		if err := external.Sign(key); err != nil {
			panic(err)
		}
		input := external.ToTransaction()
		message := types.InternalTransactionPayload{
			Kind: types.ExecutionTransactionKind, To: remote, RefundTo: contract,
			BounceTo: contract, Value: types.NewValueFromUint64(42 + uint64(i)),
			FeeCredit: types.NewValueFromUint64(10000), Data: types.Code{0xba, 0xdc, byte(i)},
		}
		output := message.ToTransaction(contract, types.Seqno(i))
		log := &types.Log{Address: contract, Topics: []common.Hash{common.BytesToHash([]byte{0x42, byte(i)})}, Data: []byte{0xfe, byte(i)}}
		receipt := &types.Receipt{
			Success: true, Status: types.ErrorSuccess, GasUsed: types.Gas(21000 + i),
			Forwarded: output.FeeCredit, Logs: []*types.Log{log},
			OutTxnIndex: uint32(i), OutTxnNum: 1, TxnHash: input.Hash(), ContractAddress: contract,
		}
		receipt.Bloom = types.BytesToBloom(types.LogsBloom(receipt.Logs))
		blockReceipts = append(blockReceipts, receipt)
		in, out, receipts = append(in, input), append(out, output), append(receipts, receipt)
	}
	b := block{Name: name, In: root(in), Out: root(out), Receipts: root(receipts)}
	header := types.BlockData{
		InTransactionsRoot:  common.HexToHash(b.In.Root),
		OutTransactionsRoot: common.HexToHash(b.Out.Root),
		OutTransactionsNum:  types.TransactionIndex(len(out)),
		ReceiptsRoot:        common.HexToHash(b.Receipts.Root),
		LogsBloom:           types.CreateBloom(blockReceipts),
	}
	data, err := header.MarshalSSZ()
	if err != nil {
		panic(err)
	}
	b.BlockData = hex.EncodeToString(data)
	b.ShardID = types.BaseShardId
	if count == 0 {
		b.ShardID = types.MainShardId
	}
	b.BlockHash = hex.EncodeToString((&types.Block{BlockData: header}).Hash(b.ShardID).Bytes())
	return b
}

func main() {
	// Eight and nine data bytes make a singleton node 31 and 32 bytes respectively.
	// Index 256 is the first key whose lexicographic position differs from numeric order.
	wrap := make([]marshaler, 257)
	for i := range wrap {
		wrap[i] = rawValue{byte(i), byte(i >> 8)}
	}
	data := struct {
		Revision  string   `json:"revision"`
		Cases     []block  `json:"cases"`
		TrieEdges []vector `json:"trie_edges"`
	}{
		revision,
		[]block{makeBlock("empty", 0), makeBlock("one", 1), makeBlock("three", 3), makeBlock("seventeen", 17)},
		[]vector{root([]marshaler{rawValue("12345678")}), root([]marshaler{rawValue("123456789")}), root(wrap)},
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(data); err != nil {
		panic(err)
	}
}
