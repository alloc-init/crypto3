// Generate nil_state_proofs.json in a checkout of the pinned Nil Go node:
//
//	go generate ./nil/internal/types ./nil/internal/mpt
//	mkdir -p nil/cmd/stateproofvectors
//	cp /path/to/this/generate.go nil/cmd/stateproofvectors/main.go
//	go run ./nil/cmd/stateproofvectors > nil_state_proofs.json
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/NilFoundation/nil/nil/common"
	"github.com/NilFoundation/nil/nil/internal/db"
	"github.com/NilFoundation/nil/nil/internal/mpt"
	"github.com/NilFoundation/nil/nil/internal/types"
)

const revision = "d67cbbe8e86d8703f29f2bdb26e106912ae78c01"

type vector struct {
	Name           string    `json:"name"`
	BlockData      string    `json:"block_data"`
	BlockHash      string    `json:"block_hash,omitempty"`
	Address        string    `json:"address"`
	AccountPresent bool      `json:"account_present"`
	AccountValue   string    `json:"account_value"`
	AccountProof   []string  `json:"account_proof"`
	StorageKey     string    `json:"storage_key,omitempty"`
	StoragePresent *bool     `json:"storage_present,omitempty"`
	StorageValue   *string   `json:"storage_value,omitempty"`
	StorageProof   *[]string `json:"storage_proof,omitempty"`
}

type marshaler interface {
	MarshalSSZ() ([]byte, error)
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func newTrie() *mpt.MerklePatriciaTrie {
	store := make(map[string][]byte)
	return mpt.NewMPT(mpt.NewMapSetter(store), mpt.NewReader(mpt.NewMapGetter(store)))
}

// The node's ContractTrie and StorageTrie both use Hash.Bytes() keys and SSZ values.
func insert(trie *mpt.MerklePatriciaTrie, key common.Hash, value marshaler) {
	if err := trie.Set(key.Bytes(), must(value.MarshalSSZ())); err != nil {
		panic(err)
	}
}

// Extract the original encoded nodes in the exact order emitted by Proof.Encode.
func nodes(wire []byte, key []byte) []string {
	if binary.LittleEndian.Uint32(wire) != uint32(mpt.ReadMPTOperation) ||
		int(wire[4]) != len(key) || !bytes.Equal(wire[5:5+len(key)], key) {
		panic("unexpected read proof header")
	}
	wire = wire[5+len(key):]
	path := make([]string, wire[0])
	wire = wire[1:]
	for i := range path {
		size := binary.LittleEndian.Uint32(wire)
		path[i] = hex.EncodeToString(wire[4 : 4+size])
		wire = wire[4+size:]
	}
	if len(wire) != 0 {
		panic("unexpected trailing proof data")
	}
	return path
}

type read struct {
	value []byte
	wire  []byte
	key   common.Hash
	root  common.Hash
}

func readAt(trie *mpt.MerklePatriciaTrie, key common.Hash) read {
	value, err := trie.Get(key.Bytes())
	if err != nil && !errors.Is(err, db.ErrKeyNotFound) {
		panic(err)
	}
	proof := must(mpt.BuildProof(trie.Reader, key.Bytes(), mpt.ReadMPTOperation))
	root := trie.RootHash()
	if !must(proof.VerifyRead(key.Bytes(), value, root)) {
		panic("node failed to verify its own read")
	}
	// A stored 32-byte zero and an absent key require distinct witnesses.
	if value == nil && must(proof.VerifyRead(key.Bytes(), make([]byte, 32), root)) ||
		value != nil && must(proof.VerifyRead(key.Bytes(), nil, root)) {
		panic("read proof accepted the opposite presence claim")
	}
	return read{value, must(proof.Encode()), key, root}
}

func (r read) path() []string { return nodes(r.wire, r.key.Bytes()) }

func (r read) changedLeaf() []string {
	wire := bytes.Clone(r.wire)
	path := r.path()
	if len(path) == 0 || !bytes.HasPrefix(must(hex.DecodeString(path[len(path)-1])), []byte{mpt.SszLeafNode}) {
		panic("expected a leaf proof")
	}
	// The last byte belongs to the leaf value. The modified SSZ still parses.
	wire[len(wire)-1] ^= 0x80
	proof := must(mpt.DecodeProof(wire))
	if must(proof.VerifyRead(r.key.Bytes(), r.value, r.root)) {
		panic("node accepted a modified leaf")
	}
	return nodes(wire, r.key.Bytes())
}

func account(name string, trie *mpt.MerklePatriciaTrie, addr types.Address) (vector, read) {
	header := types.BlockData{SmartContractsRoot: trie.RootHash()}
	r := readAt(trie, addr.Hash())
	return vector{
		Name: name, BlockData: hex.EncodeToString(must(header.MarshalSSZ())),
		Address: hex.EncodeToString(addr.Bytes()), AccountPresent: r.value != nil,
		AccountValue: hex.EncodeToString(r.value), AccountProof: r.path(),
	}, r
}

func slot(name string, base vector, trie *mpt.MerklePatriciaTrie, key common.Hash) (vector, read) {
	var contract types.SmartContract
	if err := contract.UnmarshalSSZ(must(hex.DecodeString(base.AccountValue))); err != nil {
		panic(err)
	}
	if contract.StorageRoot != trie.RootHash() {
		panic("account storage root does not match storage trie")
	}
	r := readAt(trie, key)
	present, value, proof := r.value != nil, hex.EncodeToString(r.value), r.path()
	base.Name, base.StorageKey = name, hex.EncodeToString(key.Bytes())
	base.StoragePresent, base.StorageValue, base.StorageProof = &present, &value, &proof
	return base, r
}

func contract(addr types.Address, storage *mpt.MerklePatriciaTrie) *types.SmartContract {
	return &types.SmartContract{
		Address: addr, Initialised: true, Balance: types.NewValueFromUint64(0x10203),
		StorageRoot: storage.RootHash(), Seqno: 2, ExtSeqno: 7, RequestId: 13,
	}
}

// Each endpoint is an independently verified read. VerifySet checks whether
// changing just the selected record yields the entire new trie root.
type replacement struct {
	Name     string         `json:"name"`
	Accepted bool           `json:"accepted"`
	ShardID  *types.ShardId `json:"shard_id,omitempty"`
	Before   vector         `json:"before"`
	After    vector         `json:"after"`
	Code     string         `json:"code,omitempty"`
	Keccak   string         `json:"code_keccak,omitempty"`
}

func replace(name string, branched bool) replacement {
	accounts, storage := newTrie(), newTrie()
	addr := types.ShardAndHexToAddress(1, "1234")
	otherAddr := types.ShardAndHexToAddress(1, "5634")
	key, otherKey := common.HexToHash("aaaab1abcd"), common.HexToHash("aaaac2abcd")
	var code types.Code
	if name == "singleton" {
		// PUSH0, PUSH32 slot, SSTORE, PUSH32 slot, SLOAD, STOP.
		code = append(types.Code{0x5f, 0x7f}, key.Bytes()...)
		code = append(code, 0x55, 0x7f)
		code = append(code, key.Bytes()...)
		code = append(code, 0x54, 0x00)
	}
	storedAccount := func() *types.SmartContract {
		record := contract(addr, storage)
		record.CodeHash = code.Hash()
		return record
	}
	if branched {
		insert(storage, otherKey, types.NewUint256(0x5678))
		insert(accounts, otherAddr.Hash(), contract(otherAddr, newTrie()))
	}
	insert(storage, key, types.NewUint256(0x1234))
	insert(accounts, addr.Hash(), storedAccount())
	oldAccountRoot, oldStorageRoot := accounts.RootHash(), storage.RootHash()
	accountSet := must(mpt.BuildProof(accounts.Reader, addr.Hash().Bytes(), mpt.SetMPTOperation))
	slotSet := must(mpt.BuildProof(storage.Reader, key.Bytes(), mpt.SetMPTOperation))
	before, _ := account("before", accounts, addr)
	before, _ = slot("before", before, storage, key)

	value := types.NewUint256(0)
	insert(storage, key, value)
	if name == "extra_storage_write" {
		insert(storage, otherKey, types.NewUint256(0x5679))
	}
	updated := storedAccount()
	if name == "extra_account_field" {
		updated.ExtSeqno++
	}
	insert(accounts, addr.Hash(), updated)
	if name == "extra_account_write" {
		sibling := contract(otherAddr, newTrie())
		sibling.Seqno++
		insert(accounts, otherAddr.Hash(), sibling)
	}
	storageOnly := must(slotSet.VerifySet(key.Bytes(), must(value.MarshalSSZ()), oldStorageRoot, storage.RootHash()))
	accountOnly := must(accountSet.VerifySet(addr.Hash().Bytes(), must(updated.MarshalSSZ()), oldAccountRoot, accounts.RootHash()))
	if storageOnly != (name != "extra_storage_write") || accountOnly != (name != "extra_account_write") {
		panic("unexpected node VerifySet result")
	}
	after, _ := account("after", accounts, addr)
	after, _ = slot("after", after, storage, key)
	var original types.SmartContract
	if err := original.UnmarshalSSZ(must(hex.DecodeString(before.AccountValue))); err != nil {
		panic(err)
	}
	original.StorageRoot = storage.RootHash()
	metadataPreserved := bytes.Equal(must(original.MarshalSSZ()), must(updated.MarshalSSZ()))
	result := replacement{Name: name, Accepted: storageOnly && accountOnly && metadataPreserved, Before: before, After: after}
	if name == "singleton" {
		result.Code, result.Keccak = hex.EncodeToString(code), hex.EncodeToString(common.Keccak256Hash(code).Bytes())
		shard, pre, post := linkedHeaders(oldAccountRoot, accounts.RootHash())
		result.ShardID = &shard
		result.Before.BlockData, result.Before.BlockHash = pre.BlockData, pre.BlockHash
		result.After.BlockData, result.After.BlockHash = post.BlockData, post.BlockHash
	}
	return result
}

// A materialized zero distinguishes an actual leaf from an empty storage trie
// even though both expose zero as the slot value. Keep a sibling account live.
func firstAndLastSlot() []replacement {
	accounts, storage := newTrie(), newTrie()
	addr := types.ShardAndHexToAddress(1, "1234")
	other := types.ShardAndHexToAddress(1, "5634")
	key := common.HexToHash("aaaab1abcd")
	insert(accounts, addr.Hash(), contract(addr, storage))
	insert(accounts, other.Hash(), contract(other, newTrie()))
	snapshot := func(name string) vector {
		base, _ := account(name, accounts, addr)
		result, _ := slot(name, base, storage, key)
		return result
	}
	var result []replacement
	for _, name := range []string{"insert_first", "delete_last"} {
		before := snapshot("before")
		oldRoot, oldStorage := accounts.RootHash(), storage.RootHash()
		accountSet := must(mpt.BuildProof(accounts.Reader, addr.Hash().Bytes(), mpt.SetMPTOperation))
		if name == "insert_first" {
			proof := must(mpt.BuildProof(storage.Reader, key.Bytes(), mpt.SetMPTOperation))
			value := types.NewUint256(0)
			insert(storage, key, value)
			if !must(proof.VerifySet(key.Bytes(), must(value.MarshalSSZ()), oldStorage, storage.RootHash())) {
				panic("node rejected first slot insertion")
			}
		} else {
			proof := must(mpt.BuildProof(storage.Reader, key.Bytes(), mpt.DeleteMPTOperation))
			if err := storage.Delete(key.Bytes()); err != nil {
				panic(err)
			}
			if !must(proof.VerifyDelete(key.Bytes(), true, oldStorage, storage.RootHash())) {
				panic("node rejected last slot deletion")
			}
		}
		updated := contract(addr, storage)
		insert(accounts, addr.Hash(), updated)
		if !must(accountSet.VerifySet(addr.Hash().Bytes(), must(updated.MarshalSSZ()), oldRoot, accounts.RootHash())) {
			panic("node rejected account storage root change")
		}
		after := snapshot("after")
		shard, pre, post := linkedHeaders(oldRoot, accounts.RootHash())
		before.BlockData, before.BlockHash = pre.BlockData, pre.BlockHash
		after.BlockData, after.BlockHash = post.BlockData, post.BlockHash
		result = append(result, replacement{Name: name, Accepted: true, ShardID: &shard, Before: before, After: after})
	}
	return result
}

type header struct {
	BlockData string `json:"block_data"`
	BlockHash string `json:"block_hash"`
}

func linkedHeaders(beforeRoot, afterRoot common.Hash) (types.ShardId, header, header) {
	shard := types.BaseShardId
	parent := types.Block{BlockData: types.BlockData{Id: 40, Timestamp: 1699999900}}
	pre := types.Block{BlockData: types.BlockData{Id: 41, Timestamp: 1700000000, PrevBlock: parent.Hash(shard), SmartContractsRoot: beforeRoot}}
	post := types.Block{BlockData: types.BlockData{Id: pre.Id + 1, Timestamp: 1700000123, PrevBlock: pre.Hash(shard), SmartContractsRoot: afterRoot}}
	encode := func(b *types.Block) header {
		return header{hex.EncodeToString(must(b.BlockData.MarshalSSZ())), hex.EncodeToString(b.Hash(shard).Bytes())}
	}
	return shard, encode(&pre), encode(&post)
}

type batch struct {
	Name         string        `json:"name"`
	ShardID      types.ShardId `json:"shard_id"`
	Before       header        `json:"before"`
	After        header        `json:"after"`
	Updates      []replacement `json:"updates"`
	Disconnected *replacement  `json:"disconnected_update,omitempty"`
}

func makeBatch(name string, initial uint64, values []uint64) batch {
	accounts, storage := newTrie(), newTrie()
	addr := types.ShardAndHexToAddress(1, "1234")
	key := common.HexToHash("aaaab1abcd")
	insert(storage, key, types.NewUint256(initial))
	insert(accounts, addr.Hash(), contract(addr, storage))
	start := accounts.RootHash()
	result := batch{Name: name, Updates: make([]replacement, 0, len(values))}
	snapshot := func(label string) vector {
		acct, _ := account(label, accounts, addr)
		row, _ := slot(label, acct, storage, key)
		return row
	}
	for i, raw := range values {
		before := snapshot("before")
		accountRoot, storageRoot := accounts.RootHash(), storage.RootHash()
		accountSet := must(mpt.BuildProof(accounts.Reader, addr.Hash().Bytes(), mpt.SetMPTOperation))
		slotSet := must(mpt.BuildProof(storage.Reader, key.Bytes(), mpt.SetMPTOperation))
		value := types.NewUint256(raw)
		insert(storage, key, value)
		updated := contract(addr, storage)
		insert(accounts, addr.Hash(), updated)
		if !must(slotSet.VerifySet(key.Bytes(), must(value.MarshalSSZ()), storageRoot, storage.RootHash())) ||
			!must(accountSet.VerifySet(addr.Hash().Bytes(), must(updated.MarshalSSZ()), accountRoot, accounts.RootHash())) {
			panic("node rejected an ordered existing-slot update")
		}
		result.Updates = append(result.Updates, replacement{Name: fmt.Sprintf("write-%d", i+1), Accepted: true, Before: before, After: snapshot("after")})
	}
	result.ShardID, result.Before, result.After = linkedHeaders(start, accounts.RootHash())
	return result
}

func main() {
	empty := newTrie()
	accounts, singleton, storage := newTrie(), newTrie(), newTrie()
	first := types.ShardAndHexToAddress(1, "1234")
	second := types.ShardAndHexToAddress(1, "5634")
	missing := types.ShardAndHexToAddress(1, "7834")
	firstSlot := common.HexToHash("aaaab1abcd")
	zeroSlot := common.HexToHash("aaaac2abcd")
	wideValue := types.NewUint256FromBytes(must(hex.DecodeString("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")))

	insert(storage, firstSlot, wideValue)
	insert(singleton, first.Hash(), contract(first, storage))
	singleAccount, accountRead := account("singleton_account", singleton, first)
	singleSlot, storageRead := slot("singleton_account_and_slot", singleAccount, storage, firstSlot)
	missingLeaf, _ := slot("missing_slot_leaf", singleAccount, storage, zeroSlot)

	insert(storage, zeroSlot, types.NewUint256(0))
	insert(accounts, first.Hash(), contract(first, storage))
	insert(accounts, second.Hash(), contract(second, empty))
	mainAccount, _ := account("account_with_storage", accounts, first)
	otherAccount, _ := account("account_with_empty_storage", accounts, second)
	absentAccount, _ := account("missing_account_branch", accounts, missing)
	emptyAccount, _ := account("missing_account_empty_trie", empty, missing)
	valueSlot, _ := slot("present_slot", mainAccount, storage, firstSlot)
	zero, _ := slot("present_zero_slot", mainAccount, storage, zeroSlot)
	missingBranch, _ := slot("missing_slot_branch", mainAccount, storage, common.HexToHash("aaaae3abcd"))
	missingExtension, _ := slot("missing_slot_extension", mainAccount, storage, common.HexToHash("bbbbf4abcd"))
	emptySlot, _ := slot("missing_slot_empty_trie", otherAccount, empty, zeroSlot)

	badAccount := singleAccount
	badAccount.Name, badAccount.AccountProof = "changed_account_leaf", accountRead.changedLeaf()
	badStorage := singleSlot
	changed := storageRead.changedLeaf()
	badStorage.Name, badStorage.StorageProof = "changed_storage_leaf", &changed

	two := makeBatch("two", 0x1234, []uint64{0, 0x0123456789abcdef})
	// Independently valid final write with the same post-state but a different predecessor.
	disconnected := makeBatch("different_predecessor", 0x9999, []uint64{0x0123456789abcdef})
	two.Disconnected = &disconnected.Updates[0]
	emptyCodeHeader := types.Block{BlockData: types.BlockData{SmartContractsRoot: singleton.RootHash()}}
	singleAccount.BlockHash = hex.EncodeToString(emptyCodeHeader.Hash(types.BaseShardId).Bytes())
	out := struct {
		Revision     string        `json:"revision"`
		Cases        []vector      `json:"cases"`
		InvalidCases []vector      `json:"invalid_cases"`
		Replacements []replacement `json:"replacements"`
		Batches      []batch       `json:"batches"`
		FirstAndLast []replacement `json:"first_and_last"`
	}{revision, []vector{singleAccount, singleSlot, missingLeaf, mainAccount, otherAccount, absentAccount,
		emptyAccount, valueSlot, zero, missingBranch, missingExtension, emptySlot}, []vector{badAccount, badStorage}, []replacement{replace("singleton", false), replace("branched", true),
		replace("extra_storage_write", true), replace("extra_account_field", true), replace("extra_account_write", true)}, []batch{makeBatch("empty", 0x1234, nil), two}, firstAndLastSlot()}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		panic(fmt.Errorf("encode fixtures: %w", err))
	}
}
