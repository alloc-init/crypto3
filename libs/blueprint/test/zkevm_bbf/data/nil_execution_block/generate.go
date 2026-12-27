// Build the fixture generator in the pinned Nil checkout (d67cbbe).
//
//	make ssz compile-contracts
//	mkdir -p nil/cmd/blockexecutionfixture
//	cp PATH/TO/nil_execution_block/generate.go nil/cmd/blockexecutionfixture/main.go
//	go run ./nil/cmd/blockexecutionfixture PATH/TO/nil_execution_block
//
// BlockGenerator.GenerateBlock builds and commits each header, transaction and
// receipt. An independent ExecutionState replay checks the canonical body and header.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/NilFoundation/nil/nil/common"
	"github.com/NilFoundation/nil/nil/internal/config"
	"github.com/NilFoundation/nil/nil/internal/db"
	"github.com/NilFoundation/nil/nil/internal/execution"
	"github.com/NilFoundation/nil/nil/internal/mpt"
	"github.com/NilFoundation/nil/nil/internal/types"
	"github.com/rs/zerolog"
)

const revision = "d67cbbe8e86d8703f29f2bdb26e106912ae78c01"
const shard = types.BaseShardId
const scale = 0.5

var ctx = context.Background()
var calculator = types.ShardAndHexToAddress(shard, "ab1234")
var store = types.ShardAndHexToAddress(shard, "ac5678")
var sender = types.ShardAndHexToAddress(2, "deabcd")
var key = common.HexToHash("888801abcd")

func must[T any](v T, e error) T {
	check(e)
	return v
}
func check(e error) {
	if e != nil {
		panic(e)
	}
}
func hexBytes(v []byte) string { return hex.EncodeToString(v) }

type ssz interface{ MarshalSSZ() ([]byte, error) }

func encoded(v ssz) string { return hexBytes(must(v.MarshalSSZ())) }

type step struct {
	StorageKey     string      `json:"storage_key,omitempty"`
	StorageBefore  string      `json:"storage_before,omitempty"`
	StorageAfter   string      `json:"storage_after,omitempty"`
	Code           string      `json:"code"`
	GasUsed        uint64      `json:"gas_used"`
	Status         uint32      `json:"status"`
	FailedPC       uint32      `json:"failed_pc"`
	SeqnoBefore    types.Seqno `json:"seqno_before,omitempty"`
	SeqnoAfter     types.Seqno `json:"seqno_after,omitempty"`
	ExtSeqnoBefore types.Seqno `json:"ext_seqno_before,omitempty"`
	ExtSeqnoAfter  types.Seqno `json:"ext_seqno_after,omitempty"`
}

type fixture struct {
	ProposalParentHash     string            `json:"proposal_parent_hash"`
	ProposalInbound        []string          `json:"proposal_inbound"`
	ProposalParentHeight   types.BlockNumber `json:"proposal_parent_height"`
	ProposalMainChainHash  string            `json:"proposal_main_chain_hash"`
	ShardHashes            []string          `json:"shard_hashes"`
	Revision               string            `json:"revision"`
	ShardID                types.ShardId     `json:"shard_id"`
	ParentHeader           string            `json:"parent_header"`
	ParentHash             string            `json:"parent_hash"`
	Header                 string            `json:"header"`
	BlockHash              string            `json:"block_hash"`
	Inbound                []string          `json:"inbound"`
	Receipts               []string          `json:"receipts"`
	Outbound               []string          `json:"outbound"`
	Forwarded              []string          `json:"forwarded,omitempty"`
	Steps                  []step            `json:"steps"`
	RefundAccountProof     []string          `json:"refund_account_proof,omitempty"`
	RefundAccountProofs    [][]string        `json:"refund_account_proofs,omitempty"`
	CreatedRefunds         []int             `json:"created_refunds,omitempty"`
	SurvivingAccountProofs map[int][]string  `json:"surviving_account_proofs,omitempty"`
}

func state(tx db.RwTx, prev common.Hash) *execution.ExecutionState {
	return must(execution.NewExecutionState(tx, shard, execution.StateParams{BlockHash: prev, GasPriceScale: scale, ConfigAccessor: config.GetStubAccessor()}))
}

func initial(database db.DB, calculatorSeqno types.Seqno) *types.Block {
	storageCode := append([]byte{0x5f, 0x35, 0x7f}, key.Bytes()...)
	return initialPrograms(database, calculatorSeqno, must(hex.DecodeString("60026003015000")), append(storageCode, 0x55, 0))
}

func initialPrograms(database db.DB, calculatorSeqno types.Seqno, first, second []byte) *types.Block {
	return initialAccounts(database, calculatorSeqno, first, store, second)
}

func initialAccounts(database db.DB, calculatorSeqno types.Seqno, first []byte, secondAddr types.Address, second []byte) *types.Block {
	tx := must(database.CreateRwTx(ctx))
	defer tx.Rollback()
	es := state(tx, common.EmptyHash)
	for _, item := range []struct {
		address types.Address
		code    []byte
	}{
		{calculator, first}, {secondAddr, second},
	} {
		check(es.CreateAccount(item.address))
		check(es.SetCode(item.address, item.code))
		acc := must(es.GetAccount(item.address))
		acc.Balance = types.NewValueFromUint64(65530)
	}
	check(es.SetSeqno(calculator, calculatorSeqno))
	if secondAddr == store {
		check(es.SetState(store, key, common.HexToHash("1234")))
	}
	hash, _, err := es.Commit(0, nil)
	check(err)
	parent := must(execution.PostprocessBlock(tx, shard, types.DefaultGasPrice, hash))
	check(tx.Commit())
	return parent
}

func transaction(to types.Address, seq, value, credit uint64, data []byte, refund bool) *types.Transaction {
	flags := types.NewTransactionFlags(types.TransactionFlagInternal)
	if refund {
		flags = types.NewTransactionFlags(types.TransactionFlagInternal, types.TransactionFlagRefund)
	}
	return &types.Transaction{
		TransactionDigest: types.TransactionDigest{Flags: flags, FeeCredit: types.NewValueFromUint64(credit), To: to, Seqno: types.Seqno(seq), Data: data},
		From:              sender, RefundTo: to, Value: types.NewValueFromUint64(value),
	}
}

// Replay from the same parent and compare with records read from the tries
// persisted by the production BlockGenerator.
func build(database db.DB, parent *types.Block, txs []*types.Transaction, forwarded ...*types.Transaction) (*types.Block, fixture) {
	return buildProposal(database, parent, txs, forwarded, nil, common.EmptyHash)
}

func buildProposal(database db.DB, parent *types.Block, txs, forwarded []*types.Transaction, children []common.Hash, mainHash common.Hash) (*types.Block, fixture) {
	parentHash := parent.Hash(shard)
	g := must(execution.NewBlockGenerator(ctx, execution.NewBlockGeneratorParams(shard, 3, types.DefaultGasPrice, scale), database))
	defer g.Rollback()
	proposal := &execution.Proposal{PrevBlockId: parent.Id, PrevBlockHash: parentHash, InTxns: txs, ForwardTxns: forwarded, ShardHashes: children, MainChainHash: mainHash}
	generated := must(g.GenerateBlock(proposal, zerolog.Nop(), nil))
	block := generated.Block
	f := fixture{ProposalParentHash: hexBytes(proposal.PrevBlockHash.Bytes()), ProposalInbound: []string{}, ProposalParentHeight: proposal.PrevBlockId, ProposalMainChainHash: hexBytes(proposal.MainChainHash.Bytes()), ShardHashes: []string{}, Revision: revision, ShardID: shard, ParentHeader: encoded(&parent.BlockData), ParentHash: hexBytes(parentHash.Bytes()),
		Header: encoded(&block.BlockData), BlockHash: hexBytes(block.Hash(shard).Bytes()), Inbound: []string{}, Receipts: []string{}, Outbound: []string{}, Steps: []step{}}
	tx := must(database.CreateRwTx(ctx))
	defer tx.Rollback()
	es := state(tx, parentHash)
	es.UpdateGasPrice()
	for _, proposed := range proposal.InTxns {
		f.ProposalInbound = append(f.ProposalInbound, encoded(proposed))
	}
	es.MainChainHash = proposal.MainChainHash
	for i, hash := range proposal.ShardHashes {
		es.ChildChainBlocks[types.ShardId(i+1)] = hash
		f.ShardHashes = append(f.ShardHashes, hexBytes(hash.Bytes()))
	}
	receipts := execution.NewDbReceiptTrieReader(tx, shard)
	receipts.SetRootHash(block.ReceiptsRoot)
	in := execution.NewDbTransactionTrieReader(tx, shard)
	in.SetRootHash(block.InTransactionsRoot)
	out := execution.NewDbTransactionTrieReader(tx, shard)
	out.SetRootHash(block.OutTransactionsRoot)
	collectRefundPaths := len(txs) > 1
	for _, txn := range txs {
		collectRefundPaths = collectRefundPaths && txn.IsRefund()
	}
	for _, txn := range txs {
		i := len(f.Inbound)
		if collectRefundPaths {
			f.RefundAccountProofs = append(f.RefundAccountProofs, refundAccountProof(tx, es.ContractTree.RootHash(), txn.To))
		}
		acc := must(es.GetAccount(txn.To))
		s := step{}
		if acc != nil {
			s.Code, s.SeqnoBefore, s.ExtSeqnoBefore = hexBytes(acc.Code), acc.Seqno, acc.ExtSeqno
		}
		if txn.IsDeploy() {
			s.Code = hexBytes(types.ParseDeployPayload(txn.Data).Code())
		}
		es.AddInTransaction(txn)
		var result *execution.ExecutionResult
		if txn.IsInternal() {
			check(execution.ValidateInternalTransaction(txn))
			result = es.HandleTransaction(ctx, txn, execution.NewTransactionPayer(txn, es))
		} else {
			auth := execution.ValidateExternalTransaction(es, txn)
			check(auth.FatalError)
			if auth.Failed() && auth.GasUsed == 0 {
				// BlockGenerator.addReceipt drops unauthenticated external inputs.
				es.DropInTransaction()
				continue
			}
			check(auth.GetError())
			result = es.HandleTransaction(ctx, txn, execution.NewAccountPayer(acc, txn))
			result.AddUsed(auth.GasUsed)
		}
		check(result.FatalError)
		es.AddReceipt(result)
		_, _, err := es.BuildBlock(block.Id)
		check(err)
		changed := must(es.GetAccount(txn.To))
		s.SeqnoAfter, s.ExtSeqnoAfter = changed.Seqno, changed.ExtSeqno
		storedTransaction := must(in.Fetch(types.TransactionIndex(i)))
		storedReceipt := must(receipts.Fetch(types.TransactionIndex(i)))
		if encoded(storedTransaction) != encoded(txn) || encoded(storedReceipt) != encoded(es.Receipts[i]) {
			panic("production and witness records differ")
		}
		s.GasUsed, s.Status, s.FailedPC = uint64(storedReceipt.GasUsed), uint32(storedReceipt.Status), storedReceipt.FailedPc
		f.Inbound = append(f.Inbound, encoded(storedTransaction))
		f.Receipts = append(f.Receipts, encoded(storedReceipt))
		f.Steps = append(f.Steps, s)
	}
	if len(f.Inbound) != len(generated.InTxns) || len(f.Receipts) != len(es.Receipts) {
		panic("replayed transaction inclusion differs from production")
	}
	for i, txn := range generated.OutTxns {
		stored := must(out.Fetch(types.TransactionIndex(i)))
		if encoded(stored) != encoded(txn) {
			panic("outbound read differs")
		}
		f.Outbound = append(f.Outbound, encoded(stored))
	}
	for _, txn := range forwarded {
		if txn.Hash().Empty() {
			panic("forwarded transaction has the reserved topology hash")
		}
		es.AppendOutTransactionForTx(common.EmptyHash, txn)
		f.Forwarded = append(f.Forwarded, encoded(txn))
	}
	rebuilt, _, err := es.BuildBlock(block.Id)
	check(err)
	if encoded(&rebuilt.BlockData) != f.Header {
		panic("witness and production headers differ")
	}
	return block, f
}

// Produce an empty genesis using the shard's real state/commit code; only the
// resulting block identity is used as proposal metadata in the regular shard.
func genesisHash(database db.DB, id types.ShardId) common.Hash {
	tx := must(database.CreateRwTx(ctx))
	defer tx.Rollback()
	es := must(execution.NewExecutionState(tx, id, execution.StateParams{ConfigAccessor: config.GetStubAccessor()}))
	hash, _, err := es.Commit(0, nil)
	check(err)
	_ = must(execution.PostprocessBlock(tx, id, types.DefaultGasPrice, hash))
	check(tx.Commit())
	return hash
}

// Export the node's verified pre-state account path. The circuit rebuilds the
// post-state from these same nodes and the value in the inbound refund.
func refundAccountProof(tx db.RoTx, root common.Hash, address types.Address) []string {
	trie := execution.NewDbContractTrieReader(tx, shard)
	trie.SetRootHash(root)
	key := address.Hash().Bytes()
	proof := must(mpt.BuildProof(trie.Reader, key, mpt.ReadMPTOperation))
	value := must(trie.Fetch(address.Hash()))
	if !must(proof.VerifyRead(key, must(value.MarshalSSZ()), root)) {
		panic("invalid refund recipient membership proof")
	}
	wire := must(proof.Encode())
	if binary.LittleEndian.Uint32(wire) != uint32(mpt.ReadMPTOperation) || int(wire[4]) != len(key) ||
		!bytes.Equal(wire[5:5+len(key)], key) {
		panic("unexpected read proof framing")
	}
	wire = wire[5+len(key):]
	nodes := make([]string, wire[0])
	wire = wire[1:]
	for i := range nodes {
		n := binary.LittleEndian.Uint32(wire)
		nodes[i] = hexBytes(wire[4 : 4+n])
		wire = wire[4+n:]
	}
	if len(wire) != 0 {
		panic("trailing read proof bytes")
	}
	return nodes
}

// Read the EVM word from the account and storage tries rooted in the supplied
// committed header. Bytes32 uses the same big-endian order as CALLDATALOAD.
func storedWord(database db.DB, block *types.Block) common.Hash {
	tx := must(database.CreateRoTx(ctx))
	defer tx.Rollback()
	accounts := execution.NewDbContractTrieReader(tx, shard)
	accounts.SetRootHash(block.SmartContractsRoot)
	account := must(accounts.Fetch(store.Hash()))
	slots := execution.NewDbStorageTrieReader(tx, shard)
	slots.SetRootHash(account.StorageRoot)
	return common.Hash(must(slots.Fetch(key)).Bytes32())
}

// Record the post-state opening for a newly materialized account. Check absence and the
// complete pre/post mutation with the pinned node's separate read and set verifiers.
func newRecipientRefund(name, suffix string, amount uint64, empty, split bool) {
	database := must(db.NewBadgerDbInMemory())
	defer database.Close()
	var parent *types.Block
	if empty {
		tx := must(database.CreateRwTx(ctx))
		hash, _, err := state(tx, common.EmptyHash).Commit(0, nil)
		check(err)
		parent = must(execution.PostprocessBlock(tx, shard, types.DefaultGasPrice, hash))
		check(tx.Commit())
	} else {
		parent = initial(database, 0)
	}
	address := types.ShardAndHexToAddress(shard, suffix)
	block, f := build(database, parent, []*types.Transaction{transaction(address, 21, amount, 0, nil, true)})
	tx := must(database.CreateRoTx(ctx))
	defer tx.Rollback()
	accounts := execution.NewDbContractTrieReader(tx, shard)
	accounts.SetRootHash(parent.SmartContractsRoot)
	key := address.Hash().Bytes()
	absent := must(mpt.BuildProof(accounts.Reader, key, mpt.ReadMPTOperation))
	set := must(mpt.BuildProof(accounts.Reader, key, mpt.SetMPTOperation))
	accounts.SetRootHash(block.SmartContractsRoot)
	after := must(accounts.Fetch(address.Hash()))
	expected := &types.SmartContract{Address: address, Balance: types.NewValueFromUint64(amount)}
	if encoded(after) != encoded(expected) || !must(absent.VerifyRead(key, nil, parent.SmartContractsRoot)) ||
		!must(set.VerifySet(key, must(after.MarshalSSZ()), parent.SmartContractsRoot, block.SmartContractsRoot)) ||
		parent.SmartContractsRoot == block.SmartContractsRoot || f.Steps[0].Status != 0 || f.Steps[0].GasUsed != 0 {
		panic("unexpected refund account creation")
	}
	f.CreatedRefunds = []int{0}
	if split {
		f.SurvivingAccountProofs = map[int][]string{0: refundAccountProof(tx, block.SmartContractsRoot, calculator)}
	}
	f.RefundAccountProof = refundAccountProof(tx, block.SmartContractsRoot, address)
	save(name, f)
}

func main() {
	if len(os.Args) != 2 {
		panic("usage: blockexecutionfixture OUTPUT_DIRECTORY")
	}
	database := must(db.NewBadgerDbInMemory())
	defer database.Close()
	parent := initial(database, 0)
	refundDB := must(db.NewBadgerDbInMemory())
	defer refundDB.Close()
	refundParent := initial(refundDB, 0)
	refundTx := transaction(calculator, 12, 731, 0, nil, true)
	refundBlock, refund := build(refundDB, refundParent, []*types.Transaction{refundTx})
	refundRead := must(refundDB.CreateRoTx(ctx))
	refund.RefundAccountProof = refundAccountProof(refundRead, refundParent.SmartContractsRoot, calculator)
	accounts := execution.NewDbContractTrieReader(refundRead, shard)
	accounts.SetRootHash(refundParent.SmartContractsRoot)
	before := must(accounts.Fetch(calculator.Hash()))
	accounts.SetRootHash(refundBlock.SmartContractsRoot)
	after := must(accounts.Fetch(calculator.Hash()))
	refundRead.Rollback()
	if refund.Steps[0].GasUsed != 0 || refund.Steps[0].Status != 0 || len(refund.Outbound) != 0 ||
		!before.Balance.Eq(types.NewValueFromUint64(65530)) || !after.Balance.Eq(types.NewValueFromUint64(66261)) {
		panic("unexpected internal refund execution")
	}
	save("refund_block.json", refund)
	newRecipientRefund("new_recipient_refund_block.json", "ad0987", 731, false, false)
	newRecipientRefund("split_leaf_refund_block.json", "ab1235", 91, false, true)
	newRecipientRefund("split_extension_refund_block.json", "12345678", 37, false, true)
	newRecipientRefund("split_at_branch_refund_block.json", "db1235", 53, false, true)
	newRecipientRefund("zero_new_recipient_refund_block.json", "ad0987", 0, true, false)

	multiDB := must(db.NewBadgerDbInMemory())
	defer multiDB.Close()
	multiParent := initial(multiDB, 0)
	refunds := []*types.Transaction{refundTx, transaction(store, 13, 4097, 0, nil, true), transaction(calculator, 14, 19, 0, nil, true)}
	multiBlock, multi := build(multiDB, multiParent, refunds, transaction(store, 15, 23, 0, nil, true))
	multiRead := must(multiDB.CreateRoTx(ctx))
	multiAccounts := execution.NewDbContractTrieReader(multiRead, shard)
	multiAccounts.SetRootHash(multiBlock.SmartContractsRoot)
	for address, expected := range map[types.Address]uint64{calculator: 66280, store: 69627} {
		if !must(multiAccounts.Fetch(address.Hash())).Balance.Eq(types.NewValueFromUint64(expected)) {
			panic("unexpected final balance after multiple refunds")
		}
	}
	multiRead.Rollback()
	if len(multi.RefundAccountProofs) != 3 || len(multi.Receipts) != 3 || len(multi.Outbound) != 1 {
		panic("unexpected ordered refund block contents")
	}
	save("multiple_refunds_block.json", multi)
	word := common.HexToHash("fedcba")
	for _, c := range []struct {
		name string
		txs  []*types.Transaction
	}{
		{"block.json", []*types.Transaction{transaction(calculator, 1, 1000, 3_000_000, nil, false), transaction(calculator, 2, 200, 1147, []byte{0x21}, false), transaction(calculator, 3, 731, 0, nil, true)}},
		{"storage_block.json", []*types.Transaction{transaction(store, 4, 91, 3_000_000, word.Bytes(), false)}},
		{"out_of_gas_block.json", []*types.Transaction{transaction(calculator, 5, 0, 500, nil, false)}},
	} {
		block, f := build(database, parent, c.txs)
		if c.name == "storage_block.json" {
			before, after := storedWord(database, parent), storedWord(database, block)
			if before != common.HexToHash("1234") || after != word || f.Steps[0].GasUsed != 108 ||
				block.GasPrice.Cmp(types.DefaultGasPrice) != 0 || c.txs[0].FeeCredit.ToGas(block.GasPrice) != 30_000 {
				panic("storage control has unexpected gas or committed slot values")
			}
			f.Steps[0].StorageKey = hexBytes(key.Bytes())
			f.Steps[0].StorageBefore = hexBytes(before.Bytes())
			f.Steps[0].StorageAfter = hexBytes(after.Bytes())
		}
		save(c.name, f)
		parent = block
	}

	// Start at nonce 255 to exercise the carry on two separately attributed
	// outgoing refunds. A local inbound refund between them emits no record.
	remoteDB := must(db.NewBadgerDbInMemory())
	defer remoteDB.Close()
	first := transaction(calculator, 6, 1000, 2000, nil, false)
	last := transaction(calculator, 8, 200, 1147, nil, false)
	first.RefundTo = sender
	last.RefundTo = types.ShardAndHexToAddress(2, "de4321")
	routed := transaction(types.ShardAndHexToAddress(3, "ee1234"), 9, 127, 2500, []byte{0x42}, false)
	remoteBlock, remote := build(remoteDB, initial(remoteDB, 255), []*types.Transaction{
		first, transaction(calculator, 7, 731, 0, nil, true), last,
	}, routed)
	if len(remote.Outbound) != 3 || remote.Outbound[2] != encoded(routed) {
		panic("expected two outgoing fee refunds")
	}
	save("outbound_block.json", remote)
	nextRouted := transaction(types.ShardAndHexToAddress(3, "ee5634"), 11, 34, 2017, nil, false)
	otherRouted := transaction(types.ShardAndHexToAddress(3, "ee7834"), 12, 56, 3100, nil, false)
	forwardBlock, forward := build(remoteDB, remoteBlock, nil, nextRouted, otherRouted)
	if forwardBlock.SmartContractsRoot != remoteBlock.SmartContractsRoot || len(forward.Outbound) != 2 || forward.Outbound[1] != encoded(otherRouted) ||
		forward.Outbound[0] != encoded(nextRouted) || len(forward.Inbound) != 0 || len(forward.Receipts) != 0 {
		panic("forward-only block changed state or body contents")
	}
	tx := must(remoteDB.CreateRwTx(ctx))
	reversed := execution.NewDbTransactionTrie(tx, shard)
	check(reversed.Update(0, otherRouted))
	check(reversed.Update(1, nextRouted))
	if reversed.RootHash() == forwardBlock.OutTransactionsRoot {
		panic("permuted forwarding batch retained its root")
	}
	tx.Rollback()
	save("forward_only_block.json", forward)
	children := []common.Hash{forwardBlock.Hash(shard), genesisHash(remoteDB, 2)}
	mainHash := genesisHash(remoteDB, types.MainShardId)
	// Fork the exact same pre-state for the empty and rejected-input proposals.
	var snapshot bytes.Buffer
	check(remoteDB.Stream(ctx, func([]byte) bool { return true }, &snapshot))
	droppedDB := must(db.NewBadgerDbInMemory())
	defer droppedDB.Close()
	check(droppedDB.Fetch(ctx, &snapshot))
	empty, noInputs := buildProposal(remoteDB, forwardBlock, nil, nil, children, mainHash)
	if empty.SmartContractsRoot != forwardBlock.SmartContractsRoot || len(noInputs.Outbound) != 0 {
		panic("empty block mutated state or emitted a transaction")
	}
	save("empty_block.json", noInputs)
	wrongNonce := types.ExternalTransaction{Kind: types.ExecutionTransactionKind, To: calculator, Seqno: 1, FeeCredit: types.NewValueFromUint64(10000)}
	rejectedBlock, rejected := buildProposal(droppedDB, forwardBlock, []*types.Transaction{wrongNonce.ToTransaction()}, nil, children, mainHash)
	if len(rejected.ProposalInbound) != 1 || len(rejected.Inbound) != 0 || len(rejected.Receipts) != 0 ||
		encoded(&rejectedBlock.BlockData) != noInputs.Header || rejected.BlockHash != noInputs.BlockHash {
		panic("dropped external did not produce the reference empty block")
	}
	save("dropped_external_block.json", rejected)

	faultDB := must(db.NewBadgerDbInMemory())
	defer faultDB.Close()
	faultParent := initialPrograms(faultDB, 0, []byte{0x60, 1, 0xfe}, []byte{0x5f, 0x5f, 0xfd})
	_, faults := build(faultDB, faultParent, []*types.Transaction{
		transaction(calculator, 10, 0, 2000, nil, false), transaction(store, 11, 0, 2000, nil, false),
	})
	save("failed_block.json", faults)

	// A contract accepting verifyExternal(uint256,bytes) returns the ABI word 1.
	// ExternalTransaction.ToTransaction supplies From=To on the node. External
	// deployment uses its pre-funded, salt-derived target account as gas payer.
	extDB := must(db.NewBadgerDbInMemory())
	defer extDB.Close()
	authorize := []byte{0x60, 1, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3}
	deployment := types.BuildDeployPayload(types.Code{0x60, 1, 0x5f, 0xf3}, common.HexToHash("cafefe"))
	target := types.CreateAddress(shard, deployment)
	extParent := initialAccounts(extDB, 0, authorize, target, nil)
	external := func(kind types.TransactionKind, to types.Address, data []byte) *types.Transaction {
		message := types.ExternalTransaction{Kind: kind, FeeCredit: types.NewValueFromUint64(10000), To: to, Data: data}
		return message.ToTransaction()
	}
	_, ext := build(extDB, extParent, []*types.Transaction{
		external(types.ExecutionTransactionKind, calculator, nil), external(types.DeployTransactionKind, target, deployment.Bytes()),
	})
	if len(ext.Receipts) != 2 || ext.Steps[0].Status != 0 || ext.Steps[1].Status != 0 {
		panic("expected two successful external transactions")
	}
	save("external_block.json", ext)
}

func save(name string, f fixture) {
	data := must(json.MarshalIndent(f, "", "  "))
	check(os.WriteFile(filepath.Join(os.Args[1], name), append(data, '\n'), 0644))
	fmt.Fprintln(os.Stderr, name, f.BlockHash)
}
