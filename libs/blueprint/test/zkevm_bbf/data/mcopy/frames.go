// Run beside generate.go in the pinned node. Pass --frames to emit the direct-call observations.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"

	"github.com/NilFoundation/nil/nil/common"
	"github.com/NilFoundation/nil/nil/internal/tracing"
	"github.com/NilFoundation/nil/nil/internal/types"
	"github.com/NilFoundation/nil/nil/internal/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/holiman/uint256"
)

// The root and child share one account and bytecode. Any unexpected account access fails the replay.
type selfState struct {
	vm.StateDB
	address types.Address
	code    types.Code
}

func (s selfState) Empty(a types.Address) (bool, error)  { return s.address != a, nil }
func (s selfState) Exists(a types.Address) (bool, error) { return s.address == a, nil }
func (s selfState) GetCode(a types.Address) ([]byte, common.Hash, error) {
	if a != s.address {
		panic("unknown code address")
	}
	return s.code, s.code.Hash(), nil
}
func (s selfState) AddressInAccessList(a types.Address) bool { return s.address == a }
func (s selfState) Snapshot() int                            { return 0 }
func (s selfState) RevertToSnapshot(int)                     {}
func (s selfState) GetInTransaction() *types.Transaction     { return nil }
func (s selfState) SubBalance(a types.Address, v types.Value, _ tracing.BalanceChangeReason) error {
	if a != s.address || !v.IsZero() {
		panic("unexpected transfer")
	}
	return nil
}
func (s selfState) AddBalance(a types.Address, v types.Value, r tracing.BalanceChangeReason) error {
	return s.SubBalance(a, v, r)
}

type frame struct {
	Name       string `json:"name"`
	Opcode     int    `json:"opcode"`
	Bytecode   string `json:"bytecode"`
	Keccak     string `json:"keccak"`
	PC         uint64 `json:"pc"`
	GasBefore  uint64 `json:"gas_before"`
	Forwarded  uint64 `json:"forwarded"`
	Resumed    uint64 `json:"resumed_gas"`
	Success    bool   `json:"success"`
	ReturnSize int    `json:"return_size"`
	Arguments  string `json:"arguments"`
	Copied     string `json:"copied"`
}

func frames() {
	address := types.BytesToAddress(crypto.Keccak256([]byte{0, 1, 2, 3, 4, 5, 6, 7})[12:])
	var cases []frame
	for _, op := range []vm.OpCode{vm.CALL, vm.STATICCALL} {
		for _, fail := range []bool{false, true} {
			prefix, _ := hex.DecodeString("3660005760a76000536001600160016000")
			if op == vm.CALL {
				prefix = append(prefix, 0x60, 0)
			}
			gas := byte(200)
			name := op.String() + "-self-mcopy"
			if fail {
				gas = 45
				name += "-oog"
			}
			prefix = append(prefix, 0x73)
			prefix = append(prefix, address[:]...)
			prefix = append(prefix, 0x60, gas, byte(op), 0)
			prefix[2] = byte(len(prefix))
			// Child reads a7 from calldata, copies it from memory byte 0 to byte 1, then returns byte 1.
			handler, _ := hex.DecodeString("5b6000356000526001600060015e60016001f3")
			code := append(prefix, handler...)
			state := selfState{address: address, code: code}
			evm := vm.NewEVM(&vm.BlockContext{}, state, address, types.NewValueFromUint64(0), nil)
			f := frame{Name: name, Opcode: int(op), Bytecode: hex.EncodeToString(code), Keccak: hex.EncodeToString(crypto.Keccak256(code))}
			sawCopy, failedCopy := false, false
			evm.Config.Tracer = &tracing.Hooks{OnOpcode: func(pc uint64, b byte, gas, cost uint64, scope tracing.OpContext, ret []byte, depth int, err error) {
				if depth == 1 && b == byte(op) {
					f.PC = pc
					f.GasBefore = gas
				}
				if depth == 2 && pc == 0 {
					f.Forwarded = gas
					f.Arguments = hex.EncodeToString(scope.CallInput())
				}
				if depth == 2 && b == byte(vm.MCOPY) {
					sawCopy = true
					failedCopy = errors.Is(err, vm.ErrOutOfGas)
				}
				if depth == 1 && b == byte(vm.STOP) {
					f.Resumed = gas
					stack := scope.StackData()
					f.Success = !stack[len(stack)-1].IsZero()
					f.ReturnSize = len(ret)
					if len(ret) > 0 {
						f.Copied = hex.EncodeToString(scope.MemoryData()[1:2])
					}
				}
			}}
			root := vm.NewContract(vm.AccountRef(address), vm.AccountRef(address), uint256.NewInt(0), 979000, nil)
			root.SetCallCode(address, state.code.Hash(), code)
			_, err := evm.Interpreter().Run(root, nil, false)
			if err != nil {
				panic(err)
			}
			if !sawCopy || failedCopy != fail || f.Success == fail || f.Resumed == 0 || (!fail && f.Copied != "a7") {
				panic(name + " failed to exercise expected MCOPY outcome")
			}
			cases = append(cases, f)
		}
	}
	out := struct {
		Reference string  `json:"reference"`
		Address   string  `json:"address"`
		Gas       int     `json:"gas_limit"`
		Cases     []frame `json:"cases"`
	}{
		"Nil VM d67cbbe8e86d8703f29f2bdb26e106912ae78c01", hex.EncodeToString(address[:]), 1000000, cases}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		panic(err)
	}
}
