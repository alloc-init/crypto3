// Put both Go files in nil/cmd/mcopyvectors at Nil revision d67cbbe8e86d8703f29f2bdb26e106912ae78c01.
// go run ./nil/cmd/mcopyvectors emits nil.json. Add --frames for static_call/mcopy-nil.json.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/NilFoundation/nil/nil/internal/tracing"
	"github.com/NilFoundation/nil/nil/internal/types"
	"github.com/NilFoundation/nil/nil/internal/vm"
	"github.com/holiman/uint256"
)

type step struct {
	PC     uint64   `json:"pc"`
	Op     string   `json:"op"`
	Gas    uint64   `json:"gas"`
	Cost   uint64   `json:"gasCost"`
	Depth  int      `json:"depth"`
	Stack  []string `json:"stack"`
	Memory []string `json:"memory"`
}

type vector struct {
	Name  string `json:"name"`
	Code  string `json:"bytecode"`
	Gas   uint64 `json:"entry_gas"`
	Logs  []step `json:"structLogs"`
	Error string `json:"error,omitempty"`
}

func run(name, code string, gas uint64) vector {
	v := vector{Name: name, Code: code, Gas: gas}
	b, err := hex.DecodeString(code)
	if err != nil {
		panic(err)
	}
	evm := &vm.EVM{}
	evm.Config.Tracer = &tracing.Hooks{OnOpcode: func(pc uint64, op byte, gas, cost uint64, scope tracing.OpContext, _ []byte, depth int, err error) {
		row := step{pc, vm.OpCode(op).String(), gas, cost, depth, []string{}, []string{}}
		for _, x := range scope.StackData() {
			row.Stack = append(row.Stack, fmt.Sprintf("%064x", x.Bytes32()))
		}
		memory := scope.MemoryData()
		for i := 0; i < len(memory); i += 32 {
			row.Memory = append(row.Memory, hex.EncodeToString(memory[i:i+32]))
		}
		v.Logs = append(v.Logs, row)
	}}
	zero := vm.AccountRef(types.Address{})
	contract := vm.NewContract(zero, zero, uint256.NewInt(0), gas, nil)
	contract.Code = b
	_, err = vm.NewEVMInterpreter(evm, nil).Run(contract, nil, true)
	if err != nil {
		v.Error = err.Error()
	}
	return v
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--frames" {
		frames()
		return
	}
	// Write four distinct bytes at offsets 28..31. Every MCOPY runs in a read-only frame.
	const prefix = "6310203040600052"
	pushMax := "7f" + strings.Repeat("ff", 32)
	cases := []vector{
		run("right-overlap", prefix+"6003601c601d5e00", 1000),
		run("left-overlap", prefix+"6003601d601c5e00", 1000),
		run("same-range", prefix+"6004601c601c5e00", 1000),
		run("expand-source", prefix+"6021602060005e00", 1000),
		run("expand-destination", prefix+"6021600060405e00", 1000),
		run("empty-full-offsets", "6000"+pushMax+pushMax+"5e00", 1000),
		run("dynamic-out-of-gas", prefix+"6003601c601d5e00", 26),
		run("push-immediate", "605e5000", 1000),
		run("unreached-mcopy", "005e", 1000),
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cases); err != nil {
		panic(err)
	}
}
