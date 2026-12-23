// Copy into nil/cmd/poseidonvectors/main.go in Nil node revision
// d67cbbe8e86d8703f29f2bdb26e106912ae78c01, then run go run ./nil/cmd/poseidonvectors.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"

	"github.com/NilFoundation/nil/nil/internal/contracts"
	"github.com/NilFoundation/nil/nil/internal/types"
	"github.com/NilFoundation/nil/nil/internal/vm"
	"github.com/holiman/uint256"
)

type noAccountAccess struct{ vm.StateDB }

func (*noAccountAccess) Snapshot() int                        { return 0 }
func (*noAccountAccess) RevertToSnapshot(int)                 {}
func (*noAccountAccess) GetInTransaction() *types.Transaction { return nil }

type vector struct {
	Name      string `json:"name"`
	Address   byte   `json:"address"`
	Input     string `json:"input"`
	Available uint64 `json:"available"`
	Consumed  uint64 `json:"consumed"`
	Success   bool   `json:"success"`
	Output    string `json:"output"`
}

func word(n uint64) []byte {
	out := make([]byte, 32)
	binary.BigEndian.PutUint64(out[24:], n)
	return out
}

func pattern(size int) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i*73 + 19)
	}
	return data
}

func main() {
	addr := types.BytesToAddress([]byte{0xd5})
	if _, ok := vm.PrecompiledContractsPrague[addr]; !ok {
		panic("missing Poseidon precompile")
	}
	evm := vm.EVM{StateDB: &noAccountAccess{}}
	var cases []vector
	run := func(name string, input []byte, gas uint64) {
		output, left, err := evm.Call(vm.AccountRef(types.Address{}), addr, input, gas, uint256.NewInt(0))
		cases = append(cases, vector{name, 0xd5, hex.EncodeToString(input), gas, gas - left, err == nil, hex.EncodeToString(output)})
	}

	contractABI, err := contracts.GetAbi(contracts.NamePrecompile)
	if err != nil {
		panic(err)
	}
	const method = "precompileGetPoseidonHash"
	canonical := func(payload []byte) []byte {
		data, err := contractABI.Pack(method, payload)
		if err != nil {
			panic(err)
		}
		return data
	}
	raw := func(parts ...[]byte) []byte {
		return bytes.Join(append([][]byte{contractABI.Methods[method].ID}, parts...), nil)
	}
	run("null_calldata", nil, 100)
	run("short_selector", []byte{0xab, 0xcd, 0xef}, 100)
	run("selector_only", raw(), 100)
	run("empty_payload", canonical(nil), 10)
	run("zero_offset_empty", raw(word(0)), 15)

	payload := []byte{0xde, 0xad, 0x00, 0x42, 0x15}
	run("canonical", canonical(payload), 30)
	run("out_of_gas", canonical(payload), 9)
	wrongSelector := canonical(payload)
	copy(wrongSelector, []byte{0xde, 0xad, 0xbe, 0xef})
	run("wrong_selector", wrongSelector, 10)
	run("unaligned_offset", raw(word(35), []byte{0xa1, 0xb2, 0xc3}, word(uint64(len(payload))), payload), 11)
	run("no_padding", raw(word(32), word(uint64(len(payload))), payload), 10)
	run("trailing_bytes", append(canonical(payload), 0x5a, 0xc0, 0xff), 17)
	run("nonzero_padding", raw(word(32), word(uint64(len(payload))), payload, bytes.Repeat([]byte{0xff}, 27)), 12)

	// At offset one the final byte of the offset word is also the high
	// byte of the uint16 length 0x0100. Data starts after the next zero.
	overlap := pattern(256)
	run("overlapping_offset", raw(word(1), []byte{0}, overlap), 10)
	run("overlap_canonical", canonical(overlap), 10)
	run("chunk_31", canonical(pattern(31)), 10)
	run("chunk_32", canonical(pattern(32)), 10)
	run("one_frame_496", canonical(pattern(496)), 10)
	run("two_frames_497", canonical(pattern(497)), 10)

	wideOffset := word(32)
	wideOffset[0] = 1
	wideLength := word(0)
	wideLength[0] = 1
	run("wide_offset", raw(wideOffset, word(0)), 100)
	run("wide_length", raw(word(32), wideLength), 100)
	run("uint64_max_offset", raw(word(^uint64(0)), word(0)), 100)
	run("uint64_max_length", raw(word(32), word(^uint64(0))), 100)
	run("short_head", raw(make([]byte, 31)), 100)
	run("short_length_word", raw(word(32), make([]byte, 31)), 100)
	run("truncated_payload", raw(word(32), word(6), payload), 100)

	result := struct {
		Revision string   `json:"revision"`
		Cases    []vector `json:"cases"`
	}{"d67cbbe8e86d8703f29f2bdb26e106912ae78c01", cases}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(result); err != nil {
		panic(err)
	}
}
