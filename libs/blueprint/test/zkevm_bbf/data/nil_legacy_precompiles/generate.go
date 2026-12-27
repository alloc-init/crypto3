// Copy into nil/cmd/legacyprecompilevectors/main.go in Nil node revision
// d67cbbe8e86d8703f29f2bdb26e106912ae78c01, then run go run ./nil/cmd/legacyprecompilevectors.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math"
	"math/big"
	"os"

	"github.com/NilFoundation/nil/nil/internal/types"
	"github.com/NilFoundation/nil/nil/internal/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/bn256"
	"github.com/holiman/uint256"
)

// The legacy calls only request a snapshot and unwind it on failure. Any
// other state access would invoke the unimplemented embedded interface.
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

func main() {
	var cases []vector
	evm := vm.EVM{StateDB: &noAccountAccess{}}
	run := func(name string, id byte, input []byte, gas uint64) {
		addr := types.BytesToAddress([]byte{id})
		if _, ok := vm.PrecompiledContractsPrague[addr]; !ok {
			panic("not registered")
		}
		output, left, err := evm.Call(vm.AccountRef(types.Address{}), addr, input, gas, uint256.NewInt(0))
		cases = append(cases, vector{name, id, hex.EncodeToString(input), gas, gas - left, err == nil, hex.EncodeToString(output)})
	}
	word := func(value int64) []byte { return big.NewInt(value).FillBytes(make([]byte, 32)) }
	key, err := crypto.ToECDSA(word(1))
	if err != nil {
		panic(err)
	}
	digest := crypto.Keccak256([]byte("Nil pinned precompile replay"))
	sig, err := crypto.Sign(digest, key)
	if err != nil {
		panic(err)
	}
	signed := bytes.Join([][]byte{digest, word(int64(27 + sig[64])), sig[:64]}, nil)
	run("recover", 1, signed, 3100)
	signed[63] = 27 + (sig[64] ^ 1)
	new(big.Int).Sub(crypto.S256().Params().N, new(big.Int).SetBytes(sig[32:64])).FillBytes(signed[96:128])
	run("recover-high-s", 1, signed, 3000)
	run("recover-invalid-empty-result", 1, nil, 3001)
	run("recover-out-of-gas", 1, nil, 2999)
	message := bytes.Repeat([]byte{0x42}, 33)
	for _, op := range []struct {
		name string
		id   byte
		gas  uint64
	}{
		{"sha256", 2, 84}, {"ripemd160", 3, 840}, {"identity", 4, 21},
	} {
		run(op.name, op.id, message, op.gas)
		run(op.name+"-out-of-gas", op.id, message, op.gas-1)
	}
	modular := bytes.Join([][]byte{word(1), word(1), word(2), {3, 4, 1}}, nil)
	run("modexp-truncated-modulus", 5, modular, 200)
	run("modexp-out-of-gas", 5, modular, 199)
	run("modexp-empty", 5, nil, 200)
	modular[0] = 0x80 // Native Nil prices full widths, then decodes operands using the low 64 bits.
	run("modexp-saturated-max-gas", 5, modular, math.MaxUint64)
	run("modexp-saturated-short", 5, modular, math.MaxUint64-1)
	g1 := new(bn256.G1).ScalarBaseMult(big.NewInt(1)).Marshal()
	g2 := new(bn256.G2).ScalarBaseMult(big.NewInt(1)).Marshal()
	run("bn254-add", 6, bytes.Repeat(g1, 2), 150)
	run("bn254-add-invalid", 6, bytes.Repeat([]byte{255}, 64), 1000)
	run("bn254-mul", 7, append(bytes.Clone(g1), word(2)...), 6000)
	run("bn254-mul-zero", 7, g1, 6001)
	run("bn254-mul-out-of-gas", 7, g1, 5999)
	run("bn254-pairing-empty", 8, nil, 45000)
	run("bn254-pairing-false", 8, append(bytes.Clone(g1), g2...), 79000)
	run("bn254-pairing-invalid-length", 8, []byte{0}, 100000)
	blake := make([]byte, 213)
	blake[3], blake[68], blake[204], blake[212] = 17, 0xab, 3, 1
	run("blake2f-17-rounds", 9, blake, 17)
	run("blake2f-out-of-gas", 9, blake, 16)
	blake[212] = 2
	run("blake2f-invalid-flag", 9, blake, 200)
	run("blake2f-invalid-length", 9, nil, 200)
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
