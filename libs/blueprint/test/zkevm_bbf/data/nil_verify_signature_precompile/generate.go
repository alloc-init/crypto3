// Copy into nil/cmd/verifysignaturevectors/main.go in Nil node revision
// d67cbbe8e86d8703f29f2bdb26e106912ae78c01, then run go run ./nil/cmd/verifysignaturevectors.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"

	"github.com/NilFoundation/nil/nil/internal/types"
	"github.com/NilFoundation/nil/nil/internal/vm"
	"github.com/ethereum/go-ethereum/crypto"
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

func word(value *big.Int) []byte { return value.FillBytes(make([]byte, 32)) }
func small(value int64) []byte   { return word(big.NewInt(value)) }

func main() {
	addr := types.BytesToAddress([]byte{0xfe})
	if _, ok := vm.PrecompiledContractsPrague[addr]; !ok {
		panic("missing verifySignature precompile")
	}
	evm := vm.EVM{StateDB: &noAccountAccess{}}
	var cases []vector
	run := func(name string, input []byte, gas uint64) {
		output, left, err := evm.Call(vm.AccountRef(types.Address{}), addr, input, gas, uint256.NewInt(0))
		cases = append(cases, vector{name, 0xfe, hex.EncodeToString(input), gas, gas - left, err == nil, hex.EncodeToString(output)})
	}
	pack := func(key, digest, signature []byte) []byte {
		input, err := vm.VerifySignatureArgs().Pack(key, new(big.Int).SetBytes(digest), signature)
		if err != nil {
			panic(err)
		}
		return input
	}
	curve := crypto.S256()
	n := curve.Params().N
	digest := crypto.Keccak256([]byte("Nil pinned verifySignature input"))
	var key, compressed, signature []byte
	// Choose one key of each y parity so both hybrid and compressed tags occur.
	seenParity := [2]bool{}
	for i := int64(1); !seenParity[0] || !seenParity[1]; i++ {
		private, err := crypto.ToECDSA(small(i))
		if err != nil {
			panic(err)
		}
		parity := private.Y.Bit(0)
		if seenParity[parity] {
			continue
		}
		seenParity[parity] = true
		name := []string{"even", "odd"}[parity]
		sig, err := crypto.Sign(digest, private)
		if err != nil {
			panic(err)
		}
		pub := crypto.FromECDSAPub(&private.PublicKey)
		short := crypto.CompressPubkey(&private.PublicKey)
		hybrid := bytes.Clone(pub)
		hybrid[0] = 6 + byte(parity)
		run("uncompressed_"+name, pack(pub, digest, sig), 6000)
		run("compressed_"+name, pack(short, digest, sig), 5000)
		run("hybrid_"+name, pack(hybrid, digest, sig), 5010)
		hybrid[0] ^= 1
		run("wrong_hybrid_parity_"+name, pack(hybrid, digest, sig), 5000)
		if parity == 0 {
			key, compressed, signature = pub, short, sig
		}
	}
	testSig := func(name string, sig []byte) { run(name, pack(key, digest, sig), 6000) }
	ignoredV := bytes.Clone(signature)
	ignoredV[64] = 255
	testSig("ignored_recovery_id", ignoredV)
	testSig("missing_recovery_byte", signature[:64])
	testSig("extra_signature_byte", append(bytes.Clone(signature), 0))
	testSig("empty_signature", nil)
	highS := bytes.Clone(signature)
	new(big.Int).Sub(n, new(big.Int).SetBytes(signature[32:64])).FillBytes(highS[32:64])
	testSig("high_s", highS)
	for _, v := range []struct {
		name  string
		pos   int
		value []byte
	}{{"zero_r", 0, small(0)}, {"zero_s", 32, small(0)}, {"r_at_order", 0, word(n)}, {"s_at_order", 32, word(n)}} {
		sig := bytes.Clone(signature)
		copy(sig[v.pos:], v.value)
		testSig(v.name, sig)
	}
	run("wrong_digest", pack(key, small(42), signature), 6000)
	run("raw_xy", pack(key[1:], digest, signature), 6000)
	run("invalid_key_tag", pack(append([]byte{5}, key[1:]...), digest, signature), 6000)
	run("compressed_x_at_modulus", pack(append([]byte{2}, word(curve.Params().P)...), digest, signature), 6000)
	run("compressed_x_without_root", pack(append([]byte{3}, small(0)...), digest, signature), 6000)
	offCurve := bytes.Clone(key)
	offCurve[64] ^= 1
	run("off_curve", pack(offCurve, digest, signature), 6000)
	wideY := bytes.Clone(key)
	copy(wideY[33:], word(curve.Params().P))
	run("y_at_modulus", pack(wideY, digest, signature), 6000)
	run("wrong_compressed_parity", pack(append([]byte{compressed[0] ^ 1}, compressed[1:]...), digest, signature), 6000)
	infinitySig := bytes.Join([][]byte{small(1), small(1), {0}}, nil)
	run("infinite_verification_point", pack(key, word(new(big.Int).Sub(n, big.NewInt(1))), infinitySig), 6000)

	// With r=G.x and z=n, Q=(s/r)*G verifies at the maximum allowed s.
	maxLowS := new(big.Int).Rsh(new(big.Int).Set(n), 1)
	genX := curve.Params().Gx
	factor := new(big.Int).Mul(maxLowS, new(big.Int).ModInverse(genX, n))
	x, y := curve.ScalarBaseMult(word(factor.Mod(factor, n)))
	maxSig := bytes.Join([][]byte{word(genX), word(maxLowS), {0}}, nil)
	fullKey := bytes.Join([][]byte{{4}, word(x), word(y)}, nil)
	run("maximum_low_s_digest_at_order", pack(fullKey, word(n), maxSig), 5000)

	// A prescribed verification point whose affine x is n+r exercises the
	// reduction modulo the scalar order. With s=1 and z=0 take Q = R/r.
	for r := int64(1); ; r++ {
		x := new(big.Int).Add(n, big.NewInt(r))
		point, err := crypto.DecompressPubkey(append([]byte{2}, word(x)...))
		if err != nil {
			continue
		}
		point.X, point.Y = curve.ScalarMult(point.X, point.Y, word(new(big.Int).ModInverse(big.NewInt(r), n)))
		sig := bytes.Join([][]byte{small(r), small(1), {0}}, nil)
		run("verification_x_above_order", pack(crypto.CompressPubkey(point), small(0), sig), 5000)
		break
	}
	run("out_of_gas", pack(key, digest, signature), 4999)
	run("zero_gas", nil, 0)
	run("malformed_abi", nil, 5000)
	run("short_head", make([]byte, 95), 6000)
	actual := pack(compressed, digest, signature)
	run("with_selector", append([]byte{0x12, 0x34, 0x56, 0x78}, actual...), 6000)
	wide := bytes.Clone(actual)
	wide[0] = 1
	run("wide_key_offset", wide, 6000)
	wide = bytes.Clone(actual)
	wide[64] = 1
	run("wide_signature_offset", wide, 6000)
	wide = bytes.Clone(actual)
	wide[96] = 1
	run("wide_key_length", wide, 6000)
	wide = bytes.Clone(actual)
	wide[192] = 1
	run("wide_signature_length", wide, 6000)
	run("truncated_signature", actual[:192+32+64], 6000)
	// Unaligned tails in reverse order, without ABI padding.
	run("reordered_unaligned_tails", bytes.Join([][]byte{
		small(194), digest, small(97), {0xee}, small(65), signature, small(33), compressed,
	}, nil), 6000)
	run("trailing_bytes", append(actual, 0x12, 0x34), 6000)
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
