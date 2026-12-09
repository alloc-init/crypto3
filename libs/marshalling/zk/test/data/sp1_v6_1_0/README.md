# SP1 v6.1.0 Groth16 fixture

The 492-byte wrapper verification key comes from `crates/verifier/vk-artifacts/groth16_vk.bin` in the official SP1 v6.1.0 release, commit `d454975ac7c1126097e36eceda9bce2cb9899da4`. The SDK uses the first four bytes of its SHA-256 digest, `4388a21c`, as its selector. [Release key](https://github.com/succinctlabs/sp1/blob/d454975ac7c1126097e36eceda9bce2cb9899da4/crates/verifier/vk-artifacts/groth16_vk.bin)

Arcora Labs published the other three files in `contracts/integration/fixtures/clock-pkg3-verified` at commit `aad71fd26716dd75647578cbf5fc05040f5bb79e`. Its producer record identifies an SP1 v6.1.0 GPU proving run at producer revision `6fb38a5`. The program key is the guest program's 32-byte verification-key digest. The public-values file contains the exact bytes the program committed. The five decimal scalar values in the C++ test come from the published SDK record. [Producer record and fixture](https://github.com/Arcora-labs/arcora-perp/tree/aad71fd26716dd75647578cbf5fc05040f5bb79e/contracts/integration/fixtures/clock-pkg3-verified) · [SDK record](https://github.com/Arcora-labs/arcora-perp/blob/aad71fd26716dd75647578cbf5fc05040f5bb79e/contracts/integration/fixtures/clock-pkg3-verified/proof.sdk.json)

| File | Bytes | SHA-256 |
|---|---:|---|
| `groth16_vk.bin` | 492 | `4388a21c687fdd5f218d7e3d13190cac4c5355818d3605fd5fb811df468ee696` |
| `proof.bin` | 356 | `28d6804949242eac9a44e0d90542674a4e3325c15fbac30f258215505e6084db` |
| `program-vkey.bin` | 32 | `2386b07f7dda5d7bd4ba338c97600c909d59265aa5d49b78c72a7bbd84484b4e` |
| `public-values.bin` | 32 | `c1a0fba57e708158aad9667fa00b3dc979322310e3925b9140eb1be05d27d454` |

For verification with the tagged Rust crate, pass the envelope, the public-values bytes, the program key as a `0x`-prefixed hex string, and the wrapper key to `sp1_verifier::Groth16Verifier::verify`. The 256 bytes starting at offset 100 are also accepted by `verify_gnark_proof` with the five SDK inputs. [Tagged verifier](https://github.com/succinctlabs/sp1/blob/d454975ac7c1126097e36eceda9bce2cb9899da4/crates/verifier/src/groth16/mod.rs)

## Crypto3 round trip

Crypto3 compiled the key and five public inputs, lifted the published proof, decoded the witness and wrote a 356-byte envelope with the same SHA-256 digest as `proof.bin`. The verifier built from the SP1 tag accepted both envelopes and rejected changed public-values bytes with each.

## Emitted verifier dimensions

The C++ test counts coefficients after expanding and normalizing every row for this SP1 statement. The same counts were obtained for the two native proofs of `s² = 9` generated with Crypto3 revision `b26518d485e957d00b23e28eb7bbd9efe2b21da0` under the finite-point policy. Each stage contributes the following witness bits and rows.

| Stage | New witness bits | Rows | Most products in one row | Nonzero coefficients |
|---|---:|---:|---:|---:|
| Proof points | 26,729 | 290 | 4 | 87,457 |
| Miller lines | 170,861 | 708 | 1,778 | 216,196,773 |
| Folded Miller loop | 404,316 | 1,687 | 2,032 | 1,924,010,415 |
| Pairing target | 3,501 | 21 | 1,524 | 23,447,772 |
| Padding | 0 | 0 | 0 | 0 |
| **Total** | **605,407** | **2,706** | **2,032** | **2,163,742,417** |

The folded loop allocates 368,808 bits for its shared root and 241 operation outputs, 29,870 bits for modular quotients and 5,638 bits for carries. The pairing-target stage reuses the root and the final loop result.

Task 2 consumes the batches in stage order over the BN254 scalar field. Each row represents `sum_f a_f(w) * b_f(w) = w[0] * c(w)`. The witness has 605,408 Boolean entries including `w[0] = 1`. Slots 1 through 2,032 hold eight 254-bit words, least significant bit first within each word, in the order `A.x, A.y, B.x.imag, B.x.real, B.y.imag, B.y.real, C.x, C.y`. For this statement, the 2,706 logical rows already form a multiple of 11.

Applying Table 4 in *Praxis: Practical Witness Encryption for NP* with `F_max = 2,047` and coset size 2,048 gives 6,147,297 evaluation points, a radix-two domain of 2²³ and a **modeled ciphertext of 12.17 GiB**. The 12.15 GiB design estimate used 714 fewer witness bits and 11 more padded rows. The paper reports 391,693 unknowns, 1,692 logical rows in §6.1, 1,694 padded rows in Table 4 and 7.88 GiB. Task 2 will measure the serialized ciphertext.

The native verifier also supports proofs with identity points and statements with neutral pairing terms. The table gives the emitted dimensions and the same Table 4 estimate for each additional layout exercised by the native test. Here `δ` is the public G2 key point, `O` is the group identity and `T = e(α,β) · e(IC(x),γ)` is the public pairing target. The first row uses the native prover's key. The last three use synthetic keys to exercise the neutral terms.

| Proof-point policy | Public terms | Unknowns | Logical rows | Padded rows | Most products in one row | Modeled GiB |
|---|---|---:|---:|---:|---:|---:|
| Allow identity | δ ≠ O, T ≠ 1 | 690,623 | 3,030 | 3,036 | 2,032 | 13.88 |
| Allow identity | δ = O, T = 1 | 687,845 | 3,021 | 3,025 | 1,779 | 13.82 |
| Finite only | δ ≠ O, T = 1 | 603,737 | 2,699 | 2,706 | 2,032 | 12.13 |
| Finite only | δ = O, T ≠ 1 | 604,299 | 2,704 | 2,706 | 1,778 | 12.15 |
