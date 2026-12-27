# Generic execution key regressions

The tests run native Crypto3 setup, serialize the verifying key and preprocessed common data, then prove a reference execution and reload its proof and key in separate processes. The repository records each complete key’s Keccak-256 and SHA-256, constraint-system digest, fixed-values commitment and table dimensions as text. The tests generate keys and proofs under a temporary directory. [Reference fingerprints and capacities](fingerprints.json)

| Executor | Stack profiles | Authenticated call frames |
|---|---|---|
| BabyBear | Baseline and authenticated bytecode | Paris and pinned Nil, each with a STATICCALL and a zero-value CALL |
| BN254 Fr compact | Baseline | Same four protocol and opcode selections |
| BN254 Fr wide | Baseline | Same four protocol and opcode selections |

The stack witness executes `PUSH1 0x42 DUP1 SWAP1 STOP`. The sole public input is the RLC challenge. The authenticated BabyBear stack profile additionally checks the commitment to its private bytecode. The Paris frame witness returns one byte of child calldata. The pinned Nil child first copies that byte in memory with MCOPY and returns the copied byte. Its public column contains the RLC challenge, parent address, code length and Keccak, call PC, gas details, status, return size, input and copied bytes in the executor’s prescribed order. Paris and Nil instantiate their own opcode rules. Compact and wide BN254 select the same limb-based relation for this bounded frame through their public constructors. The test compares their complete frame keys and verifies the same proof through both frontends. [Paris STATICCALL oracle](../data/static_call/paris.json) · [Paris CALL oracle](../data/static_call/call-paris.json) · [Nil MCOPY child oracle](../data/static_call/mcopy-nil.json) · [Call statement](../../../include/nil/blueprint/zkevm_bbf/types/static_call_result.hpp)

Every limb-executor deployment that enables `call_frame_limits::prove_state_rollback` needs a verification key generated for the updated constraints and its own capacities. The `limb-sstore-rollback` profile pins one such configuration on BabyBear and BN254 Fr. In its reference transaction, the child and the root each write slot zero, then run out of gas on a cold write to slot one. The witness checks both exceptional transitions and the restoration of slot zero in each frame. Its public input is the RLC challenge. Both BN254 helpers instantiate the same limb executor for this named profile and verify the same serialized proof. [Rollback fixture and capacities](rollback_profile.hpp)

With Blueprint tests enabled in an existing build, run the complete cross-process regression from the Crypto3 Core root.

```sh
cmake --build "$BUILD" --target check_generic_execution_keys
```

To run one profile manually, generate a fresh key outside the source tree. Read its trusted identifier from the matching manifest entry and pass it independently to both processes.

```sh
helper="$BUILD/libs/blueprint/test/zkevm_bbf/blueprint_zkevm_bbf_babybear_keys_test_helper"
work=$(mktemp -d)
"$helper" setup call-paris "$work/key" 128 64
"$helper" prove-reference "$work/key" "$TRUSTED_KEY_KECCAK" 7 "$work/proof"
"$helper" verify "$work/key" "$TRUSTED_KEY_KECCAK" 7 "$work/proof"
```

Replace `babybear` in the target name with `bn254_compact` or `bn254_wide` for BN254. The last two setup arguments select execution and bytecode row capacities. The remaining capacities and options for each named profile appear in the manifest and in the test’s constructors. Both standard BN254 frontends and BabyBear enable BBF reproducible setup. [BabyBear test configurations](babybear_profiles.hpp) · [BN254 test configurations](bn254_profiles.hpp)

All profiles use binary Keccak-256 Merkle commitments, a Keccak transcript, fourfold FRI expansion, unit folds, 192 queries, zero grinding and at most ten quotient chunks. BabyBear uses FP8 challenges, and BN254 uses its scalar field. A full-system 128-bit soundness budget remains open. The key framing uses 64-bit big-endian Crypto3 common-data marshalling. Before decoding, the verifier authenticates the complete key against the independently supplied digest. Proof decoding uses the local circuit’s opening dimensions and canonical field encodings.

Other BabyBear deployment shapes can be reproduced with the typed setup options. They include EXP, runtime Keccak, constrained read/write, call frames and rollback, block and history, storage, root calldata and logs. A caller using another shape must keep its complete configuration and expected public data, then select that circuit’s allocator to obtain the public columns. The canonical key identifier is specific to those choices. [BabyBear setup and public-input allocation](../../../include/nil/blueprint/zkevm_bbf/babybear_execution_setup.hpp)
