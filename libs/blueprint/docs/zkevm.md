# EVM++ execution, Ethereum L1 and Nil block proofs

**Ethereum coverage is limited to the Paris fork.** The mainnet verifier checks blocks from the Merge up to the Shanghai activation timestamp. It requires an authenticated parent and child hash. It cannot verify current mainnet blocks, arbitrary nested calls or every state transition. The ordered public-code path replays execution and trie updates in native code and proves settlement. The two archived approval examples also have a separate proof path for private execution and trie updates.

Blueprint has BabyBear and BN254 Fr execution circuits. Both can prove a bounded, authenticated CALL or STATICCALL. The Ethereum Paris verifier can combine a BabyBear-FP8 header and body proof with BN254 Fr settlement proofs. Nil block bodies and state paths use BN254 Fr and follow Go node revision `d67cbbe`. Bytecode IDs are local to an execution witness. A full block proof also needs to bind the code hash of each executed account, the execution inputs and outcomes, and the complete state transition to the claimed block.

| Target | Verified scope | Required for completion |
| --- | --- | --- |
| Ethereum Paris | Ordered transactions and receipts, plain transfers, native Crypto3 execution of the nine direct Paris precompiles with proved gas and value settlement, top-level contract creation and calls with authenticated storage, gas refunds and logs, and two historical single-frame contract approvals | Full opcode coverage, nested calls, general cross-account state changes and circuit proofs for general execution |
| Nil at `d67cbbe` | Regular-shard forwarding and native refunds to existing and newly created recipients, ordered body commitments and selected account/storage trie changes. The Poseidon precompile has a standalone proof and the native verifier also checks the signature precompile | Ordinary VM transactions, account authorization, deployments, remaining chain-specific precompiles and complete state updates |
| Aggregation | A block-bound FP8 body and BN254 settlement bundle, shared dFRI for ordered Paris settlements, and recursive circuits for the transcript, binary Keccak openings and BN254 FRI folds | A complete recursive verifier for the required execution, state and body proofs and a 128-bit end-to-end soundness bound |

Both targets preserve their consensus encodings and gas schedules. Capacity limits determine which statements a particular prover can serve. The Paris header verifier accepts the historical Merge boundary using mainnet’s terminal proof-of-work checkpoint, then applies the Paris fields to its child. A fixture reproduces the header hashes of blocks 15,537,393 and 15,537,394 from two independent public RPC providers. [Merge headers](../test/zkevm_bbf/data/ethereum_l1_transfer/merge_headers.json) · [Ethereum fork history](https://ethereum.org/ethereum-forks/)

For Paris `BLOCKHASH`, start from the externally authenticated execution header and supply additional ancestor headers nearest first. The current header authenticates its parent hash. Each additional RLP header authenticates the next older hash by Keccak and block number, including PoW ancestors across the Merge boundary. The query accepts a full 256-bit height, returns zero outside the preceding 256 blocks and requires a complete hash chain for an in-range result. [History verifier](../include/nil/blueprint/zkevm_bbf/loaders/ethereum_paris_block_history.hpp)

For a BabyBear execution proof, select `execution_block_options{context_mode, distinct_heights.size()}` and provide constrained RW capacity. The verifier derives the height/hash pairs with `history.records(distinct_heights)` and appends them to the public column with `append_execution_block_hash_records`. A row contains the 16 big-endian uint16 limbs of the requested height followed by the 16 limbs of its hash. The query heights are public. Multiple reads can use the same row. The opcode checks the stack read and replacement, 20 gas and the lookup against these records. Select `block_context_mode::public_input` to bind NUMBER and TIMESTAMP from the same header. [BLOCKHASH opcode](../include/nil/blueprint/zkevm_bbf/small_field/opcodes/block_hash.hpp) · [Public record encoding](../include/nil/blueprint/zkevm_bbf/types/execution_block_hashes.hpp) · [Execution test](../test/zkevm_bbf/opcodes/block_hash.cpp)

## Shared Merkle Patricia tries

Blueprint defines the [Nil and Ethereum policies](../include/nil/blueprint/zkevm_bbf/types/mpt_policies.hpp) for the [generic trie algorithms in Containers](../../containers/README.md#merkle-patricia-tries). The policies select the key encoding, node codec, hash and root rules. The [Ethereum RLP codec](../include/nil/blueprint/zkevm_bbf/types/ethereum_rlp.hpp) handles hex-prefix paths. The [Nil node codec](../include/nil/blueprint/zkevm_bbf/types/nil_nodes.hpp) shares SSZ framing and short-root padding between native and circuit code.

```cpp
#include <nil/blueprint/zkevm_bbf/types/mpt_policies.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/crypto3/hash/poseidon.hpp>

namespace bbf = nil::blueprint::bbf;
namespace mpt = bbf::mpt;
using NilHash = nil::crypto3::hashes::poseidon<bbf::nil_byte_policy>;
using NilTrie = mpt::nil_authenticated_trie<NilHash>;
using EthereumTrie = mpt::ethereum_authenticated_trie;

auto transaction_root(std::span<const mpt::bytes> transactions) {
    return mpt::ordered_trie_root<EthereumTrie::policy_type>(transactions);
}
```

Both native policies accept a Crypto3 hash with a 32-byte digest. `ethereum_state_trie_policy<Hash, Observer&>` can record computed digests and encoded nodes for circuit inputs. Indexing the witness uses the same hash without recording unreachable nodes. Use `trie.with_root(storage_root)` to read a storage trie from the same witness store.

The [ordered builder](../../containers/include/nil/crypto3/container/mpt/ordered_trie.hpp) sorts index keys, compresses shared nibble prefixes and visits children in nibble order. It retains each record's original index. Nil uses the same walk to size and assign the circuit. For child blocks, `mpt::nil_child_blocks_root<NilTrie::policy_type>(children)` uses one-based, big-endian shard IDs as keys. Ethereum uses the builder to construct the body roots and the Keccak circuit's public input wiring.

| Policy | Nil | Ethereum |
| --- | --- | --- |
| Transaction and receipt keys | Eight-byte little-endian index | RLP of the index |
| Account and slot keys | Left-padded address or raw 32-byte slot | Keccak-256 of the address or slot |
| Node encoding | Tagged SSZ | RLP with hex-prefix paths |
| Commitment | [Poseidon1 over BN254 Fr with the Nil byte policy](#nil-byte-policy) | Keccak-256 |
| Empty root | 32 zero bytes | Keccak-256 of `0x80` |
| Short ordered root | Left-pad the inline node to 32 bytes | Hash the complete RLP |

The [sparse state trie](../../containers/include/nil/crypto3/container/mpt/authenticated_trie.hpp) shares lookup, proof traversal, insertion, replacement and deletion. The Nil and Ethereum policies supply the key, node and commitment rules. The proof circuits retain their protocol-specific constraints. The native trie accepts already encoded values. An empty byte string deletes a key. Nil's 32-byte stored zero remains a present value. Ethereum execution deletes a slot when its value becomes zero.

`prove(key)` returns the visited nodes in root-to-terminal order, including inline children. An empty trie, an empty child or a divergent path establishes absence. An unresolved hash raises an error. Deleting a key can require an extra sibling node so the trie can collapse the branch and reconstruct the parent path.

Fresh test builds include the [generic trie tests](../../containers/test/mpt/mpt_policies.cpp), [Nil and Ethereum policy tests](../test/zkevm_bbf/mpt_policies.cpp), circuit checks and proof tests. The checked-in reference roots use Nil's Go node and Ethereum's py-trie. The C++ tests run offline without either implementation installed. The [Ethereum path tests](../test/zkevm_bbf/mpt.cpp) also authenticate 1,065 queries from the block 22,140,742 fixture. Six queries reach neighboring leaves. The native trie reports absence for those queries and the membership circuit rejects each one.

To build and run this group, then rerun it with CTest, use

```sh
cmake -S . -B build
cmake --build build --target check_zkevm_mpt --parallel 4
ctest --test-dir build -L '^crypto3-(blueprint|containers)-mpt$' --no-tests=error --output-on-failure
```

### Nil byte policy

The [Nil byte policy](../include/nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp) defines the byte
encoding for Nil's trie, block hashes and Poseidon precompile. The native hash and the
[BBF Poseidon component](../include/nil/blueprint/bbf/components/hashes/poseidon/plonk/poseidon.hpp)
use the same policy and width-17 Poseidon1 permutation over BN254 Fr.

```cpp
#include <nil/blueprint/zkevm_bbf/types/mpt_policies.hpp>
#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>
#include <nil/crypto3/hash/algorithm/hash.hpp>
#include <nil/crypto3/hash/poseidon.hpp>

using BytePolicy = nil::blueprint::bbf::nil_byte_policy;
using Hash = nil::crypto3::hashes::poseidon<BytePolicy>;
using TriePolicy = nil::blueprint::bbf::mpt::nil_state_trie_policy<Hash>;
const Hash::digest_type digest = nil::crypto3::hash<Hash>(bytes);
```

Pass `BytePolicy` to `bbf::components::poseidon<Field, stage, BytePolicy>` in a circuit.
The standalone circuit checks the public payload bytes and binds the claimed digest.
Embedded callers supply range-checked bytes or constants and receive the canonical digest.

The policy packs each 31-byte chunk as a big-endian field element and pads the final chunk on the right
with zeroes. The first frame contains a zero capacity word and 16 input words. Subsequent frames start
with a zero capacity word and the previous digest, leaving room for 15 new words. Unused lanes are zero.
The first output word becomes the 32-byte big-endian digest. Empty input yields 32 zero bytes.

The accumulator retains partial chunks across updates. Extracting a digest for a message that ends partway
through a byte throws `std::invalid_argument`. A full frame at the end of the message produces
the final digest without an extra permutation. This matches `HashBytesX(msg, 16)` from `go-iden3-crypto`
v0.0.16 for nonempty input. The encoding leaves the original message length implicit, so callers that
need to distinguish trailing zeroes must authenticate the length separately.

## Run the Ethereum L1 proof suite offline

A fresh test build enables zkEVM by default. For older build directories, the explicit flags below replace cached settings. The `check_ethereum_l1` target builds the native binaries and runs the Ethereum and recursion tests offline. It requires CMake 3.22 or newer, a C++23 compiler, Boost and Python 3.9 or newer. The additional independent trie regression runs when the selected Python interpreter has `rlp`, `trie` and `eth_hash` with a Keccak backend. CMake reports missing optional dependencies during configuration.

```sh
cmake -S . -B build -DBUILD_TESTS=ON -DBLUEPRINT_BUILD_OPTIONAL_TESTS=ON -DCMAKE_BUILD_TYPE=Release -DPython3_EXECUTABLE="$(command -v python3)"
cmake --build build --target check_ethereum_l1 --parallel 4
```

To rerun the same tests in an already-built tree, invoke CTest directly.

```sh
ctest --test-dir build -R '^blueprint_zkevm_bbf_(ethereum_l1_|ethereum_paris_|recursion_)' --parallel 6 --no-tests=error --output-on-failure
```

CTest generates and verifies fresh proofs for the three archived mainnet blocks, the synthetic three-account state transition, the six-call storage fixture and the three-transaction account read fixture. The component tests also prove the fixed execution circuit, exercise Keccak padding at the rate boundary, and verify two different message layouts with the same Keccak verification key. Inputs come from checked-in fixtures and test vectors. The body, state and recursion proof tests also check rejection of altered public inputs.

## Reusable native verifier for Ethereum L1 storage writes

The same native Blueprint interpreter checks two Ethereum mainnet Paris blocks. Each contains one type-2 ERC-20 approval that changes an allowance from zero to `2²⁵⁶ − 1`. The two contracts have different runtime bytecode, instruction paths and storage tries.

| Block | Runtime bytes | Executed instructions | Receipt gas | Storage insertion | Files |
|---|---:|---:|---:|---|---|
| 15,761,305 | 2,183 | 208 | 46,568 | Split a leaf belonging to another key | [Prover witness](../test/zkevm_bbf/data/ethereum_l1_storage/mainnet.json) · [Public statement](../test/zkevm_bbf/data/ethereum_l1_storage/statement.json) |
| 15,762,523 | 6,531 | 211 | 46,581 | Insert under an empty branch child | [Prover witness](../test/zkevm_bbf/data/ethereum_l1_storage/15762523/mainnet.json) · [Public statement](../test/zkevm_bbf/data/ethereum_l1_storage/15762523/statement.json) |

Supply the expected statement and proof bundle to the verifier. The statement binds the parent and child block hashes, both state roots, contract, slot and old and new storage values. The proof bundle carries the public headers, signed transaction, receipt, runtime bytecode, node digests, branch geometry and three account summaries. The verifier hashes and checks the public block data, recovers the signer and disassembles the whole contract into an instruction table. The program counter, stack, memory and sequence of executed instructions are private circuit assignments. Unopened trie children are also prover inputs. [Public block checks](../include/nil/blueprint/zkevm_bbf/loaders/ethereum_l1_transfer.hpp) · [Disassembler and public tables](../test/zkevm_bbf/ethereum_l1_storage_vm/reusable_catalogue.py)

The execution circuit fetches each instruction from that table at its private program counter. Its gates constrain stack and memory transitions, branches, gas, the two mapping hashes, the single storage write and the receipt log. A native Keccak proof checks both 64-byte mapping preimages and the digest values that the interpreter reads. A second fixed arithmetic circuit checks nonce, affordability and fee settlement against the authenticated account balances. Fixed-capacity native Keccak circuits hash the old and new RLP trie nodes, sharing private bytes for unchanged children. The verifier links the resulting digests up to the two state roots. [Interpreter](../test/zkevm_bbf/ethereum_l1_storage_vm/reusable_execution.py) · [Settlement](../test/zkevm_bbf/ethereum_l1_storage_vm/paris_settlement.py) · [Trie constraints](../test/zkevm_bbf/ethereum_l1_storage_vm/native_state.py)

The supported class is a successful, single-frame Paris approval with an empty access list, two mapping hashes, one cold zero-to-nonzero write and one `LOG3`. The mainnet block height and timestamp delimit the Paris fork. The interpreter has 256 instruction rows, 24 stack entries, eight aligned memory words and an 8,192-entry public lookup table. The verifier rejects executions outside the implemented instruction and operand ranges. Keccak uses three circuit sizes for pairs of trie messages of up to one, two or four rate blocks each. Both block statements use this same circuit family. [Ethereum fork history](https://ethereum.org/ethereum-forks/) · [Shanghai activation](https://eips.ethereum.org/EIPS/eip-6953)

The Placeholder execution verification key is identical for the two proofs. Its constraint-system and parameter hash is `e225bd5044e5497a288a9f740693b2a3abcdd76b9710bd221df994721a3785a1`, and its fixed-column commitment is `e054a9d22cc8306b31bc93fbbe8ab1bf84181fb34daf64c7b703509419309385`. The native verifier prints both values.

The two-block CTest runs the native prover on each archived witness and writes fresh proof bundles to temporary files. It then invokes the same verifier for each block, supplying only the newly generated bundle and its public statement. The test checks that both runs use the same execution key and three Keccak keys. It also checks that the verifier rejects a swapped block statement, a transplanted execution proof and an altered allowance. [Two-block regression](../test/zkevm_bbf/ethereum_l1_reusable_block.py)

Run the test offline from the Crypto3 repository root with a C++23 compiler and Python 3.9 or newer.

```sh
cmake -S . -B build -DBUILD_TESTS=ON -DBLUEPRINT_BUILD_OPTIONAL_TESTS=ON
cmake --build build --target blueprint_ethereum_l1_reusable_execution blueprint_ethereum_l1_execution_path blueprint_ethereum_l1_native_keccak blueprint_ethereum_l1_public_data
ctest --test-dir build -R '^blueprint_zkevm_bbf_ethereum_l1_reusable_blocks$' --no-tests=error --output-on-failure
```

To keep both proofs, generate them in the build directory from the same offline fixtures. For each block, a separate verifier process takes the public statement and generated bundle.

```sh
tests=libs/blueprint/test/zkevm_bbf
tool="$tests/ethereum_l1_storage_vm/native_block.py"
fixtures="$tests/data/ethereum_l1_storage"
prove_and_verify() {
    python3 "$tool" prove "$1/statement.json" "$2" --witness "$1/mainnet.json" --bin-dir build/libs/blueprint/test/zkevm_bbf --jobs 3 &&
        python3 "$tool" verify "$1/statement.json" "$2" --bin-dir build/libs/blueprint/test/zkevm_bbf --jobs 3
}
prove_and_verify "$fixtures" build/15761305.proof
prove_and_verify "$fixtures/15762523" build/15762523.proof
```

## One Ethereum L1 contract call with a storage write

Ethereum mainnet block **15,761,305** contains one type-2 transaction to `0x2b64b33e20e9000592bcd9a9e43fd86aeaba25fe`. The caller approved spender `0x7a250d5630b4cf539739df2c5dacb4c659f2488d` for `2²⁵⁶ − 1`. The allowance was previously zero. The Paris EVM executed 208 instructions, emitted one `Approval` log and used 46,568 of the 70,167 gas authorized. The captured block can be replayed offline with py-evm using the parent account and storage proofs and contract bytecode. [Mainnet block](https://etherscan.io/block/15761305) · [Block and trie witness](../test/zkevm_bbf/data/ethereum_l1_storage/mainnet.json) · [Reference replay](../test/zkevm_bbf/data/ethereum_l1_storage/mainnet.py)

| Block data | Hex value |
| --- | --- |
| Parent state root | `62795830214139f83d4b67de2165789fc1763bf33b7b7444cf33ab1a1fa6b2df` |
| Final state root | `695f9c990f3ade3252ae0bbddaa525212eb4de25c05469856ce2951dc2656faf` |
| Storage slot written | `01bd6e1e4cb33c9705d92a176400cacc7d077043a794c5f86552dd52d8d480a5` |

### Fixed-path block proof and standalone settlement proof

The fixed-path test generates a native Blueprint proof from the archived witness. A separate verifier process receives only the generated proof and the public statement. The statement encodes 244 bytes covering the parent and child block hashes, both state roots, the contract address, the storage slot and its two values. The verifier uses its public Paris block profile and fixed execution circuit to check the signed transaction, header, receipt and trie roots. [Public statement](../test/zkevm_bbf/data/ethereum_l1_storage/statement.json) · [Block profile](../test/zkevm_bbf/ethereum_l1_storage_vm/paris_15761305.json) · [Execution circuit](../test/zkevm_bbf/ethereum_l1_storage_vm/paris_15761305.circuit.gz)

The proof has 29 components. A BN254 Blueprint circuit constrains the 208 reached instructions, the two mapping-hash inputs, the storage write, the receipt log, gas usage, nonce increment and fee settlement. Two native BabyBear Keccak proofs bind the mapping hashes to EVM memory and the runtime bytecode to the recipient account. Another 26 native Keccak proofs check the state transition. Each branch hashes its old and new RLP encodings using shared private bytes for the untouched children. At the point of insertion, the circuit checks the old leaf belongs to a different key and preserves that key and its value in the new branch. The verifier links the node digests through the contract's storage root and the three touched accounts to both block state roots. [Execution constraints](../test/zkevm_bbf/ethereum_l1_storage_vm/native_execution.py) · [State constraints](../test/zkevm_bbf/ethereum_l1_storage_vm/native_state.py) · [Native Keccak circuit](../include/nil/blueprint/zkevm_bbf/small_field/circuits/ethereum_l1_native_keccak.hpp)

The circuit is specialized to this block's signed transaction, runtime bytecode and execution path. The verifier checks each component separately. The bundle exposes intermediate node hashes, branch occupancy and the three accounts' before-and-after nonces and balances. Unopened sibling references and the retained leaf's private bytes are prover inputs. [Block verifier](../test/zkevm_bbf/ethereum_l1_storage_vm/native_block.py) · [Isolated verification regression](../test/zkevm_bbf/ethereum_l1_native_block.py)

The standalone settlement test generates a native proof of the sender nonce and fee settlement for the 46,568 gas recorded in the receipt. Its verifier runs in a separate process and reconstructs the circuit inputs from the archived block and account paths using the expected parent and child hashes. [Settlement inputs](../include/nil/blueprint/zkevm_bbf/loaders/ethereum_l1_block.hpp) · [Settlement circuit](../include/nil/blueprint/zkevm_bbf/big_field/circuits/ethereum_l1_transfer.hpp)

Run both tests offline from the Crypto3 repository root with a C++23 compiler and Python 3.9 or newer. Selecting the settlement verifier also runs its proof-generation fixture.

```sh
cmake -S . -B build -DBUILD_TESTS=ON -DBLUEPRINT_BUILD_OPTIONAL_TESTS=ON
cmake --build build --target blueprint_ethereum_l1_block blueprint_ethereum_l1_execution_path blueprint_ethereum_l1_native_keccak blueprint_ethereum_l1_public_data
ctest --test-dir build -R '^blueprint_zkevm_bbf_ethereum_l1_(fixed_path|call_settlement)$' --no-tests=error --output-on-failure
```

To keep a fixed-path proof, choose an output path in the build directory. The `check-template` command reproduces the fixed gates from the public bytecode and block data.

```sh
tests=libs/blueprint/test/zkevm_bbf
fixture="$tests/data/ethereum_l1_storage"
tool="$tests/ethereum_l1_storage_vm/native_block.py"
proof=build/15761305.fixed-path.proof
python3 "$tool" prove "$fixture/statement.json" "$proof" --fixed-path --witness "$fixture/mainnet.json" --bin-dir build/libs/blueprint/test/zkevm_bbf --jobs 3
python3 "$tool" verify "$fixture/statement.json" "$proof" --bin-dir build/libs/blueprint/test/zkevm_bbf --jobs 3
python3 "$tests/ethereum_l1_storage_vm/native_execution.py" check-template --bin-dir build/libs/blueprint/test/zkevm_bbf
```

## Ordered Ethereum Paris transfers and contract execution

`blueprint_ethereum_l1_block prove-transfers` accepts an empty Paris block or an ordered block containing ETH transfers to empty-code accounts, direct calls to all nine Paris precompiles and supported top-level contract creations. Adding the public runtime preimages enables ordinary calls to contracts using the supported instructions. A precompile takes precedence over bytecode stored at its address. The verifier derives intrinsic gas from each signed legacy, EIP-2930 or EIP-1559 envelope. It charges 21,000 gas per transfer, 4 per zero calldata byte, 16 per nonzero byte, 2,400 per listed address and 1,900 per listed storage key. Repeated entries incur their full charge. It checks the block gas pool, each cumulative receipt, the combined logs Bloom and both ordered body roots against the authenticated Paris header. One BN254 Placeholder proof checks each transaction’s nonce, affordability, balance changes and fee settlement using its public gas consumption. The verifier applies these changes to the authenticated parent trie in transaction order, including self-transfers and creation of empty-code accounts. An empty block requires equal state roots.

For a signed creation, the native verifier derives the destination from the last 20 bytes of Keccak over RLP `[sender, nonce]` and charges 53,000 intrinsic gas plus the signed data and access-list costs. The original settlement profile accepts empty initcode, a leading STOP, or the literal constructor `3d60NN8060OO3d3981f3` followed by arbitrary bytes. This constructor copies `NN` bytes of its own code starting at offset `OO` and pads reads past the end with zeros. On success, the verifier preserves the destination balance, adds the endowment, sets nonce one and commits the Keccak hash of the returned runtime. A nonce or code collision, insufficient execution or deposit gas, or runtime starting with `0xef` consumes the full allowance and reverts the destination change. A non-colliding creation target with an existing storage trie lies outside this profile. These checks apply to both the ordinary and dFRI settlement commands. [Creation evaluator](../include/nil/blueprint/zkevm_bbf/loaders/ethereum_paris_create.hpp) · [Independent Paris creation block](../test/zkevm_bbf/data/ethereum_l1_transfer/contract_creations.json)

For an ordinary contract call, include a `codes` array of up to 256 distinct hex-encoded runtime preimages in the public block JSON. The verifier looks up each runtime by the Keccak hash in the authenticated account. Code deployed earlier in the block is also available to later transactions. The native evaluator handles stack arithmetic, transaction and block context, calldata reads, jumps, memory, code and calldata copies, KECCAK256, SLOAD, SSTORE, LOG0 through LOG4, and terminal instructions. Constructors use the same evaluator with empty calldata. It charges code-deposit gas and enforces the Paris limits on returned runtime code. The prover capacities are 24,576 runtime bytes, 128 KiB of initcode, 65,536 executed instructions per call and 4 MiB per call shared by materialized copy, hash and log data. Execution stops with an error if it reaches CALL, CALLCODE, DELEGATECALL, STATICCALL, CREATE, CREATE2 or SELFDESTRUCT. Undefined bytes in Paris, including PUSH0 and MCOPY, cause an exceptional halt that consumes the remaining gas. The public-code settlement circuit distinguishes success, explicit REVERT and exceptional halt. Both failures roll back the transferred value. An explicit REVERT preserves the remaining gas. The key is selected from the public input format and the chosen query count. The corresponding dFRI file versions are 3 for 64 queries and 4 for 192 queries. [Native runtime evaluator](../include/nil/blueprint/zkevm_bbf/loaders/ethereum_paris_runtime.hpp) · [Settlement constraints](../include/nil/blueprint/zkevm_bbf/big_field/circuits/ethereum_l1_transfer.hpp)

BALANCE, EXTCODESIZE, EXTCODEHASH and EXTCODECOPY require account paths in `parent_nodes`. Supply the runtime of any nonempty code inspected by EXTCODESIZE or EXTCODECOPY in `codes`. The sender balance reflects the initial gas purchase at the effective price. The recipient balance includes the transferred value. The account read fixture checks these values, zero padding in copied code, a missing account, an address-only access list and the beneficiary balance before the current tip. [Fixture generator](../test/zkevm_bbf/data/ethereum_l1_transfer/generate_account_reads.py) · [EXTCODEHASH](https://eips.ethereum.org/EIPS/eip-1052) · [Fee calculation](https://eips.ethereum.org/EIPS/eip-1559)

For mainnet BLOCKHASH, the child and parent headers authenticate the previous two hashes. To query older blocks, supply `ancestors` as an array of up to 254 hex-encoded RLP headers, starting with the parent of `parent_header` and continuing backwards. The verifier checks each hash link and height. A missing header for an in-range query prevents verification. Queries outside the preceding 256 blocks return zero.

Supply the RLP nodes for accessed storage slots in `parent_nodes` alongside the account paths. The verifier derives each storage root from the account at the start of the transaction. It retains newly computed nodes for subsequent transactions. Deleting a slot can require a sibling node to collapse a branch. An access-list entry warms its address and all listed storage keys. Repeated entries still incur their full intrinsic cost. A successful call commits its writes and applies the storage refund, capped at one fifth of total gas used. A revert or exceptional halt discards writes, logs and refunds. The verifier derives each receipt from the execution and checks the final state root and header Bloom. [Storage journal](../include/nil/blueprint/zkevm_bbf/loaders/ethereum_paris_storage.hpp) · [Storage metering](https://eips.ethereum.org/EIPS/eip-2200) · [Warm accesses](https://eips.ethereum.org/EIPS/eip-2929) · [Access lists](https://eips.ethereum.org/EIPS/eip-2930) · [Refund cap](https://eips.ethereum.org/EIPS/eip-3529)

The public-code regression replays mainnet approvals **15,761,305** and **15,762,523** from the signed block, receipt, runtime and parent paths. It rejects missing storage nodes and a changed event even after recomputing the receipt root and header hash. A second fixture imports six calls with py-evm, including a reverted clear, an exceptional halt, a warm write, a successful clear and a later insertion. Its 211,763 gas includes a 4,800-gas refund. The regression proves and verifies the batch with ordinary settlement and both dFRI profiles. [Fixture generator](../test/zkevm_bbf/data/ethereum_l1_transfer/generate_contract_storage.py) · [Regression](../test/zkevm_bbf/ethereum_paris_contract_storage.py)

A twelve-transaction Paris reference block includes an explicit REVERT that returns 771 gas and rolls back 31 wei, an INVALID, an out-of-gas PUSH and two Solidity constructor calls. A nonpayable constructor reverts the attached value and returns 24,955 gas. The same constructor with zero value deploys an 84-byte runtime. The next call returns the ABI word 42. The independent block import consumed 374,238 gas. The regression verifies this block in the ordinary settlement format and both the 64- and 192-query dFRI formats. It rejects a missing runtime preimage and an alternative state root that credits the reverted payment. [Reference block](../test/zkevm_bbf/data/ethereum_l1_transfer/contract_calls.json) · [Proof regression](../test/zkevm_bbf/ethereum_paris_contract_calls.py) · [Runtime gas and constructor regression](../test/zkevm_bbf/ethereum_paris_runtime.cpp)

For a direct precompile call, the native Crypto3 verifier executes the precompile on the signed calldata and meters the call against the gas remaining after intrinsic charges. An out-of-gas call consumes the full limit and has a failed receipt. The settlement circuit checks that the signed value stays with the sender on failure and that the sender still pays gas. Successful precompile return data is discarded by a top-level transaction. A fifteen-transaction Paris reference block exercises all nine addresses, including high-s and invalid EC recovery, SHA256 with one gas too little, an off-curve BN254 input, malformed pairing input and an invalid BLAKE2F final flag. [Precompile verifier](../include/nil/blueprint/zkevm_bbf/loaders/ethereum_paris_precompiles.hpp) · [Reference block](../test/zkevm_bbf/data/ethereum_l1_transfer/precompiles.json) · [Ethereum Yellow Paper, Appendix E](https://ethereum.github.io/yellowpaper/paper.pdf)

The verifier takes public JSON with the canonical parent header and complete block in hex (`parent_header`, `block`), ordered receipt envelopes (`receipts`), and the RLP-encoded parent account trie nodes needed to execute the transfers (`parent_nodes`). It takes both block hashes and a transaction capacity from the caller. Optional trailing arguments set the MODEXP operand byte limit and BLAKE2F round limit. The defaults are 4,096 bytes and 1,000,000 rounds. A capacity error allows retrying the same block with a larger limit. Each nonempty block selects a settlement circuit sized to its authenticated transaction count. The four-transfer fixture includes a legacy transfer, an EIP-1559 transfer, a self-transfer, and creation of an account. [Transfer verifier](../include/nil/blueprint/zkevm_bbf/loaders/ethereum_l1_transfers.hpp) · [Proof regression](../test/zkevm_bbf/ethereum_l1_transfers.py)

An independent py-evm import produced a second block with three signed transfers consuming 21,024, 33,920 and 25,356 gas. The second transaction repeats an address and storage key in its access list. The regression rejects a correctly rehashed receipt trie that undercharges those repetitions by 6,200 gas. [Calldata and access-list fixture](../test/zkevm_bbf/data/ethereum_l1_transfer/calldata_transfers.json)

```sh
tool=build/libs/blueprint/test/zkevm_bbf/blueprint_ethereum_l1_block
data=libs/blueprint/test/zkevm_bbf/data/ethereum_l1_transfer/transfers.json
parent=e5a54fe24ddad72a6e68c945119a1cd6e078854caf04f98c1f6089b881b78e2c
child=a1117916cbd65b5c3e0bb025dde8621a39fe9c0837731177daebc89e28ecb26f
"$tool" prove-transfers "$data" "$parent" "$child" build/transfers.proof 4
"$tool" verify-transfers "$data" "$parent" "$child" build/transfers.proof 4
```

## One locally executed Ethereum L1 transaction

The Paris execution profile verifies a complete three-item RLP block containing a single successful ETH transfer with empty calldata. The sender and recipient have empty code. The sender, recipient and fee recipient must be distinct and already exist in both state tries. The transaction may have a gas limit above 21,000. The receipt and header must both account for exactly 21,000 gas. The verifier takes two independently chosen block hashes and a chain ID. For mainnet, the profile applies after the Merge and before Shanghai. Consensus authenticates the parent checkpoint, slot and block identity. [Block interface](../include/nil/blueprint/zkevm_bbf/loaders/ethereum_l1_block.hpp) · [Ethereum Paris specification](https://eips.ethereum.org/EIPS/eip-3675)

Verification has two required parts.

1. The public-data verifier checks the parent link, header transition, signed transaction, recovered sender, receipt, Bloom and both ordered trie roots. It checks all six public account paths against the pre-state and post-state roots and compares the unopened sibling subtrees along every path. This authenticates the three changed accounts and rules out any fourth account changing. The public block bundle therefore includes the full child block, parent header, receipt and both sets of account proofs. [Header and signature verification](../include/nil/blueprint/zkevm_bbf/loaders/ethereum_l1_transfer.hpp) · [State verification](../include/nil/blueprint/zkevm_bbf/loaders/ethereum_l1_state.hpp)
2. A BN254 Placeholder proof checks the sender nonce, up-front affordability at the signed fee cap, value transfer, actual debit, beneficiary tip and base-fee burn. The circuit uses checked 256-bit integer arithmetic for wei. The verifier reconstructs all 48 public field elements from the authenticated inputs and checks the proof with a fixed circuit and FRI parameters. [Settlement circuit](../include/nil/blueprint/zkevm_bbf/big_field/circuits/ethereum_l1_transfer.hpp) · [Prover and verifier](../include/nil/blueprint/zkevm_bbf/ethereum_l1_proof.hpp) · [Ethereum fee rules](https://eips.ethereum.org/EIPS/eip-1559)

**Ethereum mainnet block 16,899,880.** On March 24, 2023, its only transaction transferred 0.00504 ETH. The sender signed a gas limit of 60,000 and paid 588,000,000,000,000 wei for the 21,000 gas used. The base-fee burn was 516,935,030,934,000 wei and the fee recipient earned 71,064,969,066,000 wei. The archived sender, recipient and fee-recipient paths contain eight, eight and nine nodes on each side of the transition. A second RPC confirmed the parent and child hashes. An independent py-evm import from the parent witness reproduced the child. [Ethereum block](https://etherscan.io/block/16899880) · [Public block and state paths](../test/zkevm_bbf/data/ethereum_l1_transfer/mainnet.json) · [Archive capture and replay](../test/zkevm_bbf/data/ethereum_l1_transfer/fetch_mainnet.py)

The additional test block was generated by py-evm from a synthetic checkpoint under chain ID 1. In a negative test, the beneficiary receives one extra wei and the account path, state root and header hash are all recomputed. The public paths verify and the settlement constraints reject the block. [Block fixture](../test/zkevm_bbf/data/ethereum_l1_transfer/block.json) · [Block regression](../test/zkevm_bbf/ethereum_l1_block.cpp)

Run the transfer test offline from the Crypto3 repository root. Selecting the verifier test also runs its setup fixture, which generates a fresh native Blueprint proof in the build directory. A separate verifier process checks that proof against the archived block data and the expected parent and child hashes on mainnet chain ID 1.

```sh
cmake -S . -B build -DBUILD_TESTS=ON -DBLUEPRINT_BUILD_OPTIONAL_TESTS=ON
cmake --build build --target blueprint_ethereum_l1_block
ctest --test-dir build -R '^blueprint_zkevm_bbf_ethereum_l1_cli_verify$' --no-tests=error --output-on-failure
```

To run the native prover and verifier directly for the same block, use the same fixture and hashes for both commands.

```sh
tool=build/libs/blueprint/test/zkevm_bbf/blueprint_ethereum_l1_block
bundle=libs/blueprint/test/zkevm_bbf/data/ethereum_l1_transfer/mainnet.json
parent=f0e97e1cf7a7d7935d24be7746918ce2751ea81f7cd93c939ed482ece5f5091b
child=2030f0f12bfc64e7b50e381089b9902f9ccbfebae659dfaf0cbe020f09fd0dc3
proof=build/16899880.proof
"$tool" prove "$bundle" "$parent" "$child" "$proof" &&
    "$tool" verify "$bundle" "$parent" "$child" "$proof"
```

For the synthetic Paris block in `ethereum_l1_transfer/block.json`, a second Placeholder circuit reconstructs both state roots from three public addresses and six canonical account records. Eleven constrained Keccak-256 hashes derive the address paths, account leaves and root branches. The circuit also checks empty code, unchanged storage roots and unchanged recipient and beneficiary nonces. Both proofs derive their public account values from the same authenticated block. This circuit requires a trie with exactly three occupied root children, each a leaf. The historical mainnet block uses deeper account paths verified by the public-data verifier. The state-commitment CTest generates the proof and checks that verification rejects an altered state root, address, or account. [Three-account state circuit](../include/nil/blueprint/zkevm_bbf/small_field/circuits/ethereum_l1_three_account_state.hpp) · [Proof regression](../test/zkevm_bbf/ethereum_l1_state_commitment.cpp)

## Strict whole-transaction comparison

The BN254 `nil_execution_block` circuit supports regular-shard blocks whose inbound transactions are successful native internal refunds, including blocks with an empty inbound list. Either case can forward proposal transactions. The circuit hashes both 572-byte headers, proves the sharded parent link and consecutive heights, checks the gas-price update, and proves the ordered transaction and receipt roots, zero logs Bloom, and the outbound count. It binds the proposal’s parent height, main-chain hash, child-shard root and forwarded SSZ records. With zero inbound transactions the parent and child account roots must match. The node’s regular-shard block builder writes timestamp zero and an empty configuration root. [Block circuit](../include/nil/blueprint/zkevm_bbf/big_field/circuits/nil_execution_block.hpp) · [Header transition](../include/nil/blueprint/zkevm_bbf/big_field/subcomponents/nil_execution_headers.hpp)

Each refund is a 185-byte `Internal | Refund` transaction with zero fee credit, zero request ID and empty variable-length fields. The pinned node handles it before VM entry. For an existing recipient the circuit opens the account under the current state root. It checks the address and regular shard, credits the transaction value using checked 256-bit addition and rebuilds the path, preserving all other account fields and sibling references. Every following refund must open under the preceding constrained root, including another refund to a previous recipient. The final root must match the child header. The profile requires the stored account’s `Initialised` flag to be false. The receipt binds the transaction ID and destination and requires success, zero gas, no logs and no transaction-generated outputs. In a three-refund Go block, amounts of 731 and 19 raise the first recipient’s balance from 65,530 to 66,280. An intervening refund of 4,097 raises the second recipient’s balance from 65,530 to 69,627. One proposal-forwarded transaction also appears in the outbound trie. [Refund constraints](../include/nil/blueprint/zkevm_bbf/big_field/subcomponents/nil_internal_refund.hpp) · [Node refund handling](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/internal/execution/state.go) · [Three-refund block fixture](../test/zkevm_bbf/data/nil_execution_block/multiple_refunds_block.json)

A refund to a new recipient creates a default 205-byte account with its address and credited balance. A zero-value refund also creates the account. The circuit proves the post-state opening and reconstructs the previous root by removing that leaf. An insertion into an occupied path creates a two-child branch. A second post-state opening to an account in its surviving subtree authenticates the references and compact key segment that reconstruct the old leaf or extension. The verifier key fixes the creation steps and opening shapes. Five pinned-node blocks cover an empty trie, a vacant branch slot and three path splits. [Creation circuit](../include/nil/blueprint/zkevm_bbf/big_field/subcomponents/nil_refund_account_creation.hpp) · [Node fixture generator](../test/zkevm_bbf/data/nil_execution_block/generate.go)

For verification, supply independent parent and child identities and the accepted proposal to `nil_execution_block_public_inputs`. The verifier checks the proposal’s parent identity and the inbound count for the selected profile. In a Go regression, a proposal containing an external transaction with an invalid sequence number produced exactly the same stored block and hash as an empty proposal. Only the original proposal distinguishes them. The public column contains both block identities, the main-chain hash, the child-block trie root and the eight little-endian bytes of the proposal’s parent height, followed by the accepted inbound refund records in proposal order, then the ordered forwarded records. The verifier derives the child root from the ordered proposal hashes using two-byte big-endian shard IDs starting at one. Select the trusted key for the shard, gas-price scale, parent outbound count, ordered refund path geometries and forwarded record layouts. Consensus authenticates proposal selection and source-shard authorization. [Verifier interface](../include/nil/blueprint/zkevm_bbf/loaders/nil_execution_block.hpp) · [Child trie](../../containers/include/nil/crypto3/container/mpt/trie.hpp)

Other inbound classes still require a mapping between Nil execution and the EVM++ entry. The loader rejects the following node-generated calls. Each pinned Go fixture supplies 30,000 gas. The EVM++ runner uses the same program, calldata and gas limit with a funded sender. The storage test also reads the initial slot from the Go parent state trie and checks its final value against the child trie. [Transaction comparison tests](../test/zkevm_bbf/nil_evmpp_entry.cpp)

| Transaction | EVM++ entry gas | EVM++ opcode gas | EVM++ total gas | Nil receipt gas |
| --- | ---: | ---: | ---: | ---: |
| Arithmetic with empty calldata | 21,000 | 11 | 21,011 | 11 |
| Replace an existing nonzero slot | 21,164 | 5,008 | 26,172 | 108 |

Both storage executions change the slot from `0x1234` to `0xfedcba`. EVM++ charges 5,000 gas for the storage write and Nil charges 100. A regular Nil external call has a separate account-authorization step and increments the recipient’s external sequence number. Nil deployment uses an explicit sharded destination while EVM++ dispatches transaction creation at a zero destination. The current adapter has no verified mapping for these transitions. The loader exposes the first rejected transaction index and an entry comparison. If a transaction appears in the stored block, omitting it from the witness fails the circuit’s header-root checks. [Entry comparison](../include/nil/blueprint/zkevm_bbf/loaders/nil_evmpp_entry.hpp) · [EVM++ transaction entry](../include/nil/blueprint/zkevm_bbf/input_generators/basic_evm.hpp) · [Nil external validation](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/internal/execution/transactions.go)

Run `blueprint_zkevm_bbf_nil_execution_block_test -- --proof` to prove the node-generated forwarding block, its empty child, the single-refund and three-refund blocks and the five new-recipient blocks. The single-refund proof uses 4,096 padded rows and the three-refund proof uses 8,192. Both use 34 witness columns. Regression tests change the receipt gas, refund amount, public proposal and account roots, including a wrapped 256-bit balance. They also substitute an earlier opening for a repeated recipient and reorder refunds and receipts under correctly recomputed transaction and receipt roots. The other profiles exercise reordered forwards, changed gas prices, and incompatible internal calls, external calls and deployments. [Regression tests](../test/zkevm_bbf/nil_execution_block.cpp) · [Pinned Go generator](../test/zkevm_bbf/data/nil_execution_block/generate.go)

The native trace evaluator shares calculations for legacy precompile addresses 1 through 9 with the Paris loader. The pinned Nil replay calls the node's `vm.EVM.Call` for 27 inputs and compares the output bytes, success flag and consumed gas. Nil's MODEXP gas calculation saturates at the largest `uint64`, then execution takes the low 64 bits of each operand length. One recorded call with exactly that much available gas returns `0051` on Nil and runs out of gas under the Paris calculation. Use `evaluate_nil_legacy_precompile` to reproduce that boundary. These vectors cover native execution. [Nil replay generator](../test/zkevm_bbf/data/nil_legacy_precompiles/generate.go) · [Native regression](../test/zkevm_bbf/nil_legacy_precompiles.cpp) · [Pinned node precompiles](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/internal/vm/eth_precompiles.go)

At Nil address `0xfe`, `evaluate_nil_precompile` verifies a public secp256k1 signature over the supplied 32-byte digest. The ABI arguments are `(bytes pubkey, uint256 digest, bytes signature)` with no selector. Compressed, uncompressed and parity-matched hybrid public keys are accepted. The signature must contain 65 bytes with a low `s`. The node ignores the final recovery byte. With at least 5,000 gas, the call consumes 5,000 and returns a 32-byte Boolean, including zero for malformed arguments. A lower allowance is consumed in full and the call fails with empty output. This native check covers the signature precompile used during account authorization. Proving which account code ran and which transaction digest it authorized requires separate execution constraints. [Native verifier](../include/nil/blueprint/zkevm_bbf/loaders/nil_verify_signature_precompile.hpp) · [Pinned Go replay](../test/zkevm_bbf/data/nil_verify_signature_precompile/generate.go)

The pinned Nil Poseidon precompile at `0xd5` charges 10 gas for a successful call and returns 32 digest bytes. Its VM skips four selector bytes and accepts unaligned ABI offsets and unpadded data. Malformed or out-of-gas calls consume the allowance. For an admitted call, `nil_poseidon_precompile_public_inputs` checks the full destination, calldata, gas and output width and supplies the selected payload and alleged digest to the BN254 proof. The test checks 25 pinned VM vectors and generates proofs for an empty payload and a 497-byte payload spanning two Poseidon frames. The enclosing transaction must authenticate the call and its state effects. [Call verifier](../include/nil/blueprint/zkevm_bbf/loaders/nil_poseidon_precompile.hpp) · [Circuit](../include/nil/blueprint/bbf/components/hashes/poseidon/plonk/poseidon.hpp) · [Reference cases](../test/zkevm_bbf/data/nil_poseidon_precompile/vectors.json)

## Bytecode and Keccak

| Consumer | Required lookup |
| --- | --- |
| Instruction fetch | `(2, pc, opcode, 1, code_id)` in `zkevm_bytecode` |
| Raw byte consumers, including the Keccak sponge | `(2, index, byte, code_id)` in `zkevm_bytecode_raw` |
| Authenticated code summary | `(1, code_id, length, digest[0..15])` in `keccak_bytecode_hashes` |

The tag is 0 for padding, 1 for a header and 2 for a byte. A nonzero code ID identifies one header and a contiguous sequence of indexed bytes. PUSH immediates have `is_opcode = 0` and remain addressable as raw bytes. An empty program finishes on its header. A 256-bit Keccak digest occupies sixteen big-endian 16-bit limbs. All possible limb values fit in BabyBear. An arbitrary 32-bit limb would require an additional encoding.

`zkevm_with_authenticated_bytecode` composes the bytecode and Keccak constraints in one proof. Each absorbed byte has a raw-byte lookup. The final length and digest are linked by code ID. The standalone witness-table configuration requires an external proof of its hash table. EVM++ uses Keccak for its bytecode summary. The pinned Nil node stores Poseidon over nonempty program bytes and all zeroes for empty code in its account. [Bytecode circuit](../include/nil/blueprint/zkevm_bbf/small_field/circuits/bytecode.hpp) · [Composition](../include/nil/blueprint/zkevm_bbf/small_field/circuits/bytecode_with_keccak.hpp) · [Nil code hash](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/internal/types/code.go)

**Partial final word.** The small-field producer accepts bytes in message order. In the 19-byte example, lane 2 absorbs `b16 + 256*b17 + 65536*b18 + 2^24`. The last term is the Keccak delimiter. The final rate byte also receives the high padding bit. A message ending at a 136-byte boundary consumes a further block. These details belong inside the sponge. Callers pass exactly 19 bytes for this example. [Keccak producer](../include/nil/blueprint/zkevm_bbf/small_field/circuits/keccak.hpp)

**Runtime KECCAK256.** Set a runtime Keccak block budget and enable constrained read/write rows. For a nonempty memory slice, the opcode looks up the call ID, offset, first read counter, byte length and digest. The producer looks up successive memory reads and hashes their bytes, which binds the stack result to that particular read sequence. The zero-length path uses the empty digest. The execution registry enables this opcode when runtime Keccak is configured. [Opcode](../include/nil/blueprint/zkevm_bbf/small_field/opcodes/keccak.hpp) · [Registry](../include/nil/blueprint/zkevm_bbf/small_field/opcodes/zkevm_opcodes.hpp)

**Opcode list.** Use `opcode_to_number` for the EVM++ encoding and `get_opcode_implementations` for the executable set in a given small-field circuit. These answer different questions. A byte can occur at an instruction boundary even if the configured prover has no implementation for its execution. Internal transitions such as `start_transaction` also appear in the execution registry. [Opcode numbers](../include/nil/blueprint/zkevm_bbf/types/opcode_enum.hpp) · [Execution registry](../include/nil/blueprint/zkevm_bbf/small_field/opcodes/zkevm_opcodes.hpp)

**NUMBER and TIMESTAMP.** Select `block_context_mode::public_input` and enable constrained read/write rows to prove a single EVM++ block using its loader-supplied number and timestamp. The verifier calls `execution_block_context{number, timestamp}.public_inputs<Field>(challenge)`. The single public column begins with the challenge, followed by the block number in four big-endian 16-bit limbs, then the timestamp in sixteen big-endian 16-bit limbs. The circuit binds each opcode's stack write to its corresponding public word. When verifying this alongside a Nil body proof, the caller must authenticate that these execution-context values belong to the same block as the body's verified hash. [Execution context](../include/nil/blueprint/zkevm_bbf/types/execution_block_context.hpp) · [Opcode circuit](../include/nil/blueprint/zkevm_bbf/small_field/opcodes/block_context.hpp)

**Selected persistent storage.** On the authenticated-bytecode execution circuit, select `storage_proof_mode::selected_slot` and provide constrained RW capacity, state rows and frame state data. This profile covers one block with one successful root transaction. Its constraints exclude child calls, exceptional halts and reverts. Each original persistent-storage row must match an executed SLOAD or SSTORE. The selected address and key must match a terminal block-frame storage group, whose initial and final values include every access to that slot in this transaction. Other storage groups may exist. The verifier calls `selected_storage_public_inputs<Field>(challenge, change, optional_block_context)`. The 116 appended public bytes are the raw address (20), raw slot key (32), initial Uint256 (32 little-endian) and final Uint256 (32 little-endian). A verifier combining this statement with a Nil existing-slot replacement checks equality of these 116 bytes and independently authenticates the execution's block identity. Claiming that this slot accounts for all state changes requires a separate completeness check. [State transition](../include/nil/blueprint/zkevm_bbf/small_field/circuits/state.hpp) · [Selected-slot statement](../include/nil/blueprint/zkevm_bbf/small_field/tables/selected_storage.hpp)

`storage_proof_mode::selected_slot_with_root_code` additionally binds the actual root frame's address and bytecode ID to its public code length and Keccak digest. To verify the corresponding Nil account, pass the parent header, expected parent hash, shard, the same address, the SSZ account record, the independently specified program length and the public program bytes to `nil_account_code_inputs`. Verify its `membership_inputs` with the account-only membership key. Pass its `execution_code` to `selected_storage_code_public_inputs` with the same address in the selected storage change. This checks both hash conventions over the supplied program. The Nil account stores its code hash at offset 117 and carries no code length. Its Poseidon encoding right-pads the final 31-byte chunk with zeroes, so the exact length needs its own source. [Account and code inputs](../include/nil/blueprint/zkevm_bbf/types/nil_account_code.hpp) · [Execution code statement](../include/nil/blueprint/zkevm_bbf/small_field/tables/selected_storage.hpp)

**Native EVM++ message-call entry.** With `selected_slot_with_root_code`, pass a trailing `std::optional<std::size_t>{calldata.size()}` to `zkevm_with_authenticated_bytecode`. The verification key fixes the exact calldata length, including zero. The verifier appends `root_call_entry_fields<Value>(gas_limit, calldata)` to its selected root-code statement. These fields encode the gas limit in two big-endian 16-bit limbs followed by one field element per byte. The gas limit must be below $2^{26}$. The circuit binds the root frame’s calldata size and initialization writes to those public bytes. Subsequent reads use the initialized value, and out-of-bounds reads return zero. The first opcode receives the supplied limit less 21,000 gas and 4 or 16 gas for each zero or nonzero byte, respectively. This statement takes an ordinary message call to the selected nonzero recipient with empty access lists as its public transaction model. Authentication of an envelope and its access lists, account prewarming, sender debits, nonce transitions and receipt settlement require additional constraints. [Native entry circuit](../include/nil/blueprint/zkevm_bbf/small_field/tables/root_call_entry.hpp) · [Execution test](../test/zkevm_bbf/opcodes/selected_storage.cpp)

The `selected_slot_with_root_code_and_sender` profile also enables `ORIGIN` and `CALLER` in the root message call. The verifier passes `root_call_entry_fields<Value>(gas_limit, calldata, sender)`. Ten big-endian 16-bit limbs after the calldata encode the 160-bit sender. Both instructions push that address as a zero-extended 256-bit word and consume two gas. The sender is a public execution input. A verifier proving a signed transaction must bind this input to its authenticated sender. The selected storage proof covers a single successful root frame. [Root sender opcode](../include/nil/blueprint/zkevm_bbf/small_field/opcodes/root_sender.hpp) · [Sender regression](../test/zkevm_bbf/opcodes/selected_storage.cpp)

A public root message-call entry also supports `CALLDATACOPY` when `call_frame_limits.copy_rows` exceeds one. Generate its trace with `calldata_copy_offsets::bounded` to represent a source beyond the authenticated calldata by the first padding byte. The producer uses one header and one row per copied byte, plus a final padding row. It checks each calldata read and memory write against the root RW circuit. Empty copies ignore both offsets. The opcode charges the usual three gas plus three per copied word and memory expansion. Within the existing exceptional-halt profile, insufficient gas is proved against the three full stack operands and the faulting bytecode. The selected storage statement requires success and excludes this halt. [Copy constraints](../include/nil/blueprint/zkevm_bbf/small_field/opcodes/codecopy.hpp) · [Byte-copy producer](../include/nil/blueprint/zkevm_bbf/small_field/tables/call_copy.hpp)

**Receipt logs from a successful root frame.** On the selected-slot public-entry profile, set `call_frame_limits.receipt_logs` to `receipt_log_shapes(records)`. Set `call_frame_limits.log_rules` to `receipt_log_rules::nil_evmpp` (the default) or `receipt_log_rules::ethereum_paris` and pass the same rules as the fourth argument to `zkevm_basic_input_generator`. The pinned Nil node accepts at most 1,000 logs per transaction and 6,000 data bytes per log. Paris meters logs by gas and the proof profile has its own memory capacity. The Paris profile excludes later opcodes such as `PUSH0`. The verification key fixes the number of records, topics and data bytes. Append `receipt_log_fields<Value>(records)` after the root-entry fields. Each record contains the root account's 20-byte address, topic count, ordered 32-byte topics, data length and exact bytes read from memory. The suffix starts with the log count. The proof checks that the execution emits every record exactly once and in order, and charges the LOG base, topic, data and memory expansion costs. An empty list requires zero emitted logs. The circuit also matches the total number of stack and memory writes against the writes authenticated by the executed instructions. This profile covers memory written by `MSTORE` or `MSTORE8`, stack writes from arithmetic, comparison, bitwise, `PUSH`, `DUP`, `SWAP`, `CALLDATALOAD`, `SLOAD`, and the enabled sender and block-context instructions. [LOG constraints](../include/nil/blueprint/zkevm_bbf/small_field/opcodes/logx.hpp) · [Receipt table](../include/nil/blueprint/zkevm_bbf/small_field/tables/receipt_logs.hpp)

For Ethereum Paris, pass the transaction index to `ethereum_paris_body_roots` and use the returned `selected_receipt_logs` as the records. The verifier checks the receipt trie root, Bloom and success status before it extracts the logs. The caller must also bind the execution's account, code, transaction and chain state to the same block for a full transaction claim. Nested calls, reverted frames and static calls are outside this root-frame profile. [Ethereum body verifier](../include/nil/blueprint/zkevm_bbf/small_field/circuits/ethereum_l1_body_roots.hpp) · [Execution tests](../test/zkevm_bbf/opcodes/selected_storage.cpp)

**One authenticated CALL or STATICCALL.** BabyBear and both BN254 execution frontends accept `zkevm_common::authenticated_call_profile`. Select the opcode, the Paris or pinned Nil rules, the argument and output lengths, and the execution, copy and RW capacities. The root has empty calldata and zero value. It makes one direct call to itself or to the identity precompile at address 4. The root address must be a nonzero, ordinary contract address under the selected fork. A self-call uses the parent’s authenticated code and address. The circuit checks the stack arguments, zero CALL value, both memory ranges, warm access cost and EIP-150 gas forwarding. The child can return or revert. It can also exhaust its gas in the identity precompile or during a bounded Nil MCOPY. Generate the same trace by passing the protocol and selected opcode as the fifth and sixth arguments of `zkevm_basic_input_generator`. [Shared profile](../include/nil/blueprint/zkevm_bbf/opcodes/authenticated_call_profile.hpp) · [Call constraints](../include/nil/blueprint/zkevm_bbf/opcodes/limb_call.hpp)

Append `static_call_result::fields<Value>()` to the execution public inputs. The record binds the parent address and code identity, call PC, gas at root entry, gas before the call, gas forwarded and gas on resumption. It also binds the arguments, child success bit, full return length and the exact prefix copied into parent memory. Root entry gas is the execution budget after intrinsic charges. A claim about a signed transaction in a block also requires that transaction and account to be authenticated. ParisVM supplies the reference observations for self-calls, clipped output, capped gas, identity and reverted calls. The pinned Nil VM supplies the gas and return data for a child that executes MCOPY and for one that exhausts its gas during the copy. [Public record](../include/nil/blueprint/zkevm_bbf/types/static_call_result.hpp) · [ParisVM reference](../test/zkevm_bbf/data/static_call/generate.py) · [Nil call fixtures](../test/zkevm_bbf/data/static_call/mcopy-nil.json) · [Cross-field frame tests](../test/zkevm_bbf/opcodes/authenticated_call.cpp)

**Exceptional rollback.** Set `call_frame_limits.prove_state_rollback` and generate the trace with `exceptional_rollback::modified_state` to prove a failed zero-value message call that touched persistent storage. Supply the trace's `call_state_data`, state operations and constrained RW capacity. The failed frame restores the entry value and warmth of each affected slot. The halt consumes its operand reads and one RW row per restored item, returns empty data and consumes the frame's remaining gas. This covers INVALID, registered stack and fixed-gas faults, and EXP, CODECOPY and CALLDATACOPY dynamic gas faults within their respective proving bounds. The state transition checks ordinary storage accesses against executed SLOAD and SSTORE, and matches each call's parent to its RW header. The state headers currently require the frame parent ID, item count and terminal undo counter to fit one 16-bit limb. The generic execution statement uses witnessed initial storage. Authenticating a chain state root requires the corresponding state commitment proof. [Halt constraints](../include/nil/blueprint/zkevm_bbf/small_field/opcodes/error_gas.hpp) · [Rollback tests](../test/zkevm_bbf/opcodes/exceptional_halt.cpp)

## BabyBear Keccak permutation layouts

`keccak_f1600_layout::original_v1` is the default. To use the smaller circuit in a new proof, instantiate `ethereum_l1_native_keccak<Field, stage, keccak_f1600_layout::compact_v2>` or pass `compact_v2` as the fifth template argument to `zkevm_keccak`. Both layouts fold the five-bit column parity with two cubic XORs. The compact layout computes each theta output directly from its lane bit and two parity bits. Per bit and round, this changes theta from 30 quadratic equations to 25 cubic equations. It also feeds lane (0,0) directly to chi because rho and pi leave that lane in place. [Permutation](../include/nil/blueprint/zkevm_bbf/small_field/subcomponents/keccak_f1600.hpp) · [Native hash component](../include/nil/blueprint/zkevm_bbf/small_field/circuits/ethereum_l1_native_keccak.hpp)

| Measured per 24-round permutation | Original v1 | Compact v2 |
| --- | ---: | ---: |
| Witness columns | 95 | 89 |
| Rows | 1,600 | 1,600 |
| Active polynomial constraints over all rows | 101,440 | 93,760 |
| Equality copies, including input wiring | 47,680 | 46,144 |
| Maximum polynomial degree | 3 | 3 |

The native byte-hash circuit uses the same columns for input decomposition and absorption. The narrower layout fits nine input bytes and 29 absorption XORs per row, compared with ten bytes and 31 XORs in v1. The single-block public `abc` case takes 1,676 rows in v2 and 1,674 in v1. Both use a 2,048-row proving domain. Select the same layout for prover and verifier. [Permutation measurements](../test/zkevm_bbf/keccak_f1600.cpp) · [Public digest regression](../test/zkevm_bbf/keccak.cpp)

## Random linear combinations

The current bytecode circuit starts with `r = length` on a header, then updates `r = r * theta + byte` on each byte row. It copies `theta` from public input. This makes the proof checkable against the supplied value. The exact bytecode–Keccak connection above also checks the bytes directly.

For a future connection relying on RLC equality alone, use two commitment phases. First commit to the raw producer and consumer data, including message boundaries, lengths, selectors and order. Derive a common challenge from a domain-separated transcript containing the protocol version, circuit identities, public statement and those commitments. Then build and commit the accumulator columns and prove their recurrences against the first-phase data. The verifier must reconstruct that transcript and enforce the resulting challenge. All messages in that committed batch can use the same challenge.

For two distinct encodings whose difference polynomial has degree at most `d`, a uniform challenge from a field of size `q` gives a collision bound of at most `min(1, d/q)` for that comparison. Account for all comparisons and Fiat–Shamir security when choosing parameters. A single BabyBear base-field challenge gives insufficient margin for typical cryptographic security targets. Using an extension challenge requires extension arithmetic in the constraints, or the corresponding base-field limb representation.

## Connecting separately proved tables

In a composed circuit the lookup argument can refer to the producer's constrained columns directly. Across proofs, the aggregate must verify each child statement and bind both sides to one table. Its statement must specify the table schema, row order, active tags, length, encoding and public block identity. Membership suffices for an immutable code-byte read. A consumer that claims to have processed every transaction or every receipt also needs completeness, ordering and multiplicity.

A direct commitment comparison works when each commitment binds exactly the same ordered columns, evaluation domain, PCS parameters, serialization and blinding. A root for a batch containing unrelated witness columns cannot identify one table column. Padding a trace before interpolation also changes its polynomial and its low-degree extension. An empty Merkle subtree alone does not establish a relation between the two low-degree extensions.

One alternative for different trace sizes is to export a commitment to a separately specified canonical table. Each child proves that its active rows map to that encoding, with the agreed padding and length. Both child verifiers expose the commitment to the aggregate. For a polynomial-opening design over the same field, define a common polynomial representation first, absorb both commitments before deriving the evaluation point, verify both openings and enforce the degree bound. Equality of evaluations of independently padded trace interpolants does not prove the intended table relation. For different base fields, define an injective common byte encoding or prove the conversion explicitly.

The typed C++ entry points `prove_ethereum_l1_transfers_dfri` and `verify_ethereum_l1_transfers_dfri` use Crypto3’s native distributed FRI for a nonempty Paris block of up to 16 supported transfers. The verifier takes independent parent and child hashes, chain ID, transaction capacity, canonical block bytes, receipts and parent trie nodes. It authenticates the signed steps in order, applies the state transitions in that order and constructs each settlement’s public column. Each child proves BN254 settlement arithmetic on the same verifier-selected domain. The proof carries the individual Placeholder commitments and LPC consistency openings, plus one shared 64-query FRI for their combined polynomial. Signature recovery, trie updates and precompile execution use the existing native public-data verifier. This aggregate covers the BN254 settlement children. The BabyBear Keccak shards need their own cross-field linkage. [Typed aggregate API](../include/nil/blueprint/zkevm_bbf/ethereum_l1_transfers_dfri.hpp) · [Authenticated steps](../include/nil/blueprint/zkevm_bbf/loaders/ethereum_l1_transfers.hpp) · [dFRI regression](../test/zkevm_bbf/recursion/ethereum_transfers_dfri.cpp)

The block runner can write and verify a versioned settlement aggregate in separate processes. The following example uses the four-transfer Paris mainnet-chain-ID fixture. Supply the expected parent and child hashes independently when checking a block.

```sh
tool=build/libs/blueprint/test/zkevm_bbf/blueprint_ethereum_l1_block
block=libs/blueprint/test/zkevm_bbf/data/ethereum_l1_transfer/transfers.json
parent=e5a54fe24ddad72a6e68c945119a1cd6e078854caf04f98c1f6089b881b78e2c
child=a1117916cbd65b5c3e0bb025dde8621a39fe9c0837731177daebc89e28ecb26f
"$tool" prove-transfers-dfri "$block" "$parent" "$child" settlements.dfri 4
"$tool" verify-transfers-dfri "$block" "$parent" "$child" settlements.dfri 4
```

The same commands verify a 15-settlement aggregate for a Paris block containing direct calls to all nine precompiles, including failed calls. Use the same parent, the child hash `df5eba19eb16a3929a391d67790baca424f00b0c925ca99532cc0d85dc27950a`, the file `precompiles.json` and capacity 15. [Reference block](../test/zkevm_bbf/data/ethereum_l1_transfer/precompiles.json)

The version-1 reader limits files to 32 MiB. It obtains polynomial, opening and Merkle-path sizes from the verifier’s fixed circuit, requires canonical 32-byte BN254 scalars, and checks the exact file length before allocating the proof. The 64-query profile has no demonstrated 128-bit end-to-end soundness bound. [File codec](../include/nil/blueprint/zkevm_bbf/ethereum_l1_transfers_dfri_wire.hpp) · [Cross-process regression](../test/zkevm_bbf/ethereum_l1_transfers_dfri.py)

The experimental 192-query settlement profile uses the same public block, identities and capacity arguments. For nonempty blocks, select `prove-transfers-dfri-192` and `verify-transfers-dfri-192`. These commands use version 2 of the dFRI file and allow up to 96 MiB. For empty blocks, use `prove-transfers-empty-192` and `verify-transfers-empty-192`. This branch produces an ordinary BN254 proof with its own file tag. Both 192-query branches use a fourfold FRI domain expansion, binary Keccak commitments, unit folds, zero grinding and the versioned opening, final polynomial and query transcript rules. The query count is included in Crypto3’s verification-key transcript. A verifier selects the profile independently of the proof. A regression generates both query counts on the same public blocks and checks version mismatches, including manually changed version tags. The 192-query setting is a candidate for the aggregate soundness analysis. [Protocol parameters](../include/nil/blueprint/zkevm_bbf/ethereum_l1_proof.hpp) · [Cross-profile test](../test/zkevm_bbf/ethereum_l1_settlement_192.py)

### Verify the body and settlement together

The Paris settlement bundle contains two native Crypto3 proofs. The BabyBear-FP8 proof uses the compact Keccak permutation to hash the canonical child header and proves the ordered transaction and receipt commitments. The native verifier authenticates the headers, transactions, code and trie paths and recomputes the state transition. The BN254 proof binds the resulting fee and value settlement to the parent and child hashes. A nonempty block uses a shared dFRI settlement for up to 16 transactions. An empty block uses the empty settlement circuit. Both verifier processes receive the same public block bytes and independently supplied child hash. The default candidate profile (`--queries 192`, bundle version 2) uses 192 FRI queries per child. The 64-query regression profile uses `--queries 64` and bundle version 1. The caller selects the profile independently of the proof file. [Bundle verifier](../test/zkevm_bbf/ethereum_l1_storage_vm/paris_settlement_bundle.py) · [Cross-block regression](../test/zkevm_bbf/ethereum_l1_settlement_bundle.py)

The following commands use the archived mainnet transfer at height 16,899,880. The final two parameters below limit transactions and Keccak permutations in this prover profile. Blocks exceeding either capacity require another profile.

```sh
tool=libs/blueprint/test/zkevm_bbf/ethereum_l1_storage_vm/paris_settlement_bundle.py
public=libs/blueprint/test/zkevm_bbf/data/ethereum_l1_transfer/mainnet.json
parent=f0e97e1cf7a7d7935d24be7746918ce2751ea81f7cd93c939ed482ece5f5091b
child=2030f0f12bfc64e7b50e381089b9902f9ccbfebae659dfaf0cbe020f09fd0dc3
cmake --build build --target blueprint_ethereum_l1_block blueprint_ethereum_l1_native_keccak_fp8
python3 -S "$tool" prove "$public" "$parent" "$child" build/block.proof --bin-dir build/libs/blueprint/test/zkevm_bbf --transactions 1 --keccak-blocks 16
python3 -S "$tool" verify "$public" "$parent" "$child" build/block.proof --bin-dir build/libs/blueprint/test/zkevm_bbf --transactions 1 --keccak-blocks 16
```

To prove and verify the combined body and settlement for mainnet approval **15,761,305** with the same binaries, run the verifier test. Its CTest fixture generates a fresh proof first. The archive loader uses only the public block records, runtime and parent paths. It omits the recorded instruction trace and post-state witnesses.

```sh
ctest --test-dir build -R '^blueprint_zkevm_bbf_ethereum_l1_storage_bundle_verify$' --no-tests=error --output-on-failure
```

The repository includes Placeholder DFRI verification machinery. The zkLLVM assigner supplies LLVM handlers for the lookup and permutation arguments and several FRI operations. These can be used when building a recursive verifier. [Assigner recursive prover handlers](https://github.com/alloc-init/zkllvm-assigner/tree/1af8f0822039bffd0f38ec44dc986395fa6a880e/include/nil/blueprint/recursive_prover)

A zkEVM aggregate still needs a circuit-specific statement connecting execution, bytecode, state and block outputs. A completion test should verify a full block against an independently encoded public header and reject a proof assembled from individually valid children for different blocks or different tables. [DFRI verifier component](../include/nil/blueprint/components/systems/snark/plonk/verifier/dfri_verifier.hpp)

The BN254 settlement transcript component implements the native LPC setup step. Starting from a 32-byte transcript state, it absorbs the 32-byte commitment, squeezes Keccak-256 and constrains the resulting digest and its reduction to a BN254 scalar. Transfer and call settlement tests derive reference values through Crypto3's native preprocessor and LPC challenge queue. This covers one operation of the recursive child verifier. The full child verifier must also check the Merkle paths, polynomial identities, FRI rounds and child statement. [Transcript circuit](../include/nil/blueprint/zkevm_bbf/recursion/settlement_transcript.hpp) · [Native reference and proof tests](../test/zkevm_bbf/recursion/settlement_transcript.cpp)

The BN254 Keccak Merkle-opening component binds a public index, serialized leaf and 32-byte root to one binary authentication path. Its FRI variant accepts two public field evaluations and constrains each to its canonical 32-byte big-endian encoding before checking the path. Its regression takes the final-round opening from an Ethereum settlement proof and uses Crypto3’s native serialization for the opened field values. The parent verifier must connect these serialized leaf values and their index to the FRI query circuit. [Merkle opening circuit](../include/nil/blueprint/zkevm_bbf/recursion/keccak_merkle_opening.hpp) · [Settlement opening test](../test/zkevm_bbf/recursion/keccak_merkle_opening.cpp)

The BN254 settlement FRI query circuit checks every binary fold for one query. From a bounded full-domain index it derives each lower Merkle leaf index, its domain point and the position of its folded value in the next ordered pair. It enforces interpolation at each supplied challenge and checks both final evaluations against a polynomial of degree at most one. That degree follows from the native settlement choice of `degree_log − 1` binary folds. The regression obtains initial combined-polynomial values and challenges for all 64 queries from Crypto3’s verifier for the archived Ethereum transfer. A complete recursive verifier must derive those challenges and indices from the child transcript, authenticate all opened pairs against their round roots, reconstruct the first pair from the LPC opening claims, bind the final polynomial across queries and check the Placeholder identities and public statement. [FRI query circuit](../include/nil/blueprint/zkevm_bbf/recursion/settlement_fri_query.hpp) · [Native settlement regression](../test/zkevm_bbf/recursion/settlement_fri_query.cpp)

### Soundness budget for a 128-bit aggregate

The native BN254 settlement and BabyBear Keccak children use Keccak-256, binary Merkle commitments, FRI step 1, fourfold domain expansion and zero grinding bits. The two-field bundle supports 64 or 192 queries per child. The standalone BN254 settlement and legacy FP4 protocols derive each FRI query position from the first field coordinate modulo the domain size. For a uniform BabyBear coordinate and a power-of-two domain dividing `p−1`, where `p = 2,013,265,921`, position zero has one additional preimage. The versioned BN254 settlement dFRI and FP8 protocols absorb the ordered LPC evaluation points and claimed values before the batching challenge. Both absorb the canonically encoded final polynomial before grinding and query sampling. For each query they apply a domain separator, squeeze 64 bits and mask to the radix-two domain. This yields uniform positions under the ideal-hash assumption. Any bound for these parameters must cover the actual query distribution, folding rounds, proximity bound and polynomial degrees. The query count alone gives no 128-bit assurance. [Settlement parameters](../include/nil/blueprint/zkevm_bbf/ethereum_l1_proof.hpp) · [Keccak child parameters](../test/zkevm_bbf/ethereum_l1_storage_vm/ethereum_l1_native_keccak.cpp) · [FRI prover and verifier](../../zk/include/nil/crypto3/zk/commitments/detail/polynomial/basic_fri.hpp)

For legacy FP4 proofs, Crypto3’s sequential transcript converts one Keccak digest to an integer, reduces it modulo the BabyBear prime and embeds it as `(a,0,0,0)`. A single algebraic challenge therefore has at most 30.91 bits of support. Even a uniformly sampled FP4 challenge would have only 123.63 bits of support. This matters for single-challenge polynomial identities and lookup compression. Additional FRI query positions do not independently repeat those checks. The opt-in `babybear_fp8` field has 247.26 bits of field capacity. Its versioned transcript rejection-samples all eight coordinates. The native FP8 Keccak child carries a distinct proof tag. Existing FP4 proofs retain their original sampler. [Field definitions](../../algebra/include/nil/crypto3/algebra/fields/babybear/base_field.hpp) · [Extension embedding](../../algebra/include/nil/crypto3/algebra/fields/detail/element/fpn.hpp) · [Fiat–Shamir samplers](../../zk/include/nil/crypto3/zk/transcript/fiat_shamir.hpp)

The 128-bit target applies to the probability of accepting an invalid full aggregate. Budget the sum of child-verifier errors, recursive-verifier errors, cross-proof linkage errors and commitment and Fiat–Shamir security terms at or below `2^-128`. For example, an equal division among the 29 children of the fixed storage-write path requires `128 + log2(29)` bits per child, which rounds up to 133, before reserving budget for recursion and linkage. A degree-`d` identity at a uniform point over a field of size `q` can consume up to `d/q` per comparison. Qualification requires the exact circuit degree and batch counts, recursion depth and fan-out, transcript and hash assumptions, and an applicable concrete FRI/LPC bound for each level. The proof regressions and FP8 sampler do not establish that bound. [Fixed-path composition](../test/zkevm_bbf/ethereum_l1_storage_vm/native_block.py)

The release calculation also needs a stated adversary model. Report the information-theoretic error of the interactive checks separately from the work and random-oracle queries allowed to a Fiat–Shamir adversary. Hash collision resistance expressed as a work factor and statistical error expressed as a probability have different units. Concrete noninteractive FRI analyses distinguish proven bounds from conjectured proximity estimates and account for the adversary’s oracle queries. Applying such a theorem requires matching the actual transcript, field, code rate and query algorithm. [Fiat–Shamir Security of FRI and Related SNARKs](https://eprint.iacr.org/2023/1071) · [On the Concrete Security of Non-interactive FRI](https://eprint.iacr.org/2024/1161)

For the archived Paris block at height 16,899,880, settlement uses 512 padded rows and a 2,048-point FRI domain. The FP8 body uses eight Keccak permutations, 16,384 padded rows and a 65,536-point domain. At rate $1/4$ and correlated-agreement parameter $m=3$, Appendix A of the Placeholder paper gives the query term $(7/12)^q$. It is about $2^{-49.77}$ for the 64-query profile and $2^{-149.30}$ for the 192-query candidate. Under the paper’s uniform-challenge assumption, its other two FRI terms sum to about $2^{-216.94}$ for the settlement domain and $2^{-200.60}$ for this body domain. The bundle permits up to 16 settlements sharing one FRI. The caller caps body permutations, and BabyBear’s base-field roots of unity cap its radix-two FRI domain at $2^{27}$ points, or $2^{25}$ padded rows at this rate. At that algebraic ceiling the same two FP8 terms sum to about $2^{-178.60}$. A 192-query profile would still need to account for BN254 digest reduction, LPC batching, the Placeholder identities, the two-child composition and the adversary’s Fiat–Shamir query budget. [Placeholder soundness estimates, Appendix A](https://cms.nil.foundation/uploads/placeholder_reasearch_2023_c5cd673c14.pdf#page=31) · [Archived bundle test](../test/zkevm_bbf/ethereum_l1_settlement_bundle.py) · [BabyBear domain parameters](../../algebra/include/nil/crypto3/algebra/fields/arithmetic_params/babybear.hpp)

In the 512-row settlement circuit, the five LPC batches contain 39, 18, 20, 10 and 1 polynomials. Their opening counts are 43, 18, 22, 10 and 1. Together with 39 fixed-column checks, each child therefore uses 133 successive powers of the shared batching challenge. With 16 children and distinct evaluation points, the highest exponent is 2,127. For a fixed nonzero error polynomial of that degree, one independent uniform 256-bit Keccak digest reduced modulo BN254 Fr gives a cancellation probability of at most $6\cdot2127/2^{256}$, about $2^{-242.36}$. Evaluation-point collisions, adaptive transcript queries, the PLONK identities and FRI need separate bounds. The public-code settlement key adds a three-outcome constraint and requires its own circuit and opening-count analysis. [Batch construction](../include/nil/blueprint/zkevm_bbf/ethereum_l1_transfers_dfri.hpp) · [LPC opening schedule](../../zk/include/nil/crypto3/zk/commitments/polynomial/lpc.hpp)

## Prove and verify a pinned Nil refund block

Build `blueprint_nil_execution_block` for the whole regular-shard refund profile. The native CLI uses BN254 Placeholder with Keccak commitments, 64 FRI queries, fourfold domain expansion and no grinding. The prover reads the two SSZ headers, block body and account openings. Verification requires the accepted proposal, expected shard and block identities, chain gas-price scale, independently selected layout and proof. The layout records the parent outbound count, refund creation modes and trie topology. The verifier derives the forwarded transaction shapes directly from the accepted proposal. Its supported capacities are 16 refund records, 16 forwarded records of up to 4,096 bytes each, and 32,768 padded rows. The standard proof encoding permits up to 255 polynomials in each opening batch. The circuit also checks these shapes against the headers and account roots.

For the three-refund Go fixture, run the following from the Crypto3 root. The fixture contains the public proposal fields alongside the prover witness, so the first command can read both from that file. A verifier can use a separate proposal JSON with `proposal_parent_height`, `proposal_parent_hash`, `proposal_main_chain_hash`, `shard_hashes`, `proposal_inbound` and `forwarded`.

```sh
cmake --build build --target blueprint_nil_execution_block
tool=build/libs/blueprint/test/zkevm_bbf/blueprint_nil_execution_block
data=libs/blueprint/test/zkevm_bbf/data/nil_execution_block
witness="$data/multiple_refunds_block.json"
layout="$data/multiple_refunds_block.layout"
parent=0001a284e54d042d2998d373444cc8e53b46d2ca39a70d22d1b4dfc20e0509c6
child=0001b300be34605253b3932969925a3647f00c78c323ea3e16a78a85cfb170f4
"$tool" prove "$witness" "$witness" 1 "$parent" "$child" 0.5 "$layout" block.proof
"$tool" verify "$witness" 1 "$parent" "$child" 0.5 "$layout" block.proof
```

For the experimental 192-query profile, use the same trusted layout, proposal, shard, gas scale and independently authenticated block hashes. The 192-query verifier requires a versioned `C3NILBLK` proof header followed by version byte 1 and query byte 192. It selects a Nil-specific transcript that absorbs LPC opening claims and the final FRI polynomial before sampling uniform radix-two query positions. The candidate file limit is 48 MiB. The ordinary commands retain their existing 64-query proof format and 16 MiB limit. The 192-query profile still requires an end-to-end soundness analysis.

```sh
"$tool" prove-192 "$witness" "$witness" 1 "$parent" "$child" 0.5 "$layout" block-192.proof
"$tool" verify-192 "$witness" 1 "$parent" "$child" 0.5 "$layout" block-192.proof
```

For another accepted block, the `profile` command writes a candidate layout from the same witness, proposal and chain arguments as `prove`. The verifier selects and retains its expected layout separately. Run `cmake --build build --target check_nil_execution_block` to exercise the circuit regressions and the three-refund cross-process proof. The isolated verifier test receives a public-only proposal and rejects altered block identities, reordered refunds, a different occupied trie path and malformed proof files. For the same three-refund block, the 64-query proof was 2,082,419 bytes and the 192-query proof was 6,222,461 bytes. A separate proof for a new recipient that split a compact trie branch was 1,928,151 bytes. [Typed proof API](../include/nil/blueprint/zkevm_bbf/nil_execution_block_proof.hpp) · [Native command](../test/zkevm_bbf/nil_execution_block_driver.cpp) · [Cross-process regression](../test/zkevm_bbf/nil_execution_block_cli.py)

## Nil block bodies at d67cbbe

The block-body circuit uses the Nil Go node at `d67cbbe8e86d8703f29f2bdb26e106912ae78c01`. Its public statement is the 572-byte SSZ encoding of `BlockData`, one byte per field element. The generated codec puts the inbound root at byte 72, the outbound root at 104, the little-endian uint64 outbound count at 136 and the receipt root at 144. The gas-price offset at 536 points to the 32-byte value starting at 540. The enclosing signed `Block` has a different encoding. [Node block type and hash](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/internal/types/block.go) · [BlockData layout](../include/nil/blueprint/zkevm_bbf/types/nil_block_data.hpp)

The BN254 component accepts the three ordered lists of private record bytes. Each trie key is an eight-byte little-endian index. The trie uses Nil's tagged SSZ leaf, extension and branch encodings. Nodes shorter than 32 bytes are inlined. Longer nodes, including exactly 32-byte nodes, use the node's width-17 iden3 Poseidon hash over BN254 Fr. The empty root is 32 zero bytes. The circuit proves the permutation, byte packing and canonical field-element serialization at every hashed node. It compares all 32 bytes of each computed root against the corresponding public header field. [Body circuit](../include/nil/blueprint/zkevm_bbf/big_field/circuits/nil_body_roots.hpp) · [Node MPT](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/internal/mpt/mpt.go)

The receipt at each inbound index contains the sharded transaction ID. For internal transactions the hash preimage is the full SSZ transaction. For external transactions the node projects the record onto its signed `ExternalTransaction` encoding. In both cases the destination shard replaces the first two hash bytes. Signature bytes enter the hash. Validating authorization to execute the transaction is a separate execution obligation. [Node transaction hash](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/internal/types/transaction.go)

The circuit constrains receipt offsets, contiguous outbound ranges, and the block's outbound count. The node appends topology-generated messages after the receipt-associated prefix. The circuit shape specifies the length of that suffix. A block execution proof must authenticate which messages the topology produced. For each receipt the circuit hashes every log address and topic, extracts the three 11-bit Bloom indices, and checks membership in both directions between those indices and the set bits. The header Bloom is the bitwise OR across receipts. [Receipt checks](../include/nil/blueprint/zkevm_bbf/big_field/subcomponents/nil_receipt_summary.hpp) · [Bloom checks](../include/nil/blueprint/zkevm_bbf/big_field/subcomponents/nil_receipt_bloom.hpp) · [Node block builder](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/internal/execution/state.go)

The proving and verification keys depend on the numbers of records, transaction flags, SSZ field lengths and topology suffix length. A verifier expecting a body proof selects the trusted `nil_body_roots` key and FRI configuration for the agreed shape. The BabyBear header component exposes the same 572 public bytes and proves a different statement. A parent circuit can consume the body's three ordered vectors of constrained byte cells. Binding the transaction and receipt bytes to actual execution and the complete state transition remains a separate integration task. [BabyBear header component](../include/nil/blueprint/zkevm_bbf/small_field/circuits/nil_block_roots.hpp)

The checked-in Go generator uses the pinned node's serializers, tree builder and root reader. The vectors cover 0, 1, 3 and 17 entries in each trie. To exercise the BN254 proof after building the Blueprint tests, run `blueprint_zkevm_bbf_nil_body_roots_test -- --proof`. The test's proof parameters are for regression runs. [Fixture generator](../test/zkevm_bbf/data/nil_roots/generate.go) · [Integration test](../test/zkevm_bbf/nil_body_roots.cpp)

## Execution layout and extensions

### Shared opcode implementations

BN254 compact, BN254 wide and BabyBear consume the same native EVM trace. The common registry maps opcode bytes to the backend’s BBF components. Each executor supplies its own state view and read/write encoding. BN254 packs a word into two 128-bit halves. BabyBear uses sixteen 16-bit limbs. The protocol and the enabled tables determine which instructions can execute. Ethereum Paris treats PUSH0 as invalid. [Registry](../include/nil/blueprint/zkevm_bbf/opcodes/common_registry.inc) · [Opcode interface](../include/nil/blueprint/zkevm_bbf/opcodes/abstract_opcode.hpp)

| Opcode family | Common implementation | Layout-specific work |
| --- | --- | --- |
| Stack and byte operations | PUSH immediates, DUP and SWAP indices and ordering, POP, BYTE, NOT, ISZERO, SIGNEXTEND and bytewise logical operations | Packed or limb-wise stack records and local range checks |
| Arithmetic, comparisons and shifts | Native word operations, fixed-price state transitions, and shift selection | Carry and quotient bounds, partial products, comparison limbs, EXP lookups and row counts |
| Control flow, memory and copies | Branch transitions, stack and memory access order, calldata reads and copy pricing | Bytecode identity, byte or word memory accounting, read/write lookup rows and authenticated copy tables |
| ADDRESS and CALLVALUE | Context read, 256-bit stack write, gas and stack bounds, and frame continuity | Context and stack record encodings, gas bounds and globally checked scratch columns |
| SLOAD and SSTORE | Slot and access-list witness, warm/cold pricing, clean/dirty write pricing and state transitions | Key/value encoding, equality checks and publication to the authenticated storage circuit |
| KECCAK256 and LOG0–LOG4 | Full-width stack inputs, empty-input behavior, memory bounds, stack effects, gas and read/write counts | Memory expansion in each layout, hash/copy records, topics and the authenticated receipt log table |
| STOP, RETURN and REVERT | End-of-code handling, frame depth, halt destination, rollback counts, call status and return length | Bytecode lookup, copy and state table encodings, memory units and gas decomposition |

The BN254 compact and wide frontends select the same limb-based relation as BabyBear when given an authenticated call profile. The profile proves the bytecode, frame entry and restoration, memory copies and RW chronology together. BN254’s ordinary packed constructors retain their original layouts and reserve the frame selectors. The public Paris block evaluator and Nil block verifier have their own statements and keys. [BN254 frame profile](../include/nil/blueprint/zkevm_bbf/opcodes/authenticated_call_profile.hpp) · [Direct call regressions](../test/zkevm_bbf/opcodes/authenticated_call.cpp)

Nil enables MCOPY at byte `0x5e`. Paris excludes it from instruction execution and allows the same byte in PUSH data and unreachable code. The byte-copy table reads every source byte before writing any destination byte, including when the ranges overlap. The gas charge is 3 plus 3 per 32-byte word copied, rounded up, plus expansion to cover both ranges. A zero-length copy ignores both 256-bit offsets. For BabyBear, select a Nil profile with more than one copy row and capacity for the header, bytes and padding. Nonempty source and destination ranges must fit in the 4 MiB prover memory bound. The executor bounds gas to 26 bits and RW counters to 25 bits. The Hardhat input generator accepts a protocol selector and checks the supplied step trace against replay. [Pinned Nil traces](../test/zkevm_bbf/data/mcopy/nil.json) · [ParisVM replay](../test/zkevm_bbf/data/mcopy/paris.py) · [Hardhat loader tests](../test/zkevm_bbf/opcodes/hardhat_mcopy.cpp)

SIGNEXTEND interprets a selected byte of `0x80` as negative on both fields. The common opcode adds local U16 and byte lookups when its scratch cells fall outside an executor’s globally checked columns. CALLVALUE binds both halves of a BN254 word to the same context read and stack write. The regression changes each record independently. [SIGNEXTEND](../include/nil/blueprint/zkevm_bbf/opcodes/signextend.hpp) · [CALLVALUE tests](../test/zkevm_bbf/opcodes/context_word.cpp)

The execution-key tests rebuild verification keys with Crypto3, compare their fingerprints to the checked-in manifest, and verify fresh proofs in separate processes. The tests write keys and proofs to temporary directories. The BabyBear setup API also accepts custom capacities and public inputs. [Execution key tests and regeneration](../test/zkevm_bbf/execution_keys/README.md)

Run the shared-opcode regressions from the Crypto3 root using a build configured with `BUILD_TESTS=ON` and `BLUEPRINT_BUILD_OPTIONAL_TESTS=ON`.

```sh
cmake --build build --target blueprint_zkevm_bbf_opcodes_context_word_test blueprint_zkevm_bbf_opcodes_arithmetic_shared_test blueprint_zkevm_bbf_opcodes_arithmetic_bounds_test blueprint_zkevm_bbf_opcodes_signextend_bounds_test
ctest --test-dir build -R 'opcodes_(context_word|arithmetic_shared|arithmetic_bounds|signextend_bounds)' --output-on-failure --no-tests=error
```

The small-field executor assigns each instruction the number of rows reported by its component. For example, ADDMOD occupies six rows. The circuit selects gates using a column for each opcode enabled by the configuration. The maximum opcode height is a layout bound used for padding and rotations. Budgets for Keccak blocks, exponentiation steps, copy events and RW rows are proving capacities. Exceeding one of these capacities must cause a larger circuit to be selected or proving to fail. The EVM++ gas schedule determines whether execution runs out of gas.

A protocol extension such as a 64-bit instruction needs an agreed byte encoding, stack inputs and outputs, gas rule, error behavior, and activation rule. Extend instruction-boundary decoding, the executable registry, trace generation, stack/RW constraints and exceptional-halt metadata together. The internal transition numbers above 255 are reserved for the prover's trace. Introducing a multibyte instruction requires a matching bytecode table rule so that a jump or instruction fetch cannot address an immediate as a separate opcode. The current circuits retain the checkout's existing instruction encodings. [Opcode enum](../include/nil/blueprint/zkevm_bbf/types/opcode_enum.hpp) · [Execution layout](../include/nil/blueprint/zkevm_bbf/small_field/circuits/zkevm.hpp)

## Body proof measurements

The one-entry Go fixture contains one signed inbound transaction, one internal outbound transaction and one receipt with a log and topic. Its BN254 Fr proof uses 2,048 padded rows, 34 witness columns, 18 constant columns, one public-input column and 63 selectors. The underlying Poseidon S-box has degree five. The proof uses Placeholder LPC/FRI with binary Merkle commitments and a Keccak-256 transcript. The verifier takes the block hash and shard from the caller, hashes the canonical public header and constructs the same 572 field elements used by the circuit. [Verifier statement](../include/nil/blueprint/zkevm_bbf/types/nil_block_hash.hpp)

| FRI test parameters | Public preprocessing | Proving | Verification |
| --- | ---: | ---: | ---: |
| Lambda 9, blowup 4, grinding 0 | 1.29 s | 4.52 s | 26.9 ms |
| Lambda 40, blowup 8, grinding 8 | 2.30 s | 6.45 s | 74.4 ms |

Times are medians of three runs per configuration on a shared arm64 macOS machine with Clang 20.1.8 and `-O1`. Both settings used FRI step 1 and at most ten quotient polynomial chunks. These measurements cover the body proof. They exclude execution, state updates and recursion. To reproduce them, set `NIL_CO3_TEST_TIMINGS=1` and run the body proof test with `-- --proof`. The second configuration also sets `NIL_CO3_TEST_LAMBDA=40`, `NIL_CO3_TEST_LOG_BLOWUP=3` and `NIL_CO3_TEST_GRINDING_BITS=8`. The default body test includes the 17-entry fixture at 32,768 padded rows. CTest also runs the `-- --proof` variant, which generates proofs for the one-entry and 17-entry fixtures and verifies them against the Go headers. [Test and workload](../test/zkevm_bbf/nil_body_roots.cpp)

Each recursion level needs verifier-circuit measurements and an error allocation within the 128-bit aggregate target. The two configurations above provide test data for the body level. Neither is a production security recommendation.

The 17-entry fixture includes 17 inbound transactions, 17 outbound transactions and 17 receipts. One run with lambda 9, blowup 4 and grinding disabled took 28.2 s for public preprocessing, 125.8 s for proving and 91.3 ms for verification. The same proof failed verification against an altered receipt root.

The separate BabyBear-FP4 execution test for a 70-byte root program included a second authenticated program of equal length. It used 755 witness columns and 4,096 padded rows. One run at the default test settings took 143.6 s to prove and 65.3 ms to verify. The verifier rejected an altered public digest. The circuit also rejected the digest of the other valid program and a changed program length. [Selected execution test](../test/zkevm_bbf/opcodes/selected_storage.cpp)

## Nil account and storage proofs

`BlockData.SmartContractsRoot` starts at byte 40. Nil keys the account trie by the 20-byte account address left-padded to 32 bytes. The value is a 205-byte SSZ `SmartContract`. Its storage root begins at byte 85. The storage trie uses the raw 32-byte slot key and a 32-byte little-endian `Uint256` value. The account and storage proof components constrain the selected branch, extension and leaf path, the SSZ framing, and every node hash back to the public root. The path geometry is fixed by the verifier key. The membership statement covers an existing key. It distinguishes an explicit stored zero from an absent key. [Node account commit](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/internal/execution/account_state.go) · [Membership circuit](../include/nil/blueprint/zkevm_bbf/big_field/circuits/nil_state_membership.hpp)

For a replacement of an existing storage slot, the circuit authenticates the account and slot against the before and after roots. It equates all bytes outside the selected child references, slot value and account storage-root field. This preserves sibling subtrees and other account metadata. The 180 public bytes are the two state roots, address, raw slot, old value and new value, in that order. When that replacement accounts for the complete difference between consecutive headers, the verifier helper checks their sharded block hashes, parent link and height before extracting the roots. [Replacement circuit](../include/nil/blueprint/zkevm_bbf/big_field/circuits/nil_storage_replacement.hpp) · [Verifier inputs](../include/nil/blueprint/zkevm_bbf/types/nil_block_hash.hpp)

The batch circuit chains ordered replacements through shared intermediate state roots. Its public input consists of the two 32-byte endpoint roots followed by one 116-byte change per write. An empty batch requires equal roots. The verifier selects a trusted key fixing the number and ordered shapes of the paths and passes that count to `nil_verified_storage_batch_inputs`. The count check also distinguishes an omitted all-zero tuple from the verifier's zero padding. Tests prove empty and two-write batches and reject reordered or disconnected updates. [Batch circuit](../include/nil/blueprint/zkevm_bbf/big_field/circuits/nil_storage_batch.hpp) · [Integration tests](../test/zkevm_bbf/nil_storage_replacement.cpp)

General execution requires witnesses for account and slot creation, deletion and metadata changes, including the set of slots Nil caches and materializes on commit. It also requires ordered, complete accounting of updates after rollback. An RLP/Keccak Ethereum account proof has a different leaf encoding, key derivation and hash from the Nil state proof. [Node MPT update rules](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/internal/mpt/mpt.go) · [Generated membership and update fixtures](../test/zkevm_bbf/data/nil_state_proofs/generate.go)

## Pinned Nil replay adapter

Blueprint follows the [Nil replay adapter](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/services/synccommittee/prover/tracer/tracer.go) at revision `d67cbbe`. Blueprint uses the in-tree Marshalling library to exchange MPT replacement traces.

The adapter replays a non-genesis block with the previous block's height and current decoded block's timestamp. The Blueprint verifier helper checks both block identities, the parent hash and the height increment before constructing that execution context. For example, replaying block 42 on block 41 supplies NUMBER = 41. EVM++ continues to push the context supplied by its loader. The standalone EVM++ public-input helper also supports a caller-authenticated context. [Verified replay context](../include/nil/blueprint/zkevm_bbf/types/nil_replay_context.hpp)

The replay adapter skips errored inbound transactions and rejects response transactions. It converts fee credit to call gas using the decoded block's gas price and initializes the replay VM with `DefaultGasPrice`. Live node execution and replay obtain time differently at this revision. A verifier claiming live block execution must account for these differences and authenticate every transaction and its result. The `trace_idx` field associates files from one run. It is session metadata and cannot authenticate the execution trace against a public header. [Replay transaction handler](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/services/synccommittee/prover/tracer/state_db.go) · [Serialization](https://github.com/NilFoundation/nil/blob/d67cbbe8e86d8703f29f2bdb26e106912ae78c01/nil/services/synccommittee/prover/tracer/serialization.go)

For the opt-in NUMBER/TIMESTAMP execution profile, construct the verifier input from the expected block identities and the shared RLC challenge.

```cpp
auto context = nil_verified_replay_block_context(parent_ssz, parent_hash,
                                                  block_ssz, block_hash, shard);
auto expected_execution = context.public_inputs<proof_field>(challenge);
```

Pass `expected_execution` to the verifier overload that checks explicit public inputs. Select the execution key for the public block-context profile and, when applicable, the selected-slot layout. The body proof uses `nil_verified_block_public_inputs` with that same header. Supply expected hashes and shard from an authenticated block source. The height and time can coincide across blocks. Associating an execution with that particular body still requires bindings for the transaction, executed code, state updates and outcome.

### Nil MPT trace format

Use `encode_nil_mpt_trace` and `decode_nil_mpt_trace` for the versioned `NMT1` binary format. Older trace files require re-encoding. The node's SSZ records and Set proofs retain their original bytes. The [Go fixture generator](../test/zkevm_bbf/data/nil_mpt_trace/generate.go) shows how a producer can write this format directly.

1. Write the four ASCII bytes `NMT1`, the little-endian 64-bit trace index and the 20-byte account address.
2. Write exactly one account update followed by one storage update. Each update contains a 32-byte reported key, two 32-byte roots in before/after order, the two SSZ values in that same order, and the node's encoded Set proof. Each account record occupies 205 bytes and each slot value occupies 32 bytes.
3. Each Set proof contains the little-endian 32-bit operation code 1, the key width byte 32, the actual 32-byte key, a one-byte path depth and the tagged SSZ nodes from root to leaf. Each node has a little-endian 32-bit length prefix. The decoder accepts 1–65 nodes per path and at most 585 bytes per node. It rejects trailing bytes.

Pass the decoded trace to `nil_storage_replacement_from_trace<Field>`. The loader accepts a zero reported key from the pinned tracer and checks any nonzero key against the proof. It authenticates the post-update path, reconstructs the earlier path from the previous value, checks both endpoint roots and constructs the replacement circuit witness. An insertion requires an absence proof and fails this replacement check. [Marshalling types](../include/nil/blueprint/zkevm_bbf/types/nil_mpt_trace.hpp) · [Trace loader](../include/nil/blueprint/zkevm_bbf/loaders/nil_mpt_trace.hpp) · [Round-trip and proof tests](../test/zkevm_bbf/nil_mpt_trace.cpp)

The linked-header fixture installs a 70-byte program in the parent account. It clears an existing slot containing `0x1234`, reads the slot, and stops. The following test binaries exercise the three separate statements with real Placeholder proofs. The account proof uses the pre-state header. The replacement proof uses both headers. The execution proof uses the replay context, the same storage change, and the same program identity. The fixture supplies the agreed code length. [Go fixture generator](../test/zkevm_bbf/data/nil_state_proofs/generate.go) · [Execution test](../test/zkevm_bbf/opcodes/selected_storage.cpp)

```sh
blueprint_zkevm_bbf_nil_state_membership_test --run_test=nil_state/go_account_code_and_membership -- --proof
blueprint_zkevm_bbf_nil_storage_replacement_test --run_test=nil_state/go_existing_storage_replacement -- --proof
blueprint_zkevm_bbf_opcodes_selected_storage_test --run_test=singleton_root_account_executes_its_public_code -- --proof
```
