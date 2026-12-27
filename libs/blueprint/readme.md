# Blueprint

Blueprint builds PLONK and R1CS circuits and witness assignments for
Crypto3's [zero-knowledge proof systems](../zk/). A component defines
constraints and computes the witness values that satisfy them.

Follow the [repository setup instructions](../../README.md#clone-and-build)
and run the commands below from the repository root. To use Blueprint in
a CMake project that already includes Crypto3, link the header-only target:

```cmake
target_link_libraries(my_target PRIVATE crypto3::blueprint)
```

## R1CS circuits

Use `nil::blueprint::r1cs::circuit_builder` to define a circuit and generate
both its constraints and its witness. The [R1CS guide](docs/r1cs_builder.md)
starts with a checked byte sum and covers field expressions, Boolean logic,
and fixed-width unsigned arithmetic. The [constraint counts](docs/r1cs_constraint_counts.md)
give the cost of individual operations and complete circuits.

## PLONK examples

```sh
cmake -S . -B build -DBUILD_EXAMPLES=ON
cmake --build build/libs/blueprint/example --parallel 2
build/libs/blueprint/example/blueprint_plonk_addition_component_example
build/libs/blueprint/example/blueprint_test_component_example
build/libs/blueprint/example/blueprint_curves_example
```

- [Field addition](example/plonk/addition_component.cpp) places two inputs
  in a public input column and computes their sum in a witness column.
- [Component composition](example/test_component.cpp) connects multiplication
  and addition across four rows to evaluate `x³ + x + 5`.
- [Curve addition](example/curves.cpp) compares a circuit's output with
  native Pallas point addition.

Each executable checks its result and the circuit constraints. These checks
run locally and do not generate a proof.

## Witness layouts

Pass `nil::blueprint::witness_layout::flexible` or `fixed<N>` as the last
template argument to choose how a component uses witness columns. A fixed
layout uses the first `N` entries of the supplied column mapping, including
when the enclosing circuit is wider. A flexible layout packs cells according
to the columns available to the component.

The [PLONK verifier components](include/nil/blueprint/components/systems/snark/plonk/verifier)
default to a flexible layout. Both verifiers pass the selected layout to their
children. The addition, multiplication and negation components share
[`batch_arithmetic.hpp`](include/nil/blueprint/components/systems/snark/plonk/verifier/batch_arithmetic.hpp).
BBF [non-native multiplication](include/nil/blueprint/bbf/components/algebra/fields/non_native/multiplication.hpp)
also defaults to a flexible layout and needs at least three columns per chunk.

```cpp
namespace bp = nil::blueprint;
using Layout = bp::witness_layout::fixed<15>;
using Verifier = bp::components::plonk_dfri_verifier<Field, Layout>;
using Swap = bp::components::plonk_swap<Field, Layout>;
using Batch = bp::components::plonk_additions<Field>;
using Product = bp::bbf::components::multiplication<Field, stage, NonNativeField, Layout>;
```

### Poseidon

The [PLONK component](include/nil/blueprint/components/hashes/poseidon/plonk/poseidon.hpp)
and [BBF component](include/nil/blueprint/bbf/components/hashes/poseidon/plonk/poseidon.hpp)
accept a witness layout as their last template argument. The hash policy controls
the permutation and byte encoding independently of cell placement. The
[Nil byte policy](docs/zkevm.md#nil-byte-policy) lives with the zkEVM types.

```cpp
#include <nil/blueprint/zkevm_bbf/types/nil_byte_policy.hpp>

namespace bp = nil::blueprint;
using Fixed = bp::components::poseidon<System, Field, bp::witness_layout::fixed<15>>;
using Flexible = bp::components::poseidon<System, Field, bp::witness_layout::flexible>;
using Bytes = bp::bbf::components::poseidon<BN254Field, stage, bp::bbf::nil_byte_policy>;
```

PLONK Poseidon defaults to 15 columns, which fit five three-word states per row.
The flexible layout packs as many complete states as the supplied columns allow.
BBF uses automatic allocation for three-word states by default. Nil's 17-word
permutation defaults to 34 witness columns and 17 constant columns, with one
round per row. An explicit layout also applies to every frame of a byte hash.

## Tests

Use a build without `NDEBUG` so that assertions run. With the default Unix
Makefiles generator, build and run only the Blueprint tests with:

```sh
cmake -S . -B build -DBUILD_TESTS=ON
cmake --build build/libs/blueprint/test --parallel 4
ctest --test-dir build -L '^crypto3-blueprint$' --parallel 4 --output-on-failure
```

Fresh test builds include the core, R1CS, BBF, non-native, PLONK and zkEVM
suites. The zkEVM suite generates real proofs and can take hours. Set
`-DBLUEPRINT_BUILD_OPTIONAL_TESTS=OFF` for just the core and R1CS suites.
Older CMake caches retain their previous value until explicitly changed.

### Placeholder verifier

[`plonk_verifier`](include/nil/blueprint/components/systems/snark/plonk/verifier/verifier.hpp)
derives its challenges in circuit from the verification key and the proof
commitments. It checks the source public inputs, gate constraints, permutation
products and log-derivative lookups against the same openings verified by dFRI.
The eight weighted identities must equal the vanishing polynomial times the
recombined quotient at the evaluation challenge. The verifier supports binary
FRI rounds without grinding.

Pass the source public input columns as the fourth argument to
`placeholder_proof_wrapper`. The circuit uses the lengths declared in the
source constraint system, or the full domain size when lengths are unspecified.
Short columns are zero-padded. Reserve `plonk_verifier::max_batch_selectors`
additional selectors when allocating the assignment table and finalize both
component and constant batches after generating the circuit and assignments.

The default `blueprint_verifiers_placeholder_verifier_test` reads a
[four-leaf Poseidon Merkle tree proof](test/verifiers/placeholder/data/merkle_tree_poseidon)
on Pallas. The circuit, common data and proof use binary big-endian Marshalling.
The test compares Blueprint with the native verifier across fixed and flexible
layouts. It also generates small proofs for split permutations, rotated columns,
public inputs and lookups. The combined gate, permutation and lookup case
generates and verifies an outer Placeholder proof of the verifier circuit.
Negative cases change source relations while keeping the proof intact, or
change individual opening claims. The inner proofs use two FRI queries to
keep the suite fast.

After a wire format or protocol change, regenerate the three files together
from the repository root using the same build tree.

```sh
cmake --build build --target blueprint_generate_merkle_tree_poseidon blueprint_verifiers_placeholder_verifier_test
build/libs/blueprint/test/blueprint_generate_merkle_tree_poseidon libs/blueprint/test/verifiers/placeholder/data/merkle_tree_poseidon
ctest --test-dir build -R '^blueprint_verifiers_placeholder_(dfri_)?verifier_test$' --output-on-failure --no-tests=error
```

### zkEVM and MPT tests

Python 3.9 or newer enables the cross-process proofs and execution key tests.
The independent Ethereum trie comparison also uses `rlp`, `trie` and
`eth_hash` with a Keccak backend. The Nil MPT trace test uses the in-tree
Marshalling library. The compact VM trace is checked in. The separate historical
test stays disabled until `test/zkevm_bbf/data/vmtrace` is available at
configure time. The fixed-size benchmark sweep and per-component `--proof`
variants outside CTest remain opt-in.

The default MPT tests cover the [generic trie algorithms](../containers/README.md#merkle-patricia-tries)
and [Blueprint's Nil and Ethereum policies](docs/zkevm.md#shared-merkle-patricia-tries).
They check state witnesses and ordered roots, including proofs for the
17-entry Nil fixture. To build and run just these tests, use

```sh
cmake --build build --target check_zkevm_mpt --parallel 4
```

See [zkEVM execution and block proofs](docs/zkevm.md) for the Ethereum L1
and Nil proof suites, fixtures, and supported operations.

To build and run the zkEVM suite, including in an older build tree, use

```sh
cmake -S . -B build -DBUILD_TESTS=ON -DBLUEPRINT_BUILD_OPTIONAL_TESTS=ON
cmake --build build --target blueprint_zkevm_tests --parallel 4
ctest --test-dir build -R '^blueprint_zkevm_bbf_' --parallel 4 --output-on-failure --no-tests=error
```
