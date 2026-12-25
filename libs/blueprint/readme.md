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

Python 3.9 or newer enables the cross-process proofs and execution key tests.
The independent Ethereum trie comparison also uses `rlp`, `trie` and
`eth_hash` with a Keccak backend. The Nil MPT trace test uses the in-tree
Marshalling library. The compact VM trace is checked in. The separate historical
test stays disabled until `test/zkevm_bbf/data/vmtrace` is available at
configure time. The fixed-size benchmark sweep, the 17-entry Nil fixture
(`NIL_CO3_TEST_FULL_BLOCK=1`) and per-component `--proof` variants remain
opt-in except for the proof tests registered in CTest.

See [zkEVM execution and block proofs](docs/zkevm.md) for the Ethereum L1
and Nil proof suites, fixtures, and supported operations.

To build and run the zkEVM suite, including in an older build tree, use

```sh
cmake -S . -B build -DBUILD_TESTS=ON -DBLUEPRINT_BUILD_OPTIONAL_TESTS=ON
cmake --build build --target blueprint_zkevm_tests --parallel 4
ctest --test-dir build -R '^blueprint_zkevm_bbf_' --parallel 4 --output-on-failure --no-tests=error
```
