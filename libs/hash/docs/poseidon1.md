# Poseidon1, Poseidon2, and Sponge Construction {#hashes_poseidon1}

@tableofcontents

This page describes the standard Poseidon1 implementation, the currently supported Poseidon2 instance, and the shared
sponge construction used by both.

## Implementation Map

The implementation is split across these headers:

|File|Purpose|
|----|-------|
|`detail/poseidon1/poseidon1_policy.hpp`|Poseidon1 policy, field/state/rate/digest definitions, and policy concept.|
|`detail/poseidon1/poseidon1_permutation.hpp`|Dense Poseidon1 permutation.|
|`detail/poseidon1/poseidon1_optimized_permutation.hpp`|Optimized Poseidon1 permutation equivalent to the dense one.|
|`detail/poseidon1/poseidon1_constants_data.hpp`|Selects the dense MDS matrix and round constants for each policy.|
|`detail/poseidon1/poseidon1_grain_constants.hpp`|Generates the width-17 tables from the original Poseidon Grain parameter stream.|
|`detail/poseidon1/poseidon1_constants.hpp`|Dense constants adapter.|
|`detail/poseidon1/poseidon1_optimized_constants.hpp`|Optimized constants derived from dense constants.|
|`detail/poseidon2/poseidon2_policy.hpp`|Poseidon2 policy and policy concept.|
|`detail/poseidon2/poseidon2_permutation.hpp`|Poseidon2 permutation.|
|`detail/poseidon2/poseidon2_round_functions.hpp`|Poseidon2 round operations and linear layers.|
|`detail/poseidon2/poseidon2_constants.hpp`|Poseidon2 constants for the supported BN254 width-3 instance.|
|`detail/poseidon/poseidon_policy.hpp`|Shared Poseidon policy base and algorithm tags.|
|`detail/poseidon/poseidon_sponge.hpp`|Shared sponge construction and sponge mode aliases.|

Tests for the policies, Poseidon1 dense/optimized permutation equivalence, Poseidon2 reference vector, sponge modes,
digest output, and public wrappers are in `libs/hash/test/poseidon.cpp`.

## Public Hash API

The public hash wrappers are declared in `nil/crypto3/hash/poseidon.hpp`.

The default public Poseidon hash is standard Poseidon1:

```cpp
using hash_type = nil::crypto3::hashes::poseidon<policy>;
```

With a field-element policy, `poseidon<Policy>` and `poseidon1<Policy>` both use the optimized Poseidon1
permutation and Pad10 sponge construction. A byte-oriented application can supply its own policy to
`poseidon<Policy>`. Its `permutation_policy` selects the field permutation, and its
`construction<Permutation>` defines block processing and digest extraction.

Additional wrappers are available for explicit behavior:

|Wrapper|Permutation|Sponge mode|
|-------|-----------|-----------|
|`poseidon<Policy>`|optimized|Pad10 for field elements|
|`poseidon1<Policy>`|optimized|Pad10|
|`poseidon1_dense<Policy>`|dense|Pad10|
|`poseidon1_padding_free<Policy>`|optimized|padding-free|
|`poseidon2<Policy>`|Poseidon2|Pad10|
|`poseidon2_padding_free<Policy>`|Poseidon2|padding-free|

Example:

```cpp
using field_type = nil::crypto3::algebra::fields::alt_bn128_scalar_field<254>;
using policy = nil::crypto3::hashes::detail::poseidon1_policy<field_type, 128, 2>;
using hash_type = nil::crypto3::hashes::poseidon<policy>;

auto digest = nil::crypto3::hash<hash_type>(input);
```

## Poseidon1 Policy

The standard Poseidon1 policy is defined by `nil::crypto3::hashes::detail::poseidon1_policy`.

The policy parameters are:

|Parameter|Meaning|
|---------|-------|
|`FieldType`|Field used by the permutation and sponge. One sponge word is one field element.|
|`Security`|Security parameter used to select the Poseidon1 round count.|
|`Rate`|Number of field elements absorbed and squeezed per sponge block.|
|`Capacity`|Number of capacity field elements. The supported parameter sets use capacity `1`.|
|`DigestBits`|Requested digest size in bits. The policy rounds this up to whole field elements.|

The checked-in BN254 base-field instance is `poseidon1_policy<alt_bn128_base_field<254>, 128, 2>`. It has width `3`,
S-box power `5`, `8` full rounds, and `56` partial rounds. Its constants and reference vector were generated with
Plonky3.

The BN254 scalar-field policy `poseidon1_policy<alt_bn128_scalar_field<254>, 128, 16>` uses width `17`,
S-box power `5`, `8` full rounds and `68` partial rounds. The dense and optimized permutations share the
tables generated on first use. Both match the complete output state of iden3's `go-iden3-crypto` v0.0.16.

Protocols that specify their own input layout can call `hashes::poseidon<policy>::permutation_type::permute(state)`
directly.

The policy derives:

```cpp
word_bits = FieldType::value_bits
state_words = Rate + Capacity
block_words = Rate
digest_words = ceil(DigestBits / word_bits)
```

For compatibility, `DigestBits` defaults to `FieldType::value_bits`, so existing `poseidon1_policy<Field, Security,
Rate>` uses still return one field element.

If `digest_words == 1`, the digest type is `word_type`. If `digest_words > 1`, the digest type is
`std::array<word_type, digest_words>`.

## Output Limitation

The current sponge intentionally supports only:

```text
OUT <= RATE
```

Equivalently:

```cpp
digest_words <= block_words
```

`digest()` copies one squeezed rate block and converts its first `digest_words` elements into the digest. Supporting
larger outputs requires a multi-squeeze digest path.

Example over a 254-bit field:

```cpp
using policy = poseidon1_policy<field_type, 128, 2, 1, 256>;
```

This requests 256 digest bits. Since one field element has 254 bits, the policy derives:

```text
digest_words = 2
digest_type = std::array<word_type, 2>
```

## Poseidon1 Permutation

The standard dense permutation is `poseidon1_permutation<Policy>`.

It follows the original Poseidon1 round structure:

```text
RF / 2 full rounds
RP partial rounds
RF / 2 full rounds
```

Each dense round uses:

```text
AddRoundConstants -> S-box -> MDS
```

The optimized permutation is `poseidon1_optimized_permutation<Policy>`. It is algebraically equivalent to the dense
permutation, but rewrites the partial-round section so most partial rounds use sparse linear layers and scalar round
constants on state element `0`. The optimized constants are derived from the same dense MDS matrix and round constants.

## Poseidon2 Permutation

The standard Poseidon2 permutation is `poseidon2_permutation<Policy>`.

The currently checked-in public policy is:

```cpp
poseidon2_policy<nil::crypto3::algebra::fields::alt_bn128_scalar_field<254>, 128, 2>
```

This is the BN254 width-3 instance with rate `2`, capacity `1`, S-box power `5`, `8` external full rounds, and `56`
internal partial rounds. The permutation schedule is:

```text
initial external linear layer
RF / 2 initial external rounds
RP internal rounds
RF / 2 terminal external rounds
```

## Shared Sponge Construction

The shared sponge is defined by `nil::crypto3::hashes::detail::poseidon_sponge_construction`.

It is parameterized by:

```cpp
template<
    typename PolicyType,
    typename PermutationType,
    poseidon_sponge_absorb_mode AbsorbMode = poseidon_sponge_absorb_mode::overwrite,
    poseidon_sponge_padding_mode PaddingMode = poseidon_sponge_padding_mode::pad10>
class poseidon_sponge_construction;
```

`PolicyType` supplies field/state/rate/digest types. `PermutationType` supplies:

```cpp
PermutationType::permute(state)
```

This keeps the sponge independent from the concrete permutation. The same construction is used with dense Poseidon1,
optimized Poseidon1, and Poseidon2 permutations.

## Absorb Modes

Two absorb modes are implemented:

|Mode|Rate update|
|----|-----------|
|`overwrite`|`state[i] = input[i]`|
|`add`|`state[i] += input[i]`|

The named production aliases currently use overwrite mode:

```cpp
poseidon_pad10_sponge_construction
poseidon_padding_free_sponge_construction
```

The generic template also supports add mode for callers that explicitly instantiate it.

## Padding Modes

Two padding modes are implemented.

### Pad10

`pad10` is the variable-length-safe mode.

If the final block is partial, the input words are absorbed into the rate, a sentinel `1` is placed at the next rate
cell, the remaining rate cells are zeroed in overwrite mode, and the state is permuted:

```text
[a] with RATE = 3 -> [a, 1, 0 | capacity...] -> P
```

If the final block is full, there is no unused rate cell for the sentinel. Instead, the first capacity cell is
incremented before the final permutation:

```text
[a, b] with RATE = 2 -> [a, b | capacity[0] + 1] -> P
```

The capacity cell is incremented rather than overwritten because it may already contain accumulated sponge state from
previous blocks.

### Padding-Free

`padding_free` does not add any length marker.

Full blocks are absorbed and permuted as-is. A partial final block absorbs only its present words and leaves the
remaining rate cells unchanged:

```text
state = P([a, b | capacity...])
final partial [c] -> [c, state[1] | capacity...] -> P
```

Padding-free mode is safe only when the input length is fixed by the caller's protocol context. It is not
collision-resistant for arbitrary variable-length input.

## Delayed Full Block

The streaming sponge delays the latest full block.

This is necessary because Pad10 treats an intermediate full block differently from a final full block:

```text
intermediate full block -> absorb rate, permute
final full block        -> absorb rate, increment first capacity cell, permute
```

`absorb(block)` therefore flushes the previous pending full block and stores the new block as pending. Finalization then
decides whether the pending block is final.

For input `[a, b, c, d]` with rate `2` and Pad10:

```text
absorb [a, b] as normal block -> P([a, b | cap])
final [c, d]                  -> P([c, d | cap + 1])
```

For padding-free mode, the same input is:

```text
absorb [a, b] as normal block -> P([a, b | cap])
final [c, d]                  -> P([c, d | cap])
```

## Squeezing and Digest

`squeeze()` finalizes the sponge if needed, copies one rate block from the state, permutes the state for possible
subsequent squeezes, and returns the copied block.

`digest()` calls `squeeze()` once and converts the first `digest_words` elements into the policy digest type.

Because `digest()` currently squeezes once, `digest_words <= block_words` is an intentional implementation limit.
