# Building R1CS circuits {#zk_r1cs_builder}

Use `r1cs_builder` to describe a circuit once. The first pass emits constraints.
The second assigns values to the same wires in the same order. Link the
header-only target `crypto3::zk` and include
[`builder.hpp`](../include/nil/crypto3/zk/snark/arithmetization/r1cs/builder.hpp)
for field and Boolean operations. The optional
[`arithmetic.hpp`](../include/nil/crypto3/zk/snark/arithmetization/r1cs/arithmetic.hpp)
header includes the builder and adds unsigned arithmetic. Use
[`word.hpp`](../include/nil/crypto3/zk/snark/arithmetization/r1cs/word.hpp)
for fixed-width unsigned types.

## Check an eight-bit sum

The public total must equal the sum of two private bytes. The circuit checks
both byte ranges and rules out overflow. For example, 17 and 25 give 42.
The same circuit rejects a claim that 255 and 1 give 0.

```cpp
#include <nil/crypto3/algebra/fields/bls12/scalar_field.hpp>
#include <nil/crypto3/zk/snark/arithmetization/r1cs/arithmetic.hpp>

namespace snark = nil::crypto3::zk::snark;
using field = nil::crypto3::algebra::fields::bls12_scalar_field<381>;
using builder = snark::r1cs_builder<field>;
using value = field::value_type;

void sum_bytes(builder &b, value total, value left, value right) {
    const auto expected = b.allocate_public([&] { return total; });
    const auto x = b.allocate([&] { return left; });
    const auto y = b.allocate([&] { return right; });

    snark::r1cs_arithmetic ops(b);
    const auto left_bits = ops.unpack_le(x, 8);
    const auto right_bits = ops.unpack_le(y, 8);
    const auto sum = ops.add(left_bits, right_bits);
    b.assert_zero(sum.carry.expression(), "no overflow");
    b.assert_equal(ops.pack_le(sum.bits), expected, "total");
}

int main() {
    snark::r1cs_constraint_system<field> system;
    builder constraints(system);
    sum_bytes(constraints, 0, 0, 0);

    snark::r1cs_primary_input<field> primary;
    snark::r1cs_auxiliary_input<field> auxiliary;
    auto witness = builder::with_public_inputs(primary, auxiliary);
    sum_bytes(witness, 42, 17, 25);
    return system.is_valid() && system.is_satisfied(primary, auxiliary) ? 0 : 1;
}
```

The first call can use placeholder values because only the witness pass
invokes the allocation callbacks. A callback computes a value. The circuit
still needs equations that bind it. Here `unpack_le` constrains each private
input and the two final assertions constrain the sum.

## Keep both passes in sync

- Wire 0 represents one. Allocate all public inputs before the first auxiliary
  wire. Supply distinct vectors to `with_public_inputs` and keep them alive
  for the entire pass.
- To use an existing assignment, set the system's input sizes first and call
  `builder witness(primary, auxiliary)` with matching inputs. This constructor
  borrows fixed primary storage. Keep that storage stable throughout the pass.
- Put calls that emit rows or allocate wires in separate statements. C++ can
  evaluate function arguments in either order. Use `select` to choose between
  circuit values. Keep branches on witness values inside assignment callbacks.
- Check `is_satisfied` before proving. Witness generation computes values
  and can report invalid inputs, but it does not evaluate every constraint.

## Field and Boolean operations

`multiply`, `inverse` and `divide` return wires for field values. Both `divide`
and `inverse` require a nonzero divisor. Even `0 / 0` fails the constraints.
A zero divisor raises `std::domain_error` during assignment. Use
`assert_zero` or `assert_nonzero` to enforce a condition and `is_zero`
to get a Boolean result that can drive `select`.

`bit(wire)` constrains an existing wire to be Boolean. The resulting checked
bit can be used with `and_bits`, `xor_bits`, and either the Boolean or field
overload of `select`. `bit.negated()` represents its complement without a
new wire. Use `bit.expression()` in a linear combination or
`materialize(bit)` when a concrete wire is required.

Child scopes can share checked bits with their parent. Recreate the bits
in the witness pass. A witness bit belongs to the primary and auxiliary
storage and the input mode used to create it. Fixed and growable primary
inputs have distinct modes, even when they use the same vector.

## Boolean reductions and conditional assertions

Use `and_bits`, `or_bits`, `xor_bits` or `nand_bits` with two checked bits.
Use `and_all`, `or_all`, `xor_all` or `nand_all` to reduce a span of bits to
one. With an empty input, AND returns true and the other three return false.

`is_equal(x, y)` and `is_not_equal(x, y)` return checked bits. To enforce a
relation only when a bit is true, use `assert_equal_if` or
`assert_not_equal_if`. Changing the guard's witness value preserves the circuit
layout. If an active inequality receives equal values, witness generation
throws `std::domain_error`. Check `is_satisfied` to detect a failed equality.

This example uses `<array>` and the aliases from the byte sum. When
`enabled` is true, the claimed score must equal `(2*x + 3*y)^2` in the
field. The assertion leaves the claim unrestricted when the bit is false.

```cpp
void check_score(builder &b, builder::bit_type enabled, builder::variable_type x,
                 builder::variable_type y, builder::variable_type claimed) {
    using expression = builder::combination_type;
    const std::array<expression, 2> inputs {x, y};
    const std::array<expression, 2> weights {value {2}, value {3}};
    const auto score = b.inner_product(inputs, weights);
    const auto square = b.pow(score, 2u);
    b.assert_equal_if(enabled, square, claimed, "squared score");
}
```

`inner_product` accepts equal-length spans of linear combinations. An
empty pair gives zero. The exponent in `pow` can be a nonnegative integer
constant or a sequence of checked bits in little-endian order. A zero
exponent, including the empty bit sequence, gives one even for a zero base.

## Unsigned arithmetic

Use `r1cs_arithmetic ops(b)` with a builder that outlives `ops`. The first
bit of a word has weight one. The operands of a two-word operation must
have the same nonzero width.

| Operation | Result |
| --- | --- |
| `unpack_le(x, width)` | Constrain `x` to fit in `width` bits and return the checked bits. |
| `pack_le(bits)` | Return a linear combination for the unsigned value. |
| `assert_range(x, width)` | Require `x` to fit in the given bit width. |
| `less_than(a, b)`, `less_equal(a, b)` | Compare two words or a word and an integer bound. The result is a checked bit. |
| `assert_less_than(a, b)`, `assert_less_equal(a, b)` | Require the comparison to hold. |
| `add(a, b, carry)`, `subtract(a, b, borrow)` | Return the low bits and an outgoing carry or borrow. The optional input bit defaults to zero. |
| `multiply(a, b)` | Return the full product at double the input width. |
| `conditional_swap(bit, x, y)` | Exchange two field values when the bit is true. |
| `lookup(index, table)` | Select a field value using a little-endian index constrained to the table bounds. |

Packing and unpacking accept widths from one through the bit length of the
field modulus `p`. At full width, the circuit also checks that the bits
encode a value strictly below `p`. Without that check, both zero and `p` could
encode the same field element. For a product that exceeds the field width,
keep its bits or pack smaller chunks.

Arithmetic works on words wider than the field. The builder divides each
word into limbs small enough that each packed result, including the carry,
fits below `p`. Single-bit operations use Boolean gates directly. Addition
and `add_many` share the same implementation. Subtraction adds the complemented
second operand and the inverted borrow. Comparisons between two words use
the outgoing borrow. Multiplication checks all product bits, including the
high half when the caller keeps only the low half.

For example, two independent checked 32-bit words fit in one limb each over the
BLS12-381 scalar field. Adding them takes 34 constraints to check 33 bits
and bind them to the sum. Multiplying them takes 66 constraints for the
field product, the 64 bits and their binding. These counts exclude the
initial input checks and any assertions on the output.

If a witness exceeds the requested width, `unpack_le` and `assert_range`
throw `std::out_of_range`. Use a nonnegative integer for a constant
comparison bound. If the bound is a field constant, call
`ops.less_than(bits, limit.to_integral())` to compare against its canonical
integer value. The overloads exclude `bool` and internal field storage.

Use a nonempty table of field constants and exactly
`std::bit_width(table.size() - 1)` index bits. A one-entry table uses no
index bits. For a three-entry table, the two bits can represent four values,
so the circuit also constrains the index to be less than three.

## Fixed-width unsigned words

Include `word.hpp` to use `r1cs_uint8`, `r1cs_uint16`, `r1cs_uint32` or `r1cs_uint64`.
For another width use `r1cs_word<Width, Field>`. The following function
constrains its two input wires to 32 bits and returns a field expression for
their mixed value. The final addition wraps modulo `2^32`.

```cpp
builder::combination_type mix(builder &b, builder::variable_type x, builder::variable_type y) {
    using word = snark::r1cs_uint32<field>;
    const auto left = word::from_field(b, x);
    const auto right = word::from_field(b, y);
    const auto folded = left.rotr(7) ^ (left >> 3);
    return (folded + right).pack_le();
}
```

Use `word::from_bits(b, bits)` to assemble a word from checked bits or
`word::constant(b, n)` for a nonnegative integer that fits the chosen width.
The first bit in `bits()` is the least significant. For words wider than
the field modulus, `from_field` extends the canonical representation with
zeros. In this case `pack_le()` rejects the width. Use the arithmetic
helper to pack shorter chunks instead.

| Operation | Behavior |
| --- | --- |
| `~`, `&`, `\|`, `^` | Apply NOT, AND, OR or XOR bit by bit. |
| `<<`, `>>` or `shl`, `shr` | Shift by a public count, filling with zeros. Counts at least as large as the width give zero. |
| `rotl`, `rotr` | Rotate by a public count modulo the width. |
| `+`, `-`, `*` or `wrapping_add`, `wrapping_subtract`, `wrapping_multiply` | Keep the low `Width` bits. |
| `saturating_add`, `saturating_subtract`, `saturating_multiply` | Clamp the result to the interval from zero to the maximum word value. |
| `word::add_many(b, words)`, `word::saturating_add_many(b, words)` | Sum a span or initializer list of words with wrapping or saturation. An empty sequence gives zero. |
| `is_equal`, `less_than`, `less_equal` | Compare two words and return a checked bit. |
| `word::select(guard, yes, no)` | Choose a word using a checked bit. |

Shifts and rotations rearrange checked bits without allocating wires.
Arithmetic can allocate wires even when both operands are `const`. Binary
operators use the left operand's diagnostic scope. A word can outlive its
local builder scope. Keep the underlying constraint system or assignment
vectors alive and use words from the same pass.

## Trace constraint names

Pass a callback to the constraint builder to receive each row and its
qualified name before emission. A child created by `scoped` shares the same
wire allocation and observer. The parent keeps its original name.
The following snippet uses `<string>`, `<string_view>`, and `<vector>` with
`sum_bytes` and the type aliases from the example above.

```cpp
snark::r1cs_constraint_system<field> traced_system;
std::vector<std::string> names;
builder traced(traced_system, [&](std::string_view path, const auto &) {
    names.emplace_back(path);
});
auto child = traced.scoped("invoice");
sum_bytes(child, 0, 0, 0);
```

Here `names.back()` is `invoice/total`. The observer borrows both arguments
for the duration of the call. Names do not enter the matrix. To stream rows,
use `r1cs_builder<field, Sink>` with a sink that exposes `primary_input_size`,
`auxiliary_input_size`, and `add_constraint(row)`.
