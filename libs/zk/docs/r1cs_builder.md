# Building R1CS circuits {#zk_r1cs_builder}

Use `r1cs_builder` to describe a circuit once. The first pass emits constraints.
The second assigns values to the same wires in the same order. Link the
header-only target `crypto3::zk` and include
[`builder.hpp`](../include/nil/crypto3/zk/snark/arithmetization/r1cs/builder.hpp)
for field and Boolean operations. The optional
[`arithmetic.hpp`](../include/nil/crypto3/zk/snark/arithmetization/r1cs/arithmetic.hpp)
header includes the builder and adds unsigned arithmetic.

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
encode the same field element. Word arithmetic also works on wider inputs
because the words remain sequences of bits. For a product that exceeds the
field width, keep its bits or pack smaller chunks.

If a witness exceeds the requested width, `unpack_le` and `assert_range`
throw `std::out_of_range`. Use a nonnegative integer for a constant
comparison bound. If the bound is a field constant, call
`ops.less_than(bits, limit.to_integral())` to compare against its canonical
integer value. The overloads exclude `bool` and internal field storage.

Use a nonempty table of field constants and exactly
`std::bit_width(table.size() - 1)` index bits. A one-entry table uses no
index bits. For a three-entry table, the two bits can represent four values,
so the circuit also constrains the index to be less than three.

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
