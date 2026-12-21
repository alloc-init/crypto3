# R1CS constraint counts {#blueprint_r1cs_constraint_counts}

One row is one equation `A * B = C` emitted by the [R1CS builder](r1cs_builder.md).
Linear assertions count too. These tables use the BLS12-381 scalar field unless
another field is named. The examples use `r1cs` as a shorthand for
`nil::blueprint::r1cs`.

- **Added rows** measure a call on existing wires. Bit and word arguments have
  already been checked. Assume distinct, independent wires unless a literal or
  a repeated operand is shown.
- **Circuit totals** include input checks and one assertion binding the result
  to a public field element. For example, multiplying two 32-bit words adds
  66 rows. Starting from two private field elements costs `33 + 33 + 66 + 1 = 133`.

The witness pass emits no rows. Changing a witness value leaves the counts
unchanged. Circuit constants, complemented bits and shared wires can change
the equations the builder emits.

## Field operations and assertions

| `r1cs::circuit_builder` operation | Added rows |
| --- | ---: |
| `allocate_public`, `allocate`, building a linear combination | 0 |
| `enforce` (either overload), `assert_equal`, `assert_zero` | 1 |
| `multiply`, `inverse`, `assert_nonzero` | 1 |
| `divide` | 2 |
| `inner_product` | 1 per pair of nonconstant expressions |
| `pow(x, e)` with a positive integer exponent | `bit_width(e) + popcount(e) - 2` |
| `pow(x, bits)` with `k > 0` variable exponent bits | `3k - 2` |
| `select` between field expressions | 1 |
| `is_zero`, `is_equal`, `is_not_equal` | 3 |
| `assert_equal_if` with a checked guard | 1 |
| `assert_not_equal_if` with a checked guard | 2 |

Allocation alone leaves a wire unconstrained. Builder construction,
`with_public_inputs`, `scoped`, observers, `num_variables`, `value` and
`evaluate` add no rows. Streaming and storing the same constraints give the
same counts.

An empty inner product or a dot product with constant weights costs zero.
`inner_product` recognizes an empty expression or a single term on wire 0
as a constant. Field `multiply` and field `select` always emit one row each.
Both guarded assertions cost zero for a literal false guard and one for a
literal true guard.

For `pow`, a literal zero exponent or an empty bit span costs zero. For a
mix of literal and variable bits, skip leading literal zeros. The first
remaining bit costs zero for a literal one or one row for a variable.
Each subsequent bit costs one row to square the running product. A literal
one adds one multiplication. A variable bit adds a multiplication and a
selection, even if its witness value is zero.

## Boolean operations

| Operation | Added rows |
| --- | ---: |
| `bit`, `allocate_bit`, `fixed_bit` | 1 per call |
| `validate_bit_input`, `validate_bits` | 0 |
| `bit_type::constant`, `is_constant`, `negated`, `expression`, comparing bit handles with `==` | 0 |
| `materialize` on a positive wire or literal true | 0 |
| `materialize` on a complement or literal false | 1 |
| `xor_gate` | 1 |
| `and_bits`, `or_bits`, `xor_bits`, `nand_bits` | 1 |
| `select` between bits | 1 |
| `and_all`, `or_all`, `xor_all`, `nand_all` on `k` bits | `max(k - 1, 0)` |

Each call to `bit` checks the wire, even if it was checked earlier.
The four binary helpers use zero rows when either operand is a literal
or both refer to the same wire, including its complement. Reductions apply
those helpers in sequence. `xor_gate` always emits one row. Bit selection
costs zero for a literal guard or identical branches.

## Unsigned arithmetic and fixed-width words

The rules below give added rows for independent inputs of width `n` from
2 through 127 bits, where a full product fits in one field element. They apply to
both `r1cs::arithmetic` and `r1cs::word`. The four columns cover `r1cs::uint8`,
`r1cs::uint16`, `r1cs::uint32` and `r1cs::uint64`.

| Operation | Rule | 8 bits | 16 bits | 32 bits | 64 bits |
| --- | ---: | ---: | ---: | ---: | ---: |
| `constant`, `from_bits`, `bits`, `pack_le` | 0 | 0 | 0 | 0 | 0 |
| `from_field`, `unpack_le`, `assert_range` | `n + 1` | 9 | 17 | 33 | 65 |
| `~`, `<<`, `>>`, `shl`, `shr`, `rotl`, `rotr` | 0 | 0 | 0 | 0 | 0 |
| `&`, `\|`, `^`, word `select` | `n` | 8 | 16 | 32 | 64 |
| Word `is_equal` | `2n - 1` | 15 | 31 | 63 | 127 |
| `less_than`, `less_equal` between words | `n + 2` | 10 | 18 | 34 | 66 |
| `assert_less_than`, `assert_less_equal` between bit vectors | `n + 3` | 11 | 19 | 35 | 67 |
| `add`, `subtract`, `+`, `-`, `wrapping_add`, `wrapping_subtract` | `n + 2` | 10 | 18 | 34 | 66 |
| `multiply`, `*`, `wrapping_multiply` | `2n + 2` | 18 | 34 | 66 | 130 |
| `saturating_add`, `saturating_subtract` | `2n + 2` | 18 | 34 | 66 | 130 |
| `saturating_multiply` | `4n + 1` | 33 | 65 | 129 | 257 |
| `add_many` with five words | `n + 4` | 12 | 20 | 36 | 68 |
| `saturating_add_many` with five words | `2n + 6` | 22 | 38 | 70 | 134 |

Addition and subtraction include the outgoing carry or borrow. Supplying an
already checked incoming bit costs no extra rows at these widths. Multiplication
checks all `2n` product bits even when the caller keeps only the low half.
Saturating multiplication tests the high half with `n - 1` OR gates and
clamps the low half with another `n` gates.

For `k >= 2` independent words let `e = bit_width(k - 1)`. When the sum fits in
one limb, `add_many` costs `n + e + 1` and `saturating_add_many` costs
`2(n + e)` at the widths above. Empty and singleton sums cost zero.
Reusing wires can also eliminate work. For example, `x + x`, `x - x` and
multiplication by a literal power of two only rearrange bits or supply constants.

### Bounds, swaps and lookups

- For `less_than(bits, c)` with an integer bound, the cost is zero if
  `c = 0` or `c >= 2^n`. Otherwise it is `n - 1 - countr_zero(c)`, where
  `countr_zero` counts trailing zero bits. For `less_equal` use the mathematical
  bound `c + 1`. `assert_less_equal` adds one row to that predicate.
- `assert_less_than(bits, c)` checks a positive bound directly. Its cost on
  independent bits is the `product_count` returned by
  [`for_each_bit_comparison`](../../zk/include/nil/crypto3/zk/snark/arithmetization/bit_comparison.hpp).
  At 32 bits, `x < 1000` costs 28 rows as a predicate and 7 as a direct
  assertion. A strict assertion against zero emits one unsatisfiable row.
- `conditional_swap` costs two rows, one field selection per output.
- `lookup` on a table of `m` constants uses `bit_width(m - 1)` checked index
  bits. Each level emits `ceil(m / 2)` field selections and replaces `m` by
  that size until one entry remains. For an original size that is not a power
  of two, add a strict bound assertion against the original size. Tables of
  1, 3, 4, 5 and 8 entries cost 0, 4, 3, 8 and 7 rows respectively.

### Other widths and fields

Let `f` be the bit length of the prime modulus `p`. Packing costs zero below
`f` bits. At exactly `f` bits, packing and unpacking each add a strict check
against `p` to their usual costs. With BLS12-381 scalar inputs, that check
costs 177 rows, so packing 255 bits costs 177 and unpacking costs 433.
`assert_range` costs the same as unpacking. For widths above `f`, `from_field`
unpacks `f` bits and extends with zeros. `pack_le` rejects those widths.

For independent words the builder uses up to `f - 2` bits per binary sum
limb and `floor((f - 1) / 2)` per product limb, with a minimum of one bit.
A one-bit sum costs two rows with a literal carry or three with a variable
carry. A one-bit product costs one. When several limbs are needed, measure
the actual width. For example, 32-bit addition and multiplication on checked
BabyBear bits cost 36 and 210 rows respectively.

## Complete example circuits

These 21 circuits start with one private field wire per operand. Checking
a Boolean costs one row and checking a 32-bit word costs 33. All word
operations here use 32 bits. Each circuit adds one final `assert_equal`
against a public result.

| Circuit | Input checks | Operation | Total including output |
| --- | ---: | ---: | ---: |
| Field multiplication | 0 | 1 | 2 |
| Field fifth power | 0 | 3 | 4 |
| Four-term inner product of two variable vectors | 0 | 4 | 5 |
| Field equality predicate | 0 | 3 | 4 |
| Field selection with a Boolean guard | 1 | 1 | 3 |
| Two-bit AND | 2 | 1 | 4 |
| Two-bit XOR | 2 | 1 | 4 |
| AND of eight bits | 8 | 7 | 16 |
| XOR of eight bits | 8 | 7 | 16 |
| Check and repack one word | 33 | 0 | 34 |
| Rotate right by 7 | 33 | 0 | 34 |
| Word XOR | 66 | 32 | 99 |
| Wrapping addition | 66 | 34 | 101 |
| Wrapping subtraction | 66 | 34 | 101 |
| Wrapping multiplication | 66 | 66 | 133 |
| Less than | 66 | 34 | 101 |
| Saturating addition | 66 | 66 | 133 |
| Wrapping sum of five words | 165 | 36 | 202 |
| `x.rotr(7) ^ x.rotr(18) ^ (x >> 3)` | 33 | 61 | 95 |
| `mix(x, y) = (x.rotr(7) ^ (x >> 3)) + y` | 66 | 63 | 130 |
| 16 rounds of `(x, y) = (y, mix(x, y))`, returning the final `y` | 66 | 1,008 | 1,075 |

The shift inserts three literal zeros, so its XOR with a rotated word costs
29 rows. Each round of `mix` adds 34 more for the sum. The 16 rounds share
the two initial input checks.

## Check a count

Read `num_constraints()` before and after the operation in the constraint
pass. This example prints `66 133`. The [word tests](../test/r1cs/word.cpp)
also check the public result against a witness.

```cpp
#include <iostream>
#include <nil/crypto3/algebra/fields/bls12/scalar_field.hpp>
#include <nil/blueprint/r1cs/word.hpp>

int main() {
    namespace r1cs = nil::blueprint::r1cs;
    namespace snark = nil::crypto3::zk::snark;
    using field = nil::crypto3::algebra::fields::bls12_scalar_field<381>;
    using word = r1cs::uint32<field>;
    using wire = word::builder_type::variable_type;

    snark::r1cs_constraint_system<field> system;
    system.primary_input_size = 1;
    system.auxiliary_input_size = 2;
    r1cs::circuit_builder<field> builder(system);
    const auto x = word::from_field(builder, wire {2});
    const auto y = word::from_field(builder, wire {3});
    const auto before = system.num_constraints();
    const auto product = x * y;
    const auto added = system.num_constraints() - before;
    builder.assert_equal(product.pack_le(), wire {1});
    std::cout << added << ' ' << system.num_constraints() << '\n';
}
```
