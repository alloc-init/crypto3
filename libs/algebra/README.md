# Crypto3.Algebra

Finite fields, elliptic curves, pairings, and related algebraic constructions
for the Crypto3 suite.

This header-only component is maintained as part of the Crypto3 monorepo. See
the [root build instructions](../../README.md#clone-and-build) to configure the
project and run its tests. Link the component as `crypto3::algebra` from CMake.

API notes are available under [`docs`](docs/), and buildable examples are under
[`example`](example/).

## Experimental BN336

`<nil/crypto3/algebra/pairing/bn336.hpp>` provides `curves::bn336` and its
optimal Ate pairing. This is a project-specific instance, identified by
`u = 0x5c679fb9cc510c4e909f1`, not a standardized parameter set. Both primes
are 336 bits. The scalar field has two-adicity 24 and supports the 4608-point
Praxis evaluation domain (`4608 = 2^9 · 3^2` divides `r - 1`). The base curve is
`y² = x³ + 5`; the D twist is `y² = x³ + 2 - i` with `i² = -1`. The extension
tower uses `v³ = 2 + i` and `w² = v`.

Like BN254, `pair_reduced` uses the BN final exponentiation chain. Its output
is the result of raising the Miller value to `(p^12 - 1)/r` and then to
`2u(6u² + 3u + 1)`. This convention matters for matching test vectors.

```sh
cmake --build build --target algebra_bn336_test
ctest --test-dir build -R '^algebra_bn336_test$' --output-on-failure
```

The optional [PARI/GP reference](test/data/bn336.gp) checks primality, group
orders and the generators, and reproduces the pairing vector using affine
line functions in a flat degree-12 field. These checks establish arithmetic
correctness, not a security level.
