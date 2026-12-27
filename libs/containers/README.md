# Crypto3.Containers

Merkle trees, Merkle Patricia tries and related cryptographic containers for the Crypto3 suite.

This header-only component is maintained as part of the Crypto3 monorepo. See
the [root build instructions](../../README.md#clone-and-build) to configure the
project and run its tests. For a C++23 application using Crypto3 from source,
link the container target directly.

```cmake
add_subdirectory(path/to/crypto3 EXCLUDE_FROM_ALL)
target_link_libraries(my_target PRIVATE crypto3::containers)
```

Buildable examples are available under [`example`](example/).

## Merkle Patricia tries

[`mpt/trie.hpp`](include/nil/crypto3/container/mpt/trie.hpp) provides a
[sparse authenticated trie](include/nil/crypto3/container/mpt/authenticated_trie.hpp)
and an [ordered root builder](include/nil/crypto3/container/mpt/ordered_trie.hpp).
Both use nibble paths, 16-way branches and 32-byte digests. Applications supply
the keys, node codecs, hash and root rules through a policy.

```cpp
#include <nil/crypto3/container/mpt/trie.hpp>

namespace mpt = nil::crypto3::containers::mpt;

template<mpt::StateTriePolicy Policy>
auto open_trie(const mpt::digest &root, const std::vector<mpt::bytes> &witness, Policy policy) {
    return mpt::authenticated_trie<Policy>(root, witness, policy);
}

template<mpt::OrderedTriePolicy Policy>
auto records_root(std::span<const std::vector<typename Policy::byte_type>> records, const Policy &policy) {
    return mpt::ordered_trie_root(records, policy);
}
```

`StateTriePolicy` specifies the operations for authenticated reads and updates.
Pass raw keys to `get`, `prove` and `set`. The policy maps them to fixed-width
nibble paths. An empty value deletes a key. A missing witness node raises an
error. Use `with_root(root)` to open another root over the same witness store.
The optional `trie_policy<Hash, MaxNodeBytes, Observer>` base provides hashing,
witness size checks and observation of digests and path comparisons.

`OrderedTriePolicy` maps each record index to a distinct, prefix-free byte key.
It encodes nodes and commits the final node with `ordered_root(encoded)`.
The builder returns `empty_root()` for an empty input. For custom traversal
callbacks, pass a key generator and node visitor to `mpt::ordered_root`.

The [native tests](test/mpt/mpt_policies.cpp) show a self-contained example
policy. Run them from the repository root with

```sh
cmake -S . -B build
cmake --build build --target crypto3_containers_mpt_policies_test
ctest --test-dir build -L '^crypto3-containers-mpt$' --no-tests=error --output-on-failure
```
