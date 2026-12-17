//---------------------------------------------------------------------------//
// Copyright (c) 2026 Alloc Init Labs Inc.
//
// MIT License
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//---------------------------------------------------------------------------//

#ifndef CRYPTO3_KDF_HKDF_HPP
#define CRYPTO3_KDF_HKDF_HPP

#include <algorithm>
#include <climits>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <ranges>
#include <stdexcept>
#include <vector>

#include <nil/crypto3/mac/algorithm/compute.hpp>
#include <nil/crypto3/mac/hmac.hpp>

namespace nil {
    namespace crypto3 {
        namespace kdf {
            namespace detail {
                template<typename Range>
                concept hkdf_octet_range =
                    std::ranges::forward_range<const Range> && std::ranges::common_range<const Range> &&
                    (std::same_as<std::ranges::range_value_t<const Range>, std::uint8_t> ||
                     std::same_as<std::ranges::range_value_t<const Range>, std::int8_t> ||
                     std::same_as<std::ranges::range_value_t<const Range>, char>);
            }    // namespace detail

            /*!
             * @brief HMAC-based Extract-and-Expand Key Derivation Function (RFC 5869).
             *
             * All elements of each byte range are consumed, including zero octets.
             *
             * @tparam Hash Hash function used by HMAC, for example hashes::sha2<256>.
             * @ingroup kdf
             */
            template<typename Hash>
            struct hkdf {
                typedef mac::hmac<Hash> mac_type;
                typedef mac::mac_key<mac_type> mac_key_type;
                typedef typename mac_type::digest_type digest_type;

                constexpr static const std::size_t digest_bits = mac_type::digest_bits;
                constexpr static const std::size_t digest_octets = digest_bits / CHAR_BIT;
                constexpr static const std::size_t max_output_octets = 255 * digest_octets;

                static_assert(digest_bits > 0, "HKDF requires a nonempty digest");
                static_assert(digest_bits % CHAR_BIT == 0, "HKDF requires a byte-aligned digest");
                // HMAC reduces a long key to a digest before padding it to one block.
                static_assert(digest_bits <= mac_type::block_bits, "HKDF requires the digest to fit in one HMAC block");

                /*!
                 * @brief Extract a pseudorandom key from input keying material (RFC 5869 section 2.2).
                 *
                 * HMAC pads an empty salt to the same key block as a digest-sized string of zero octets.
                 */
                template<detail::hkdf_octet_range SaltRange, detail::hkdf_octet_range InputKeyRange>
                static digest_type extract(const SaltRange &salt, const InputKeyRange &ikm) {
                    return compute<mac_type>(std::ranges::begin(ikm), std::ranges::end(ikm), make_key(salt));
                }

                /*!
                 * @brief Expand a pseudorandom key of at least digest_octets bytes (RFC 5869 section 2.3).
                 *
                 * The output may contain zero to 255 digest blocks. The info range is read for each block
                 * and must remain unchanged while writing the output.
                 */
                template<detail::hkdf_octet_range PrkRange, detail::hkdf_octet_range InfoRange, typename OutputIterator>
                static OutputIterator expand(const PrkRange &prk,
                                             const InfoRange &info,
                                             std::size_t derived_key_octets,
                                             OutputIterator out) {
                    check_length(derived_key_octets);
                    if (static_cast<std::size_t>(std::ranges::distance(prk)) < digest_octets) {
                        throw std::invalid_argument("HKDF pseudorandom key is too short");
                    }

                    // T(0) is empty. T(i) = HMAC(PRK, T(i - 1) || info || i), with a one-octet counter.
                    const mac_key_type key = make_key(prk);
                    digest_type block;
                    for (std::size_t i = 1; derived_key_octets != 0; ++i) {
                        typename mac_key_type::accumulator_type acc;
                        key.init_accumulator(acc);
                        if (i > 1) {
                            key.update(acc, block.cbegin(), block.cend());
                        }
                        key.update(acc, std::ranges::begin(info), std::ranges::end(info));
                        const std::uint8_t counter = static_cast<std::uint8_t>(i);
                        key.update(acc, &counter, &counter + 1);
                        block = key.compute(acc);

                        const std::size_t count = std::min(derived_key_octets, block.size());
                        out = std::copy_n(block.begin(), count, out);
                        derived_key_octets -= count;
                    }
                    return out;
                }

                template<detail::hkdf_octet_range PrkRange, detail::hkdf_octet_range InfoRange>
                static std::vector<std::uint8_t>
                    expand(const PrkRange &prk, const InfoRange &info, std::size_t derived_key_octets) {
                    check_length(derived_key_octets);
                    std::vector<std::uint8_t> derived_key(derived_key_octets);
                    expand(prk, info, derived_key_octets, derived_key.begin());
                    return derived_key;
                }

                template<detail::hkdf_octet_range InputKeyRange,
                         detail::hkdf_octet_range SaltRange,
                         detail::hkdf_octet_range InfoRange,
                         typename OutputIterator>
                static OutputIterator derive(const InputKeyRange &ikm,
                                             const SaltRange &salt,
                                             const InfoRange &info,
                                             std::size_t derived_key_octets,
                                             OutputIterator out) {
                    return expand(extract(salt, ikm), info, derived_key_octets, out);
                }

                template<detail::hkdf_octet_range InputKeyRange,
                         detail::hkdf_octet_range SaltRange,
                         detail::hkdf_octet_range InfoRange>
                static std::vector<std::uint8_t> derive(const InputKeyRange &ikm,
                                                        const SaltRange &salt,
                                                        const InfoRange &info,
                                                        std::size_t derived_key_octets) {
                    return expand(extract(salt, ikm), info, derived_key_octets);
                }

            private:
                static void check_length(std::size_t derived_key_octets) {
                    if (derived_key_octets > max_output_octets) {
                        throw std::length_error("HKDF derived key length is too large");
                    }
                }

                template<typename KeyRange>
                static mac_key_type make_key(const KeyRange &key) {
                    // HMAC takes a uint8_t container with const iterators. Reuse it directly when possible.
                    if constexpr (requires {
                                      typename mac_type::template is_key_type<KeyRange>;
                                      key.cbegin();
                                      key.cend();
                                      key.size();
                                  }) {
                        return mac_key_type(key);
                    } else {
                        return mac_key_type(std::vector<std::uint8_t>(std::ranges::begin(key), std::ranges::end(key)));
                    }
                }
            };
        }    // namespace kdf
    }    // namespace crypto3
}    // namespace nil

#endif    // CRYPTO3_KDF_HKDF_HPP
