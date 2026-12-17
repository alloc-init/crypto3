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

#pragma once

#include <cstddef>
#include <memory>
#include <vector>

namespace nil::crypto3::algebra::detail {

    // Volatile stores keep the wipe observable even when the storage is immediately released.
    inline void cleanse(void *storage, std::size_t bytes) noexcept {
        auto *data = static_cast<volatile unsigned char *>(storage);
        for (std::size_t i = 0; i < bytes; ++i) {
            data[i] = 0;
        }
    }

    /**
     * Clear the entire allocation after destroying the elements, including unused capacity.
     * This covers vector growth and unwinding after partial construction. The scalar types
     * used here have fixed inline storage.
     */
    template<typename T, template<typename> class Storage = std::allocator>
    class cleansing_allocator {
        static_assert(std::allocator_traits<Storage<T>>::is_always_equal::value);

    public:
        using value_type = T;

        template<typename U>
        struct rebind {
            using other = cleansing_allocator<U, Storage>;
        };

        cleansing_allocator() = default;

        template<typename U>
        cleansing_allocator(const cleansing_allocator<U, Storage> &) noexcept {
        }

        [[nodiscard]] T *allocate(std::size_t count) {
            return Storage<T>().allocate(count);
        }

        void deallocate(T *storage, std::size_t count) noexcept {
            cleanse(storage, count * sizeof(T));
            Storage<T>().deallocate(storage, count);
        }

        template<typename U>
        bool operator==(const cleansing_allocator<U, Storage> &) const noexcept {
            return true;
        }
    };

    template<typename T>
    using cleansing_vector = std::vector<T, cleansing_allocator<T>>;

}    // namespace nil::crypto3::algebra::detail
