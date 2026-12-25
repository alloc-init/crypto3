//---------------------------------------------------------------------------//
// Copyright (c) 2018-2020 Mikhail Komarov <nemo@nil.foundation>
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

#define BOOST_TEST_MODULE md4_cipher_test

#include <boost/test/unit_test.hpp>

#include <nil/crypto3/block/md4.hpp>

using nil::crypto3::block::md4;

BOOST_AUTO_TEST_CASE(md4_single_block_encrypt1) {
    // The padded "abc" block and initial state from RFC 1320.
    md4::key_type message{};
    message[0] = 0x80636261;
    message[14] = 24;
    const md4::block_type initial{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476};
    // Subtract the initial state from the digest words to undo feed-forward.
    const md4::block_type expected{0x12bc25a3, 0x630a7626, 0x4f4fe461, 0x8d405204};

    const md4 cipher(message);
    BOOST_CHECK(cipher.encrypt(initial) == expected);
    BOOST_CHECK(cipher.decrypt(expected) == initial);
}
