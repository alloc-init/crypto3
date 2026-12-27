#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <numeric>
#include <stdexcept>
#include <type_traits>
#include <variant>
#include <vector>

#include <nil/blueprint/bbf/generic.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/subcomponents/keccak_f1600.hpp>
#include <nil/blueprint/zkevm_bbf/small_field/tables/rw_8.hpp>
#include <nil/blueprint/zkevm_bbf/types/hashed_buffers.hpp>

namespace nil::blueprint::bbf::zkevm_small_field {
    template<typename FieldType, GenerationStage stage, bool BindBytecode = false, bool BindMemory = false,
             keccak_f1600_layout layout = keccak_f1600_layout::original_v1>
    class zkevm_keccak : public generic_component<FieldType, stage> {
        static_assert(!(BindBytecode && BindMemory), "Keccak messages must use a single input source");

        using base = generic_component<FieldType, stage>;
        using base::allocate;
        using base::constrain;
        using base::copy_constrain;
        using base::lookup;
        using base::lookup_table;
        using typename base::context_type;
        using permutation = keccak_f1600<FieldType, stage, layout>;

        static constexpr std::size_t rate_bytes = 136;
        static constexpr std::size_t state_bytes = 200;
        static constexpr std::size_t digest_chunks = 16;
        static constexpr std::size_t byte_bits = 8;
        static constexpr std::size_t memory_key_fields = 3;

        enum witness_column : std::size_t {
            message_start = permutation::witness_columns,
            prior_remaining,
            prior_rlc,
            remaining,
            remaining_after,
            remaining_inverse,
            has_input,
            initial_rlc,
            rlc,
            challenge,
            final_block,
            carry_bits,
            data_bits = carry_bits + byte_bits,
            absorbed_bits = data_bits + byte_bits,
            digest_bits = absorbed_bits + byte_bits,
            digest_chunk = digest_bits + byte_bits,
            previous_message_id,
            message_id,
            previous_byte_index,
            first_byte_index,
            next_byte_index,
            memory_key,
            previous_memory_key = memory_key + memory_key_fields,
            nonempty_message = previous_memory_key + memory_key_fields,
        };

        // The published tables precede the sponge rows, so their columns can overlap.
        enum table_column : std::size_t {
            table_is_final = permutation::witness_columns,
            table_source_rlc,
            table_source_digest,
            table_rlc = table_source_digest + digest_chunks,
            table_digest,
            table_source_message_id = table_digest + digest_chunks,
            table_source_length,
            table_message_id,
            table_length,
            table_nonempty_message,
            table_memory_enabled,
            table_source_memory_key,
            table_memory_key = table_source_memory_key + memory_key_fields,
        };

        static constexpr std::size_t sponge_columns =
            BindMemory ? nonempty_message + 1 : (BindBytecode ? next_byte_index + 1 : digest_chunk + 1);
        static constexpr std::size_t table_columns_count =
            BindMemory ? table_memory_key + memory_key_fields :
                         (BindBytecode ? table_length + 1 : table_digest + digest_chunks);
        static constexpr std::size_t witness_columns = std::max(sponge_columns, table_columns_count);
        static_assert(state_bytes + 2 <= permutation::rows);

    public:
        using typename base::table_params;
        using typename base::TYPE;

        struct memory_source {
            std::size_t call_id;
            std::size_t offset;
            std::size_t rw_counter;
        };

        struct input_type {
            TYPE rlc_challenge;
            std::conditional_t<stage == GenerationStage::assignment, zkevm_keccak_buffers, std::monostate>
                private_input;
            std::conditional_t<BindMemory && stage == GenerationStage::assignment, std::vector<memory_source>,
                               std::monostate>
                memory_sources {};
        };

        static std::vector<TYPE> memory_hash_lookup(const TYPE &enabled, const TYPE &call_id, const TYPE &offset,
                                                    const TYPE &first_rw_counter, const TYPE &length,
                                                    const std::array<TYPE, digest_chunks> &digest) {
            std::vector<TYPE> values {enabled, enabled * call_id, enabled * offset, enabled * first_rw_counter,
                                      enabled * length};
            for (const auto &chunk : digest) {
                values.push_back(enabled * chunk);
            }
            return values;
        }

        static table_params get_minimal_requirements(std::size_t max_blocks) {
            if (max_blocks == 0 || max_blocks > std::numeric_limits<std::size_t>::max() / permutation::rows ||
                max_blocks > (FieldType::modulus - 1) / rate_bytes) {
                throw std::invalid_argument("Invalid Keccak-256 block capacity");
            }
            return {witness_columns, 1, 0, max_blocks * permutation::rows};
        }

        static void allocate_public_inputs(context_type &context, input_type &input, std::size_t) {
            context.allocate(input.rlc_challenge, 0, 0, column_type::public_input);
        }

        zkevm_keccak(context_type &context, const input_type &input, std::size_t max_blocks) : base(context, false) {
            get_minimal_requirements(max_blocks);
            if constexpr (stage == GenerationStage::assignment) {
                const auto &messages = input.private_input.get_data();
                if constexpr (BindMemory) {
                    if (input.memory_sources.size() != messages.size()) {
                        throw std::invalid_argument("Keccak-256 requires one memory source per message");
                    }
                    for (std::size_t i = 0; i < messages.size(); ++i) {
                        const auto length = messages[i].first.size();
                        const auto &source = input.memory_sources[i];
                        if (length == 0 || source.call_id >= FieldType::modulus ||
                            source.offset >= FieldType::modulus || source.rw_counter >= FieldType::modulus ||
                            length - 1 >= FieldType::modulus - source.offset ||
                            length - 1 >= FieldType::modulus - source.rw_counter) {
                            throw std::invalid_argument("Invalid Keccak-256 memory source or message length");
                        }
                    }
                }
                std::size_t available = max_blocks;
                for (const auto &message : messages) {
                    // A message ending at a rate boundary still needs a padding block.
                    const std::size_t blocks = message.first.size() / rate_bytes + 1;
                    if (blocks > available) {
                        throw std::invalid_argument("Keccak-256 messages exceed the block capacity");
                    }
                    available -= blocks;
                }
            }

            std::vector<std::size_t> permutation_columns(permutation::witness_columns);
            std::iota(permutation_columns.begin(), permutation_columns.end(), 0);
            const auto empty_hash = zkevm_keccak_hash({});
            const auto empty_digest = w_to_16(empty_hash);
            const zkevm_keccak_buffers::data_item empty_message {{}, empty_hash};
            std::size_t message_index = 0;
            std::size_t message_offset = 0;
            typename permutation::input_type previous_state {};
            TYPE previous_final = 1;
            TYPE previous_remaining = 0;
            TYPE previous_rlc = 0;
            TYPE last_message_id = 0;
            TYPE last_byte_index = 0;
            std::array<TYPE, memory_key_fields> last_memory_key {};

            for (std::size_t block = 0; block < max_blocks; ++block) {
                // One lookup row per block and a neutral row, then 200 sponge rows per block.
                const std::size_t block_row = max_blocks + 1 + block * state_bytes;
                const zkevm_keccak_buffers::data_item *message = &empty_message;
                std::size_t bytes_remaining = 0;
                if constexpr (stage == GenerationStage::assignment) {
                    const auto &messages = input.private_input.get_data();
                    if (message_index < messages.size()) {
                        message = &messages[message_index];
                    }
                    bytes_remaining = message->first.size() - message_offset;
                }

                TYPE start = 1;
                TYPE carried_remaining = 0;
                TYPE carried_rlc = 0;
                if (block == 0) {
                    allocate(start, message_start, block_row);
                } else {
                    start = copy_to(previous_final, message_start, block_row);
                    carried_remaining = copy_to(previous_remaining, prior_remaining, block_row);
                    if constexpr (!BindMemory) {
                        carried_rlc = copy_to(previous_rlc, prior_rlc, block_row);
                    }
                }

                TYPE current_message_id = 0;
                TYPE byte_index = 0;
                if constexpr (BindBytecode || BindMemory) {
                    if (block != 0) {
                        byte_index = (1 - start) * copy_to(last_byte_index, previous_byte_index, block_row);
                        allocate(byte_index, first_byte_index, block_row);
                    }
                }
                if constexpr (BindBytecode) {
                    current_message_id = start;
                    if (block != 0) {
                        current_message_id += copy_to(last_message_id, previous_message_id, block_row);
                    }
                    allocate(current_message_id, message_id, block_row);
                }
                std::array<TYPE, memory_key_fields> current_memory_key {};
                if constexpr (BindMemory) {
                    if constexpr (stage == GenerationStage::assignment) {
                        if (message_index < input.memory_sources.size()) {
                            const auto &source = input.memory_sources[message_index];
                            current_memory_key = {source.call_id, source.offset, source.rw_counter};
                        }
                    }
                    for (std::size_t i = 0; i < memory_key_fields; ++i) {
                        allocate(current_memory_key[i], memory_key + i, block_row);
                        if (block != 0) {
                            const TYPE previous = copy_to(last_memory_key[i], previous_memory_key + i, block_row);
                            constrain((1 - start) * (current_memory_key[i] - previous));
                        }
                    }
                }

                typename permutation::input_type permutation_input {};
                TYPE prior_byte_has_input = 0;
                TYPE accumulator = 0;
                TYPE bytes_after = 0;
                TYPE has_message = 0;
                for (std::size_t byte = 0; byte < state_bytes; ++byte) {
                    const auto row = block_row + byte;
                    const TYPE start_here = byte == 0 ? start : copy_to(start, message_start, row);
                    const bool in_rate = byte < rate_bytes;
                    TYPE has_byte = 0;
                    TYPE delimiter = 0;
                    TYPE raw_byte = 0;
                    std::uint8_t raw_value = 0;

                    if (in_rate) {
                        TYPE count = 0;
                        TYPE inverse = 0;
                        if constexpr (stage == GenerationStage::assignment) {
                            const std::size_t left = bytes_remaining > byte ? bytes_remaining - byte : 0;
                            count = left;
                            has_byte = left != 0;
                            inverse = left == 0 ? TYPE(0) : count.inversed();
                            if (left != 0) {
                                raw_value = message->first[message_offset + byte];
                            }
                        }

                        allocate(count, remaining, row);
                        allocate(inverse, remaining_inverse, row);
                        allocate(has_byte, has_input, row);
                        constrain(count * (1 - has_byte));
                        constrain(count * inverse - has_byte);
                        constrain(has_byte * (1 - has_byte));

                        if (byte == 0) {
                            constrain((1 - start) * (count - carried_remaining));
                            if constexpr (BindMemory) {
                                // A continuation can finish in a padding-only block.
                                has_message = 1 - start * (1 - has_byte);
                                allocate(has_message, nonempty_message, row);
                            } else {
                                accumulator = start * count + (1 - start) * carried_rlc;
                                allocate(accumulator, initial_rlc, row);
                            }
                            delimiter = 1 - has_byte;
                        } else {
                            constrain(count - bytes_after);
                            delimiter = prior_byte_has_input * (1 - has_byte);
                        }

                        bytes_after = count - has_byte;
                        allocate(bytes_after, remaining_after, row);
                        prior_byte_has_input = has_byte;
                    }

                    for (std::size_t bit = 0; bit < byte_bits; ++bit) {
                        const std::size_t lane = byte / 8;
                        const std::size_t lane_bit = (byte % 8) * byte_bits + bit;
                        TYPE carry = 0;
                        if (block != 0) {
                            carry = copy_to(previous_state[lane][lane_bit], carry_bits + bit, row);
                        }
                        carry *= 1 - start_here;

                        TYPE padded_bit = 0;
                        if (in_rate) {
                            TYPE bit_value = 0;
                            if constexpr (stage == GenerationStage::assignment) {
                                bit_value = (raw_value >> bit) & 1;
                            }
                            allocate(bit_value, data_bits + bit, row);
                            constrain(bit_value * (1 - bit_value));
                            constrain(bit_value * (1 - has_byte));
                            raw_byte += bit_value * (std::size_t {1} << bit);
                            padded_bit = bit_value;
                            if (bit == 0) {
                                padded_bit += delimiter;
                            }
                            if (byte == rate_bytes - 1 && bit == 7) {
                                padded_bit += 1 - has_byte;
                            }
                        }

                        TYPE absorbed = padded_bit + carry - 2 * padded_bit * carry;
                        allocate(absorbed, absorbed_bits + bit, row);
                        if (block == 0 && !in_rate) {
                            constrain(absorbed);
                        }
                        permutation_input[lane][lane_bit] = absorbed;
                    }

                    if (in_rate) {
                        if constexpr (!BindMemory) {
                            const TYPE theta = copy_to(input.rlc_challenge, challenge, row);
                            accumulator = accumulator * (1 + has_byte * (theta - 1)) + raw_byte;
                            allocate(accumulator, rlc, row);
                        }
                        if constexpr (BindBytecode) {
                            const TYPE id =
                                byte == 0 ? current_message_id : copy_to(current_message_id, message_id, row);
                            lookup({2 * has_byte, has_byte * byte_index, raw_byte, has_byte * id},
                                   "zkevm_bytecode_raw");
                        }
                        if constexpr (BindMemory) {
                            auto key = current_memory_key;
                            if (byte != 0) {
                                for (std::size_t i = 0; i < memory_key_fields; ++i) {
                                    key[i] = copy_to(current_memory_key[i], memory_key + i, row);
                                }
                            }
                            auto read = rw_8_table<FieldType, stage>::memory_lookup(
                                key[0], key[1] + byte_index, key[2] + byte_index, TYPE(0), raw_byte);
                            for (auto &entry : read) {
                                entry *= has_byte;
                            }
                            lookup(read, "zkevm_rw_8");
                        }
                        if constexpr (BindBytecode || BindMemory) {
                            byte_index += has_byte;
                            allocate(byte_index, next_byte_index, row);
                        }
                    }
                }

                TYPE final = 1 - prior_byte_has_input;
                allocate(final, final_block, block_row + rate_bytes - 1);
                auto permutation_context =
                    context.subcontext(permutation_columns, block * permutation::rows, permutation::rows);
                permutation permuted(permutation_context, permutation_input);

                const auto digest = make_digest(permuted.output, block_row);
                const TYPE table_final = copy_to(final, table_is_final, block);
                TYPE digest_enabled = table_final;
                if constexpr (BindMemory) {
                    digest_enabled = table_final * copy_to(has_message, table_nonempty_message, block);
                    allocate(digest_enabled, table_memory_enabled, block);
                    for (std::size_t i = 0; i < memory_key_fields; ++i) {
                        TYPE selected =
                            digest_enabled * copy_to(current_memory_key[i], table_source_memory_key + i, block);
                        allocate(selected, table_memory_key + i, block);
                    }
                    last_memory_key = current_memory_key;
                } else {
                    const TYPE source_rlc = copy_to(accumulator, table_source_rlc, block);
                    TYPE selected_rlc = source_rlc * table_final;
                    allocate(selected_rlc, table_rlc, block);
                }
                if constexpr (BindBytecode) {
                    TYPE selected_id = table_final * copy_to(current_message_id, table_source_message_id, block);
                    allocate(selected_id, table_message_id, block);
                    last_message_id = current_message_id;
                }
                if constexpr (BindBytecode || BindMemory) {
                    TYPE selected_length = digest_enabled * copy_to(byte_index, table_source_length, block);
                    allocate(selected_length, table_length, block);
                    last_byte_index = byte_index;
                }

                const auto claimed_digest = w_to_16(message->second);
                for (std::size_t i = 0; i < digest_chunks; ++i) {
                    const TYPE source = copy_to(digest[i], table_source_digest + i, block);
                    const std::size_t disabled_digest = BindMemory ? 0 : empty_digest[i];
                    TYPE claimed = 0;
                    if constexpr (stage == GenerationStage::assignment) {
                        claimed = digest_enabled == 1 ? claimed_digest[i] : disabled_digest;
                    }
                    allocate(claimed, table_digest + i, block);
                    constrain(claimed - digest_enabled * source - (1 - digest_enabled) * disabled_digest);
                }

                previous_state = permuted.output;
                previous_final = final;
                previous_remaining = bytes_after;
                previous_rlc = accumulator;
                if constexpr (stage == GenerationStage::assignment) {
                    if (bytes_remaining < rate_bytes) {
                        ++message_index;
                        message_offset = 0;
                    } else {
                        message_offset += rate_bytes;
                    }
                }
            }

            constrain(previous_final - 1);
            if constexpr (BindMemory) {
                std::vector<std::size_t> columns = {table_memory_enabled};
                for (std::size_t i = 0; i < memory_key_fields; ++i) {
                    columns.push_back(table_memory_key + i);
                }
                columns.push_back(table_length);
                for (std::size_t i = 0; i < digest_chunks; ++i) {
                    columns.push_back(table_digest + i);
                }
                for (const auto column : columns) {
                    TYPE padding = 0;
                    allocate(padding, column, max_blocks);
                    constrain(padding);
                }
                lookup_table("zkevm_keccak_memory", columns, 0, max_blocks + 1);
            } else {
                publish_buffer_tables(max_blocks, empty_digest);
            }
        }

    private:
        void publish_buffer_tables(std::size_t max_blocks, const std::array<std::size_t, digest_chunks> &empty_digest) {
            // Disabled lookups need a neutral tuple even when every block finishes a message.
            TYPE padding_rlc = 0;
            allocate(padding_rlc, table_rlc, max_blocks);
            constrain(padding_rlc);
            for (std::size_t i = 0; i < digest_chunks; ++i) {
                TYPE padding_digest = empty_digest[i];
                allocate(padding_digest, table_digest + i, max_blocks);
                if (empty_digest[i] == 0) {
                    constrain(padding_digest);
                }
            }
            std::vector<std::size_t> table_columns(digest_chunks + 1);
            std::iota(table_columns.begin(), table_columns.end(), static_cast<std::size_t>(table_rlc));
            lookup_table("keccak_table", table_columns, 0, max_blocks + 1);

            if constexpr (BindBytecode) {
                std::vector<std::size_t> columns = {table_is_final, table_message_id, table_length};
                for (std::size_t column : columns) {
                    TYPE padding = 0;
                    allocate(padding, column, max_blocks);
                    constrain(padding);
                }
                for (std::size_t i = 0; i < digest_chunks; ++i) {
                    columns.push_back(table_digest + i);
                }
                lookup_table("keccak_bytecode_hashes", columns, 0, max_blocks + 1);
            }
        }

        TYPE copy_to(const TYPE &from, std::size_t column, std::size_t row) {
            TYPE value = 0;
            if constexpr (stage == GenerationStage::assignment) {
                value = from;
            }
            allocate(value, column, row);
            copy_constrain(from, value);
            return value;
        }

        std::array<TYPE, digest_chunks> make_digest(const typename permutation::input_type &output,
                                                    std::size_t block_row) {
            std::array<TYPE, digest_chunks> digest {};
            TYPE high_byte = 0;
            for (std::size_t i = 0; i < digest_chunks * 2; ++i) {
                const auto row = block_row + i;
                TYPE byte = 0;
                for (std::size_t bit = 0; bit < byte_bits; ++bit) {
                    const TYPE value = copy_to(output[i / 8][(i % 8) * byte_bits + bit], digest_bits + bit, row);
                    byte += value * (std::size_t {1} << bit);
                }
                if (i % 2 == 0) {
                    high_byte = byte;
                } else {
                    TYPE chunk = high_byte * 256 + byte;
                    allocate(chunk, digest_chunk, row);
                    digest[i / 2] = chunk;
                }
            }
            return digest;
        }
    };
}    // namespace nil::blueprint::bbf::zkevm_small_field
