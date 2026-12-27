#define BOOST_TEST_MODULE blueprint_zkevm_bbf_nil_receipt_summary

#include <algorithm>
#include <cstddef>
#include <vector>

#include <boost/test/unit_test.hpp>
#include <nil/crypto3/algebra/curves/alt_bn128.hpp>
#include <nil/blueprint/bbf/circuit_builder.hpp>
#include <nil/blueprint/zkevm_bbf/big_field/subcomponents/nil_receipt_summary.hpp>

namespace {
    using namespace nil::blueprint::bbf;
    using layout = zkevm_big_field::nil_receipt_layout;

    template<typename Field, GenerationStage stage>
    class summary_test_circuit : public generic_component<Field, stage> {
        using base = generic_component<Field, stage>;
        using summary = zkevm_big_field::nil_receipt_summary<Field, stage>;
        using typename base::context_type;

    public:
        using typename base::table_params;
        using typename base::TYPE;
        struct input_type {
            std::vector<TYPE> header;
            std::vector<std::vector<TYPE>> receipts;
        };
        static table_params get_minimal_requirements(std::size_t count, std::size_t) {
            return {summary::witness_columns, 1, 0,
                    std::max(summary::get_rows(count), summary::bloom_size + count * (8 + summary::bloom_size))};
        }
        static void allocate_public_inputs(context_type &context, input_type &input, std::size_t count, std::size_t) {
            input.header.resize(nil_block_data_roots<TYPE>::encoded_size);
            input.receipts.resize(count);
            std::size_t row = 0;
            for (std::size_t i = 0; i < summary::bloom_size; ++i) {
                context.allocate(input.header[summary::block_bloom_offset + i], 0, row++, column_type::public_input);
            }
            for (auto &receipt : input.receipts) {
                receipt.resize(layout::minimum_size);
                for (std::size_t i = 0; i < summary::bloom_size; ++i) {
                    context.allocate(receipt[layout::bloom_offset + i], 0, row++, column_type::public_input);
                }
                for (std::size_t i = 0; i < 8; ++i) {
                    context.allocate(receipt[layout::outbound_index_offset + i], 0, row++, column_type::public_input);
                }
            }
        }
        summary_test_circuit(context_type &ctx, const input_type &input, std::size_t, std::size_t covered) :
            base(ctx, false) {
            summary(ctx, input.receipts, input.header, covered);
        }
    };

    using field = nil::crypto3::algebra::curves::alt_bn128_254::scalar_field_type;
    using builder = circuit_builder<field, summary_test_circuit, std::size_t, std::size_t>;
    using summary = zkevm_big_field::nil_receipt_summary<field, GenerationStage::assignment>;
    using input_type = summary_test_circuit<field, GenerationStage::assignment>::input_type;

    bool satisfied(builder &circuit, const input_type &input) {
        auto [assignment, component, description] = circuit.assign(input);
        return circuit.is_satisfied(assignment, {.thread_pool_size = 1});
    }
}    // namespace

BOOST_AUTO_TEST_CASE(contiguous_receipts_and_overlapping_bloom_bits) {
    builder circuit(3, 3);
    input_type input;
    input.header.resize(nil_block_data_roots<field::value_type>::encoded_size);
    input.receipts.assign(3, std::vector<field::value_type>(layout::minimum_size));
    input.receipts[0][layout::outbound_count_offset] = 2;
    input.receipts[1][layout::outbound_index_offset] = 2;
    input.receipts[2][layout::outbound_index_offset] = 2;
    input.receipts[2][layout::outbound_count_offset] = 1;
    input.receipts[0][layout::bloom_offset] = 0x81;
    input.receipts[1][layout::bloom_offset] = 0x83;
    input.receipts[2][layout::bloom_offset + 255] = 0x40;
    input.header[summary::block_bloom_offset] = 0x83;
    input.header[summary::block_bloom_offset + 255] = 0x40;
    BOOST_REQUIRE(satisfied(circuit, input));

    input.receipts[2][layout::outbound_index_offset] = 1;
    BOOST_CHECK(!satisfied(circuit, input));
    input.receipts[2][layout::outbound_index_offset] = 2;
    input.receipts[2][layout::outbound_count_offset] = 2;
    BOOST_CHECK(!satisfied(circuit, input));
    input.receipts[2][layout::outbound_count_offset] = 1;
    input.header[summary::block_bloom_offset] = 0x81;
    BOOST_CHECK(!satisfied(circuit, input));
}

BOOST_AUTO_TEST_CASE(empty_receipt_prefix) {
    builder circuit(0, 0);
    input_type input;
    input.header.resize(nil_block_data_roots<field::value_type>::encoded_size);
    BOOST_REQUIRE(satisfied(circuit, input));
    input.header[summary::block_bloom_offset] = 1;
    BOOST_CHECK(!satisfied(circuit, input));
}
