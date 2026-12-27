#pragma once

#include <nil/blueprint/zkevm_bbf/loaders/ethereum_l1_transfer.hpp>
#include <nil/blueprint/zkevm_bbf/types/zkevm_word.hpp>

namespace nil::blueprint::bbf {
    // The independently trusted child hash authenticates the parent hash even
    // without ancestor headers. Each additional header reveals one older hash.
    class ethereum_paris_block_history {
        std::uint64_t number_;
        std::vector<zkevm_word_type> recent_;

    public:
        ethereum_paris_block_history(ethereum_rlp::view current_header, const ethereum_rlp::digest &expected_hash,
                                     const std::vector<ethereum_rlp::bytes> &ancestors = {}) {
            using namespace ethereum_rlp;
            using namespace ethereum_paris_detail;
            const digest anchor = crypto3::hash<ethereum_keccak>(current_header.begin(), current_header.end());
            if (anchor != expected_hash)
                throw std::invalid_argument("Wrong Paris history anchor");
            auto current = parse_header(current_header);
            if (current.number < mainnet_first_paris_block || current.timestamp >= mainnet_shanghai_time)
                throw std::invalid_argument("History anchor is outside the Ethereum mainnet Paris fork");
            number_ = current.number;
            if (ancestors.size() > 256)
                throw std::invalid_argument("Ethereum BLOCKHASH window exceeds 256");
            auto previous = current.previous;
            auto remember = [&](const digest &hash) {
                zkevm_word_type word = 0;
                for (auto byte : hash)
                    word = (word << 8) | byte;
                recent_.push_back(word);
            };
            remember(previous);
            for (std::size_t i = 0; i < ancestors.size(); ++i) {
                const auto &encoded = ancestors[i];
                const digest ancestor_hash = crypto3::hash<ethereum_keccak>(encoded);
                if (ancestor_hash != previous)
                    throw std::invalid_argument("Broken Ethereum ancestor hash link");
                const auto fields = split_list(encoded);
                // Every ancestor in the Paris mainnet window has the London
                // header layout. Pre-Merge parents retain their PoW fields.
                if (fields.size() != 16 || uint64(fields[8]) != number_ - i - 1)
                    throw std::invalid_argument("Wrong Ethereum ancestor number or header layout");
                previous = fixed_string<32>(fields[0]);
                if (recent_.size() < 256)
                    remember(previous);
            }
        }

        std::uint64_t number() const {
            return number_;
        }

        zkevm_word_type query(const zkevm_word_type &height) const {
            if (height >= number_ || height < number_ - 256)
                return 0;
            const auto offset = number_ - static_cast<std::uint64_t>(height) - 1;
            if (offset >= recent_.size())
                throw std::invalid_argument("Missing in-range Ethereum ancestor header");
            return recent_[offset];
        }

        std::vector<std::pair<zkevm_word_type, zkevm_word_type>>
            records(const std::vector<zkevm_word_type> &heights) const {
            std::vector<std::pair<zkevm_word_type, zkevm_word_type>> result;
            result.reserve(heights.size());
            for (const auto &height : heights)
                result.emplace_back(height, query(height));
            return result;
        }
    };
}    // namespace nil::blueprint::bbf
