#include <array>
#include <bit>
#include <charconv>
#include <fstream>
#include <iostream>
#include <span>
#include <string_view>

#include <nil/crypto3/marshalling/zk/types/commitments/lpc.hpp>
#include <nil/crypto3/marshalling/zk/types/placeholder/common_data.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/preprocessor.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/prover.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/verifier.hpp>
#include "proof_wire.hpp"
#ifdef BLUEPRINT_TEST_BN254_EXECUTION
#include "bn254_profiles.hpp"
#else
#include "babybear_profiles.hpp"
#endif

namespace {
    using namespace execution_key_test;
    namespace crypto = nil::crypto3;
    namespace snark = crypto::zk::snark;
    namespace wire = crypto::marshalling::types;
    using common = preprocess::preprocessed_data_type::common_data_type;
    using proof_type = snark::placeholder_proof<extension, params>;
    using endian = nil::marshalling::option::big_endian;
    using packed_key = wire::placeholder_common_data<nil::marshalling::field_type<endian>, common>;
    using bytes = execution_proof_wire::bytes;
    using size = std::size_t;
    static_assert(sizeof(size) == 8, "C3EXVK01 uses Crypto3 common data with 64-bit length prefixes");
    constexpr size max_key = 16u << 20, max_proof = 128u << 20;
    size parse_number(std::string_view s) {
        size value = 0;
        const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), value);
        if (ec != std::errc {} || end != s.data() + s.size())
            throw std::invalid_argument("Invalid integer");
        return value;
    }

    bytes read_file(const char *file, size limit) {
        std::ifstream in(file, std::ios::binary | std::ios::ate);
        const auto n = in.tellg();
        if (n <= 0 || n > std::streamoff(limit))
            throw std::invalid_argument("Invalid file length");
        bytes out(static_cast<size>(n));
        in.seekg(0);
        if (!in.read(reinterpret_cast<char *>(out.data()), n))
            throw std::runtime_error("File read failed");
        return out;
    }

    void write_file(const char *file, const bytes &data) {
        std::ofstream out(file, std::ios::binary);
        if (!out.write(reinterpret_cast<const char *>(data.data()), data.size()) || !out.flush())
            throw std::runtime_error("File write failed");
    }

    std::string hex(const auto &data) {
        constexpr char digits[] = "0123456789abcdef";
        std::string result;
        for (auto v : data) {
            result += digits[v >> 4];
            result += digits[v & 15];
        }
        return result;
    }

    auto key_hash(const bytes &data) {
        const execution_key_test::hash::digest_type h = crypto::hash<execution_key_test::hash>(data);
        return h;
    }

    bytes export_key(const shape &s, const common &key) {
        bytes out(key_tag.begin(), key_tag.end());
        out.push_back(s.profile);
        for (auto n : {s.execution_rows, s.bytecode_rows}) {
            out.push_back(n >> 8);
            out.push_back(n & 255);
        }
        auto encoded = wire::fill_placeholder_common_data<endian, common>(key);
        const auto offset = out.size();
        if (encoded.length() > max_key - offset)
            throw std::length_error("Execution key too large");
        out.resize(offset + encoded.length());
        auto it = out.begin() + offset;
        if (encoded.write(it, encoded.length()) != nil::marshalling::status_type::success || it != out.end())
            throw std::runtime_error("Execution key serialization failed");
        return out;
    }

    void setup(const shape &s, const char *path) {
        with_circuit(s, [&](auto &b, auto, auto) {
            const auto pub = prepare(b);
            const auto &key = *pub.common_data;
            const auto &d = key.desc;
            const auto out = export_key(s, key);
            write_file(path, out);
            std::cout << "key_keccak=" << hex(key_hash(out))
                      << "\nconstraint_system=" << hex(key.vk.constraint_system_with_params_hash)
                      << "\nfixed_commitment=" << hex(key.vk.fixed_values_commitment) << "\nrows=" << d.rows_amount
                      << " usable_rows=" << d.usable_rows_amount << " witness_columns=" << d.witness_columns
                      << " public_columns=" << d.public_input_columns << " constant_columns=" << d.constant_columns
                      << " selector_columns=" << d.selector_columns << " key_bytes=" << out.size() << '\n';
        });
    }

    struct loaded_key {
        shape s;
        hash::digest_type id;
        std::shared_ptr<common> key;
    };

    loaded_key load_key(const char *path, std::string_view trusted_id) {
        auto data = read_file(path, max_key);
        const auto id = key_hash(data);
        // Only independently authenticated setup bytes enter the common-data decoder.
        if (hex(id) != trusted_id)
            throw std::invalid_argument("Execution key identifier mismatch");
        if (data.size() < 13 || !std::equal(key_tag.begin(), key_tag.end(), data.begin()) ||
            data[8] >= profile_names.size())
            throw std::invalid_argument("Unsupported execution key format");
        shape s {data[8], size(data[9]) * 256 + data[10], size(data[11]) * 256 + data[12]};
        s.check();
        packed_key packed;
        auto it = data.begin() + 13;
        if (packed.read(it, data.size() - 13) != nil::marshalling::status_type::success || it != data.end())
            throw std::invalid_argument("Invalid execution key encoding");
        auto key = wire::make_placeholder_common_data<endian, common>(packed);
        if (key->commitment_params != protocol(key->desc.rows_amount) || key->max_quotient_chunks != 10)
            throw std::invalid_argument("Execution key protocol mismatch");
        return {s, id, key};
    }

    void prove(const loaded_key &loaded, size challenge, const char *path) {
        with_circuit(loaded.s, [&](auto &b, auto reference_input, auto) {
            auto [a, component, d] = b.assign(reference_input(challenge));
            if (!b.is_satisfied(a, {.thread_pool_size = 2}))
                throw std::runtime_error("Unsatisfied reference execution");
            const auto &cs = b.get_circuit();
            const auto fri_params = protocol(d.rows_amount);
            scheme pcs(fri_params);
            auto pub = preprocess::process(cs, a.public_table(), d, pcs, 10);
            if (!(pub.common_data->vk == loaded.key->vk))
                throw std::invalid_argument("Execution key differs from circuit setup");
            auto priv = snark::placeholder_private_preprocessor<field, params>::process(cs, a.private_table(), d);
            auto proof = snark::placeholder_prover<extension, params>::process(pub, std::move(priv), d, cs, pcs);
            bytes data(proof_tag.begin(), proof_tag.end());
            data.insert(data.end(), loaded.id.begin(), loaded.id.end());
            execution_proof_wire::payload<false>(data, proof, *loaded.key, cs, fri_params);
            if (data.size() > max_proof)
                throw std::length_error("Execution proof too large");
            write_file(path, data);
            std::cout << "proof_bytes=" << data.size() << '\n';
        });
    }

    void verify(const loaded_key &loaded, size challenge, const char *path, bool change_frame) {
        auto data = read_file(path, max_proof);
        if (data.size() <= 40 || !std::equal(proof_tag.begin(), proof_tag.end(), data.begin()) ||
            !std::equal(loaded.id.begin(), loaded.id.end(), data.begin() + 8))
            throw std::invalid_argument("Execution proof profile mismatch");
        data.erase(data.begin(), data.begin() + 40);
        with_circuit(loaded.s, [&](auto &b, auto, auto public_inputs) {
            const auto &cs = b.get_circuit();
            const auto &common = *loaded.key;
            auto fri = protocol(common.desc.rows_amount);
            proof_type p;
            execution_proof_wire::payload<true>(data, p, common, cs, fri);
            scheme pcs(fri);
            auto instance = public_inputs(challenge);
            if (change_frame) {
                if (instance.at(0).size() < 2)
                    throw std::invalid_argument("Expected a public call observation");
                instance[0].back() += 1;
            }
            if (!snark::placeholder_verifier<extension, params>::process(common, p, common.desc, cs, pcs, instance))
                throw std::invalid_argument("Execution proof rejected");
            std::cout << "verified " << hex(loaded.id) << '\n';
        });
    }
}    // namespace

int main(int argc, char **argv) {
    try {
        const std::string_view mode = argc > 1 ? argv[1] : "";
        if (mode == "profiles" && argc == 2) {
            for (const auto name : profile_names)
                std::cout << name << '\n';
            return 0;
        }
        if (mode == "setup" && (argc == 4 || argc == 6)) {
            const std::string_view name = argv[2];
            const auto found = std::ranges::find(profile_names, name);
            if (found == profile_names.end())
                throw std::invalid_argument("Unknown generic execution profile");
            shape s {static_cast<std::uint8_t>(found - profile_names.begin())};
            if (argc == 6) {
                s.execution_rows = parse_number(argv[4]);
                s.bytecode_rows = parse_number(argv[5]);
            }
            setup(s, argv[3]);
            return 0;
        }
        if ((mode == "prove-reference" || mode == "verify" || mode == "verify-changed-frame") && argc == 6) {
            auto key = load_key(argv[2], argv[3]);
            const auto challenge = parse_number(argv[4]);
            if (challenge >= field::modulus)
                throw std::invalid_argument("Noncanonical public challenge");
            if (mode != "prove-reference")
                verify(key, challenge, argv[5], mode == "verify-changed-frame");
            else
                prove(key, challenge, argv[5]);
            return 0;
        }
        std::cerr << "profiles\nsetup <profile> <key> [execution_rows bytecode_rows]\n"
                     "prove-reference|verify <key> <trusted_key_keccak> <public_rlc> <proof>\n";
        return 2;
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
