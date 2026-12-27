#include <fstream>
#include <iostream>
#include <numeric>
#include <nil/blueprint/zkevm_bbf/ethereum_l1_proof.hpp>

// Internal runner. The public block verifier supplies the same instruction-row
// equations and lookup-column layout for every proof, independently of its bytes.
namespace {
    using namespace nil::blueprint::bbf;
    using namespace ethereum_l1_proof_detail;
    constexpr std::size_t rows = 512, steps = 256, options = 16;
    struct expression {
        char op;
        long a, b;
    };
    struct rule {
        char kind;
        std::size_t first, end, expr;
    };
    struct row_program {
        std::size_t columns;
        std::vector<expression> expressions;
        std::vector<rule> rules;
    };

    template<typename F, GenerationStage stage>
    class cpu : public generic_component<F, stage> {
        using base = generic_component<F, stage>;

    public:
        using typename base::context_type;
        using typename base::table_params;
        using typename base::TYPE;
        struct input_type {
            std::vector<std::vector<TYPE>> pub, secret;
        };
        static constexpr bool reproducible_setup = true;
        static table_params get_minimal_requirements(const row_program &p) {
            return {p.columns + options, options, 1, rows + 1};
        }
        static void allocate_public_inputs(context_type &ctx, input_type &data, const row_program &) {
            data.pub.resize(options);
            for (std::size_t c = 0; c < options; ++c) {
                data.pub[c].resize(rows);
                for (std::size_t r = 0; r < rows; ++r)
                    ctx.allocate(data.pub[c][r], c, r, column_type::public_input);
            }
        }
        cpu(context_type &ctx, input_type data, const row_program &p) : base(ctx, false) {
            std::vector<std::vector<std::size_t>> choices;
            for (std::size_t c = 0; c < options; ++c) {
                choices.push_back({p.columns + c});
                for (std::size_t r = 0; r < rows; ++r) {
                    TYPE v {};
                    if constexpr (stage == GenerationStage::assignment)
                        v = data.pub[c][r];
                    this->allocate(v, p.columns + c, r);
                    this->copy_constrain(v, data.pub[c][r]);
                }
            }
            this->multi_lookup_table("public_evm_catalogue", choices, 0, rows);
            if constexpr (stage == GenerationStage::constraints)
                data.secret.assign(steps + 1, std::vector<TYPE>(p.columns));
            for (std::size_t r = 0; r <= steps; ++r)
                for (std::size_t c = 0; c < p.columns; ++c)
                    this->allocate(data.secret.at(r).at(c), c, r);
            if constexpr (stage == GenerationStage::constraints) {
                for (std::size_t r = 0; r < steps; ++r) {
                    std::vector<TYPE> es;
                    es.reserve(p.expressions.size());
                    for (const auto &[op, a, b] : p.expressions) {
                        switch (op) {
                            case 'v':
                                es.push_back(data.secret.at(r + b).at(a));
                                break;
                            case 'c':
                                es.emplace_back(a);
                                break;
                            case '+':
                                es.push_back(es.at(a) + es.at(b));
                                break;
                            case '-':
                                es.push_back(es.at(a) - es.at(b));
                                break;
                            case '*':
                                es.push_back(es.at(a) * es.at(b));
                                break;
                            default:
                                throw std::invalid_argument("Unknown CPU expression");
                        }
                    }
                    for (auto [kind, first, end, index] : p.rules)
                        if (first <= r && r < end) {
                            if (kind == 'q')
                                this->constrain(es.at(index));
                            else
                                this->lookup(es.at(index),
                                             kind == 'b' ? "byte_range_table/full" : "public_evm_catalogue");
                        }
                }
            } else {
                // Reserve the fixed byte range table during native witness generation.
                this->lookup(data.secret[0][0], "byte_range_table/full");
            }
        }
    };
    using cpu_builder = circuit_builder<field, cpu, row_program>;
    using inputs = cpu<field, GenerationStage::assignment>::input_type;
    using bytes = std::vector<std::uint8_t>;

    row_program program(std::istream &in) {
        row_program p {};
        std::size_t n, k;
        if (!(in >> p.columns >> n >> k) || p.columns > 256 || n > 16384 || k > 2048)
            throw std::invalid_argument("Invalid fixed CPU schema");
        for (std::size_t i = 0; i < n; ++i) {
            expression e {};
            if (!(in >> e.op >> e.a >> e.b))
                throw std::invalid_argument("Incomplete schema");
            p.expressions.push_back(e);
        }
        for (std::size_t i = 0; i < k; ++i) {
            rule v {};
            if (!(in >> v.kind >> v.first >> v.end >> v.expr))
                throw std::invalid_argument("Incomplete gate");
            p.rules.push_back(v);
        }
        return p;
    }
    std::vector<std::vector<field::value_type>> matrix(std::istream &in, std::size_t h, std::size_t w) {
        std::vector<std::vector<field::value_type>> out(h, std::vector<field::value_type>(w));
        for (auto &row : out)
            for (auto &cell : row) {
                std::string hex;
                if (!(in >> hex) || hex.empty() || hex.size() > 64 ||
                    hex.find_first_not_of("0123456789abcdef") != hex.npos)
                    throw std::invalid_argument("Invalid native CPU field element");
                for (char c : hex)
                    cell = cell * 16 + (c <= '9' ? c - '0' : c - 'a' + 10);
            }
        return out;
    }
    bool verify(const inputs &data, const row_program &p, const bytes &b) {
        cpu_builder build(p);
        auto at = build.get_presets();
        for (std::size_t c = 0; c < options; ++c)
            for (std::size_t r = 0; r < rows; ++r)
                at.public_input(c, r) = data.pub[c][r];
        auto d = at.get_description();
        d.usable_rows_amount = at.rows_amount();
        d.rows_amount = snark::basic_padding(at);
        const auto protocol = fri(d.rows_amount);
        scheme setup(protocol), pcs(protocol);
        const auto &cs = build.get_circuit();
        auto pub = preprocessor::process(cs, at.public_table(), d, setup, 10);
        std::cout << "EVM verification key " << pub.common_data->vk.constraint_system_with_params_hash << " "
                  << pub.common_data->vk.fixed_values_commitment << std::endl;
        encoded_proof packed;
        auto it = b.begin();
        if (packed.read(it, b.size()) != nil::marshalling::status_type::success || it != b.end() ||
            !valid_ethereum_l1_proof_shape(packed, *pub.common_data, cs, protocol))
            return false;
        auto pr = wire::make_placeholder_proof<endian, proof>(packed);
        return snark::placeholder_verifier<field, params>::process(*pub.common_data, pr, d, cs, pcs, data.pub);
    }
}    // namespace

int main(int argc, char **argv) {
    try {
        const bool prove = argc == 6 && std::string_view(argv[1]) == "prove";
        if (!prove && !(argc == 5 && std::string_view(argv[1]) == "verify"))
            throw std::invalid_argument("Expected prove SCHEMA PUBLIC WITNESS PROOF or verify SCHEMA PUBLIC PROOF");
        std::ifstream plan(argv[2]), pub(argv[3]);
        auto p = program(plan);
        inputs v;
        v.pub = matrix(pub, options, rows);
        std::string extra;
        if (plan >> extra || pub >> extra)
            throw std::invalid_argument("Trailing public CPU input");
        if (prove) {
            std::ifstream w(argv[4]);
            v.secret = matrix(w, steps + 1, p.columns);
            if (w >> extra)
                throw std::invalid_argument("Trailing CPU witness");
            auto data = prove_circuit<cpu_builder>(v, p);
            std::ofstream out(argv[5], std::ios::binary);
            if (!out.write(reinterpret_cast<const char *>(data.data()), data.size()) || !out.flush())
                throw std::runtime_error("Could not write CPU proof");
        } else {
            std::ifstream f(argv[4], std::ios::binary | std::ios::ate);
            auto n = f.tellg();
            if (n <= 0 || n > std::streamoff(32 << 20))
                throw std::invalid_argument("Invalid CPU proof size");
            bytes b(static_cast<std::size_t>(n));
            f.seekg(0);
            if (!f.read(reinterpret_cast<char *>(b.data()), n) || !verify(v, p, b))
                throw std::invalid_argument("Reusable EVM proof rejected");
        }
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
