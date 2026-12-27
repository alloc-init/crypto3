#pragma once

#include <nil/crypto3/algebra/curves/pallas.hpp>
#include <nil/crypto3/algebra/fields/arithmetic_params/pallas.hpp>

#include "../../pasta_poseidon.hpp"

#include <nil/crypto3/zk/commitments/polynomial/lpc.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/params.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/preprocessor.hpp>
#include <nil/crypto3/zk/snark/systems/plonk/placeholder/proof.hpp>
#include <nil/crypto3/marshalling/zk/types/placeholder/common_data.hpp>
#include <nil/crypto3/marshalling/zk/types/placeholder/proof.hpp>
#include <nil/crypto3/marshalling/zk/types/plonk/constraint_system.hpp>

namespace nil::blueprint::test::placeholder {
    namespace snark = crypto3::zk::snark;
    namespace commitments = crypto3::zk::commitments;
    namespace wire = crypto3::marshalling::types;

    using field = crypto3::algebra::curves::pallas::base_field_type;
    using hash = pasta_hash<field>;
    using circuit_params = snark::placeholder_circuit_params<field>;
    using lpc =
        commitments::list_polynomial_commitment<field, commitments::list_polynomial_commitment_params<hash, hash, 2>>;
    using scheme = commitments::lpc_commitment_scheme<lpc>;
    using params = snark::placeholder_params<circuit_params, scheme>;
    using proof = snark::placeholder_proof<field, params>;
    using common_data = snark::placeholder_public_preprocessor<field, params>::preprocessed_data_type::common_data_type;
    using constraint_system = params::constraint_system_type;
    using fri_params = params::commitment_scheme_params_type;
    using endian = nil::marshalling::option::big_endian;
    using base = nil::marshalling::field_type<endian>;
}    // namespace nil::blueprint::test::placeholder
