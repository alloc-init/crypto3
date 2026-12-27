"""Generate Paris BN254 call results using py-evm 0.10.0b4 and its py-ecc dependency."""
import json

import eth
from py_ecc.optimized_bn128 import FQ2, G2, b2, curve_order, field_modulus, is_inf, is_on_curve, multiply

from generate import SENDER, checkpoint


def words(*values):
    return b"".join(int(value).to_bytes(32, "big") for value in values)


def twist_wire(point):
    (xr, xi), (yr, yi) = (coordinate.coeffs for coordinate in point[:2])
    return words(xi, xr, yi, yr)


def outside_subgroup():
    # Construct a finite twist point independently of the Crypto3 point reader.
    p = field_modulus
    for real_x in range(1, 100):
        x = FQ2([real_x, 0])
        a, b = (x**3 + b2).coeffs
        norm = pow((a*a + b*b) % p, (p+1)//4, p)
        for root in (norm, -norm):
            yr = pow((a+root) * pow(2, -1, p) % p, (p+1)//4, p)
            if yr:
                y = FQ2([yr, b*pow(2*yr, -1, p) % p])
                point = (x, y, FQ2.one())
                if is_on_curve(point, b2) and not is_inf(multiply(point, curve_order)):
                    return twist_wire(point)
    raise AssertionError("Expected a non-prime-order twist point")


def generate():
    assert eth.__version__ == "0.10.0b4"
    vm = checkpoint()[0].get_vm()
    p, zero = words(1, 2), bytes(64)
    neg, q = words(1, field_modulus-2), twist_wire(G2)
    cases = [
        ("add", 6, p+p, 151), ("add-inverses", 6, p+neg, 150), ("empty-add", 6, b"", 150),
        ("add-truncated", 6, p+b"\x00", 150), ("add-trailing", 6, p+p+b"\xff", 150),
        ("add-out-of-gas", 6, p+p, 149), ("add-off-curve", 6, words(1, 1), 31337),
        ("add-noncanonical-x", 6, words(field_modulus, 0), 31337),
        ("mul", 7, p+words(17), 6000), ("mul-zero", 7, p, 6000),
        ("mul-order", 7, p+words(curve_order), 6000), ("mul-max", 7, p+bytes([255])*32, 6000),
        ("mul-partial-scalar", 7, p+b"\x01", 6000), ("mul-trailing", 7, p+words(5)+b"\x42", 6000),
        ("mul-bad-coordinate", 7, words(1, field_modulus), 98765), ("mul-out-of-gas", 7, b"", 5999),
        ("pair-empty", 8, b"", 45000), ("pair-empty-out-of-gas", 8, b"", 44999),
        ("pair-false", 8, p+q, 79000), ("pair-cancel", 8, p+q+neg+q, 113000),
        ("pair-g1-infinity", 8, zero+q, 79001), ("pair-g2-infinity", 8, p+bytes(128), 79001),
        ("pair-both-infinity", 8, bytes(192), 79001), ("pair-short", 8, bytes(191), 100003),
        ("pair-long", 8, bytes(193), 100003), ("pair-out-of-gas", 8, p+q, 78999),
        ("pair-noncanonical-g2", 8, zero+words(field_modulus, 0, 0, 0), 100003),
        ("pair-g2-outside-subgroup", 8, zero+outside_subgroup(), 100003),
    ]
    outputs = []
    for name, address, data, available in cases:
        result = vm.execute_bytecode(SENDER, 0, available, address.to_bytes(20, "big"), SENDER, 0, data, b"")
        assert result.is_success or result.get_gas_used() == available
        outputs.append(dict(name=name, address=address, data=data.hex(), available=available,
                            gas=result.get_gas_used(), success=result.is_success, output=result.output.hex()))
    return dict(reference="py-evm 0.10.0b4 ParisVM", cases=outputs)


if __name__ == "__main__":
    print(json.dumps(generate(), indent=2))
