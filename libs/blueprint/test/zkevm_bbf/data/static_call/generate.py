"""Generate bounded ParisVM STATICCALL observations, or CALL observations with --call."""
import argparse
import json
from pathlib import Path
import sys

import eth
from eth_hash.auto import keccak

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ethereum_l1_transfer'))
from generate import SENDER, checkpoint

ACCOUNT = keccak(bytes(range(8)))[-20:]
GAS_LIMIT = 1_000_000


def run(opcode, name, target, request, handler):
    # Root calldata is empty. A self-call takes the child branch with one argument byte.
    root = bytearray.fromhex('3660005760a76000536001600160016000')
    if opcode == 0xf1:
        root += bytes.fromhex('6000')  # CALL value
    requested = request.to_bytes(max(2, (request.bit_length() + 7) // 8), 'big')
    root += bytes([0x5f + len(target)]) + target + bytes([0x5f + len(requested)]) + requested + bytes([opcode, 0])
    root[2] = len(root)
    code = bytes(root) + bytes.fromhex('5b' + handler)
    chain, _, _ = checkpoint()
    vm = chain.get_vm()
    vm.state.set_code(ACCOUNT, code)
    vm.state.mark_address_warm(ACCOUNT)
    vm.state.mark_address_warm((4).to_bytes(20, 'big'))
    table = vm.state.computation_class.opcodes
    original = table[opcode]
    result = {}

    def capture(computation):
        if computation.msg.depth:
            return original(computation=computation)
        result.update(pc=computation.code.program_counter - 1, gas_before=computation.get_gas_remaining())
        original(computation=computation)
        child = computation.children[-1]
        result.update(forwarded=child.msg.gas, resumed_gas=computation.get_gas_remaining(), success=child.is_success,
                      return_size=len(child.output), arguments=child.msg.data_as_bytes.hex(), copied=computation.memory_read_bytes(1, min(1, len(child.output))).hex())

    table[opcode] = capture
    try:
        execution = vm.execute_bytecode(SENDER, 0, GAS_LIMIT - 21000, ACCOUNT, SENDER, 0, b'', code)
        assert execution.is_success and len(execution.children) == 1
        assert execution.children[0].msg.is_static == (opcode == 0xfa)
    finally:
        table[opcode] = original
    return dict(name=name, bytecode=code.hex(), keccak=keccak(code).hex(), **result)


if __name__ == '__main__':
    assert eth.__version__ == '0.10.0b4'
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--call', action='store_true')
    opcode = 0xf1 if parser.parse_args().call else 0xfa
    data = '60003560005260016000'
    vectors = [
        ('self-return', ACCOUNT, 5000, data+'f3'),
        ('self-revert', ACCOUNT, 5000, data+'fd'),
        ('self-return-clipped', ACCOUNT, 5000, '60003560005260026000f3'),
        ('identity-capped-gas', bytes.fromhex('ff'*12) + (4).to_bytes(20, 'big'), (1 << 256)-1, '00'),
        ('identity', (4).to_bytes(20, 'big'), 18, '00'),
        ('identity-oog', (4).to_bytes(20, 'big'), 17, '00'),
    ]
    if opcode == 0xfa:
        vectors.extend([
            ('forbidden-sstore', ACCOUNT, 5000, '600160005500'),
            ('forbidden-log', ACCOUNT, 5000, '60006000a000'),
            ('nested-call', ACCOUNT, 5000, '600060006000600060046003fa00'),
            ('other-address', bytes.fromhex('42'*20), 5000, '00'),
        ])
    cases = [run(opcode, *args) for args in vectors]
    print(json.dumps(dict(reference='py-evm 0.10.0b4 ParisVM', address=ACCOUNT.hex(), gas_limit=GAS_LIMIT, cases=cases), indent=2))
