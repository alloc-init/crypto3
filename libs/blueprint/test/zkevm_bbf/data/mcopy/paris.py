"""Replay the same bytecode and gas from the pinned Nil vectors on ParisVM."""
import json
from pathlib import Path
import sys

import eth
from eth.exceptions import InvalidInstruction

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'ethereum_l1_transfer'))
from generate import RECIPIENT, SENDER, checkpoint

assert eth.__version__ == '0.10.0b4'
cases = []
for vector in json.loads((here / 'nil.json').read_text()):
    vm = checkpoint()[0].get_vm()
    result = vm.execute_bytecode(SENDER, 0, vector['entry_gas'], RECIPIENT, SENDER,
                                 0, b'', bytes.fromhex(vector['bytecode']))
    if result.is_error:
        assert isinstance(result.error, InvalidInstruction)
    cases.append(dict(name=vector['name'], invalid_opcode=result.is_error,
                      gas_remaining=result.get_gas_remaining()))
print(json.dumps(cases, indent=2))
