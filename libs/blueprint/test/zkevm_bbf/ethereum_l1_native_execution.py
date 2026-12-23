"""Check the fixed EVM and fee circuit against authenticated account summary changes."""

import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'ethereum_l1_storage_vm'))
from native_crypto import configure
from native_execution import (
    Execution, ROLES, _load_template, _serialized_template, execution_context, native_execution,
)


def run(backend):
    configure(backend.parent)
    directory = HERE / 'data' / 'ethereum_l1_storage'
    fixture = json.loads((directory / 'mainnet.json').read_bytes())
    statement = json.loads((directory / 'statement.json').read_bytes())
    accounts = [{f'{name}_{phase}': int(fixture['accounts'][role][phase][name])
                 for name in ('nonce', 'balance') for phase in ('before', 'after')} for role in ROLES]
    del fixture
    # The trusted circuit can be regenerated solely from public consensus data.
    if json.loads(_serialized_template()) != _load_template():
        raise AssertionError('Fixed execution circuit is not reproducible')
    with tempfile.TemporaryDirectory() as work, patch.object(Execution, 'run', side_effect=AssertionError('replayed VM')):
        output = Path(work) / 'execution.proof'
        native_execution('prove', statement, accounts, backend, output)
        native_execution('verify', statement, accounts, backend, output)
        context = execution_context(statement)
        insufficient = copy.deepcopy(accounts)
        price = context.tx.effective_gas_price
        insufficient[0]['balance_before'] = context.receipt.gas_used * price + 1
        insufficient[0]['balance_after'] = 1
        wrong_tip = copy.deepcopy(accounts)
        wrong_tip[2]['balance_after'] += 1
        wrong_store = {**statement, 'after': 'ff' * 31 + 'fe'}
        for name, claim, summaries in [('upfront fee cap', statement, insufficient),
                                       ('beneficiary tip', statement, wrong_tip),
                                       ('storage result', wrong_store, accounts)]:
            try:
                native_execution('prove', claim, summaries, backend, Path(work) / 'wrong.proof')
            except subprocess.CalledProcessError:
                print(f'Rejected incorrect {name}')
            else:
                raise AssertionError(f'Accepted incorrect {name}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('backend', type=Path)
    run(parser.parse_args().backend.resolve())
