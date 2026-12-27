"""Reproduce the top-level contract-call fixture with py-evm 0.10.0b4."""
import json

import eth
import rlp
from eth._utils.address import generate_contract_address
from eth.rlp.accounts import Account
from eth_hash.auto import keccak
from trie import HexaryTrie

from generate import BENEFICIARY, SENDER, TEST_KEY, checkpoint
from generate_contract_creations import literal


def generate():
    assert eth.__version__ == '0.10.0b4'
    stop, returns, reverts, invalid, solidity = [bytes([octet]) * 20 for octet in range(0x41, 0x46)]
    # solc 0.8.20, Paris, optimizer 200, no CBOR metadata. Compiled source:
    # contract Constant { function answer() external pure returns (uint256) { return 42; }
    #                     function fail() external pure { revert(); } }
    answer, fail = bytes.fromhex('85bb7d69'), bytes.fromhex('a9cc4718')
    codes = {stop: bytes.fromhex('00fefd'), returns: bytes.fromhex('60006000f3'),
             reverts: bytes.fromhex('60006000fd'), invalid: bytes.fromhex('fe'),
             solidity: bytes.fromhex('6080604052348015600f57600080fd5b506004361060325760003560e01c806385bb7d69'
                                     '146037578063a9cc471814604b575b600080fd5b602a6040519081526020016040518091'
                                     '0390f35b6052600080fd5b00')}
    genesis = {address: dict(nonce=1, balance=1000, storage={7: 53}, code=program)
               for address, program in codes.items()}
    # This runtime exists only after transaction five (sender nonce 12) executes.
    # Its preimage is deliberately absent from the list of pre-existing codes.
    deployed = generate_contract_address(SENDER, 12)
    runtime = bytes.fromhex('00a5')
    rejected = generate_contract_address(SENDER, 16)
    deployed_solidity = generate_contract_address(SENDER, 17)
    constructor = bytes.fromhex('6080604052348015600f57600080fd5b5060548061001e6000396000f3fe') + codes[solidity]
    deployments = {deployed: runtime, deployed_solidity: codes[solidity]}
    # Recipient, value, calldata, post-intrinsic gas allowance, success, execution gas used.
    cases = [(stop, 17, b'\x00\x01', 37, True, 0),
             (returns, 29, b'', 6, True, 6),
             (reverts, 31, b'\xfa', 777, False, 6),
             (invalid, 43, b'', 301, False, 301),
             (returns, 47, b'', 5, False, 5),
             (b'', 53, literal(len(runtime), data=runtime), 825, True, 425),
             (deployed, 59, b'\x01\x00', 11, True, 0),
             (solidity, 0, answer, 1000, True, 146),
             (solidity, 0, fail, 1000, False, 129),
             (b'', 13, constructor, 25000, False, 45),
             (b'', 0, constructor, 25000, True, 16869),
             (deployed_solidity, 0, answer, 1000, True, 146)]

    chain, _, parent = checkpoint(genesis)
    vm = chain.get_vm()
    builder = vm.get_transaction_builder()
    txs = []
    for i, (to, value, data, allowance, _, _) in enumerate(cases):
        def unsigned(gas):
            if i == 1:  # Ordinary EIP-2930 call with a nonempty access list.
                return builder.new_unsigned_access_list_transaction(1, 7+i, 1_100_000_000, gas, to, value, data, [(to, (7,))])
            if i == 2:  # EIP-1559 signed revert refunds unused execution gas.
                return builder.new_unsigned_dynamic_fee_transaction(1, 7+i, 17, 1_000_000_000, gas, to, value, data, [])
            return vm.create_unsigned_transaction(nonce=7+i, gas_price=1_100_000_000, gas=gas, to=to, value=value, data=data)

        tx = unsigned(unsigned(100000).intrinsic_gas + allowance)
        signed = tx.as_signed_transaction(TEST_KEY) if i in (1, 2) else tx.as_signed_transaction(TEST_KEY, chain_id=1)
        txs.append(builder.decode(signed.encode()))

    mined, receipts, executions = chain.mine_all(txs)
    block = mined.imported_block
    replay, db, reference_parent = checkpoint(genesis)
    assert reference_parent.hash == parent.hash
    imported = replay.import_block(rlp.decode(rlp.encode(block), sedes=type(block)), perform_validation=True)
    assert imported.imported_block.hash == block.hash
    state = replay.get_vm(at_header=imported.imported_block.header).state
    balances = {address: account['balance'] for address, account in genesis.items()}
    balances.update(dict.fromkeys(deployments, 0))
    cumulative = fees = transferred = 0
    for tx, receipt, execution, (to, value, data, allowance, success, used) in zip(txs, receipts, executions, cases):
        assert execution.is_success == success
        target = to or generate_contract_address(SENDER, tx.nonce)
        output = deployments[target] if not to and success else b''
        if to in (solidity, deployed_solidity) and data == answer:
            output = (42).to_bytes(32, 'big')
        assert execution.output == output
        assert execution.get_gas_remaining() == allowance - used
        assert receipt.state_root == (b'\x01' if success else b'') and not receipt.logs
        gas = tx.intrinsic_gas + used
        cumulative += gas
        fees += gas * min(tx.max_fee_per_gas, block.header.base_fee_per_gas + tx.max_priority_fee_per_gas)
        assert receipt.gas_used == cumulative
        if success:
            balances[target] += value
            transferred += value
    assert cumulative == block.header.gas_used
    assert state.get_nonce(SENDER) == 7 + len(txs)
    before = replay.get_vm(at_header=parent).state
    assert state.get_balance(SENDER) == before.get_balance(SENDER) - fees - transferred
    burn = cumulative * block.header.base_fee_per_gas
    assert state.get_balance(BENEFICIARY) == before.get_balance(BENEFICIARY) + fees - burn
    assert not state.account_exists(rejected)
    for address, expected in balances.items():
        assert state.get_balance(address) == expected
        assert state.get_nonce(address) == 1
        assert state.get_storage(address, 7) == (0 if address in deployments else 53)
        assert state.get_code(address) == (deployments[address] if address in deployments else codes[address])

    trie = HexaryTrie(db, root_hash=parent.state_root)
    nodes = sorted({rlp.encode(node).hex() for address in [SENDER, BENEFICIARY, rejected, *balances]
                    for node in trie.get_proof(keccak(address))})
    # Supply an independent negative root where the reverted transaction moves its value.
    forged = HexaryTrie(db, root_hash=block.header.state_root)
    for address, delta in ((SENDER, -31), (reverts, 31)):
        key = keccak(address)
        account = rlp.decode(forged[key], sedes=Account)
        forged[key] = rlp.encode(account.copy(balance=account.balance + delta))
    return dict(source='py-evm 0.10.0b4 Paris independent block import', parent_hash=parent.hash.hex(),
                block_hash=block.hash.hex(), parent_header=rlp.encode(parent).hex(), block=rlp.encode(block).hex(),
                receipts=[r.encode().hex() for r in receipts], parent_nodes=nodes,
                codes=[program.hex() for program in codes.values()], reverted_value_state_root=forged.root_hash.hex())


if __name__ == '__main__':
    print(json.dumps(generate(), indent=2))
