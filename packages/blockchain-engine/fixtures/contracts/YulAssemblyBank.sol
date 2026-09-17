// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract YulBank {
    mapping(address => uint256) public balances;

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        assembly {
            let ok := call(gas(), caller(), amount, 0, 0, 0, 0)
            if iszero(ok) { revert(0, 0) }
        }
        balances[msg.sender] = 0;
    }
}
