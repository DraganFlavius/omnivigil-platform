// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract ViewOnlyBank {
    mapping(address => uint256) public balances;

    function getBalance(address account) public view returns (uint256) {
        return balances[account];
    }
}
