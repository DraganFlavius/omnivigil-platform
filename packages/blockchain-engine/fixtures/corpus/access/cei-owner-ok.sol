// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract ViewOwnerOk {
    mapping(address => uint256) public balances;

    function getBalance(address account) public view returns (uint256) {
        return balances[account];
    }

    function identity(uint256 x) public pure returns (uint256) {
        return x;
    }
}
