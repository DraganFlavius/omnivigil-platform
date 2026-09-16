// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract OpenMint {
    mapping(address => uint256) public balanceOf;
    address public owner;

    function mint(address to, uint256 amount) public {
        balanceOf[to] += amount;
    }

    function setOwner(address next) public {
        owner = next;
    }
}
