// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract Ledger {
    mapping(address => uint256) public pots;

    function seed() external payable {
        pots[msg.sender] += msg.value;
    }

    function cashOut() public {
        uint256 n = pots[msg.sender];
        (bool ok, ) = msg.sender.call{value: n}("");
        require(ok);
        pots[msg.sender] = 0;
    }
}

contract PublicLedger is Ledger {}
