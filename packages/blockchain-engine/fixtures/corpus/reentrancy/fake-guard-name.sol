// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract FakeGuardBank {
    mapping(address => uint256) public balances;

    modifier nonReentrant() {
        _;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external nonReentrant {
        uint256 amount = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] = 0;
    }
}
