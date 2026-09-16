// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract SafeBank {
    mapping(address => uint256) public balances;
    uint256 private locked;

    modifier nonReentrant() {
        require(locked == 0);
        locked = 1;
        _;
        locked = 0;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external nonReentrant {
        uint256 amount = balances[msg.sender];
        balances[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
    }
}
