// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract ReadonlyViewBank {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] = 0;
    }

    function getBalance(address account) public view returns (uint256) {
        return balances[account];
    }
}
