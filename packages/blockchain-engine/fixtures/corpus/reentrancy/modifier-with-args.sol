// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract ArgLockBank {
    uint256 private _status = 1;
    mapping(address => uint256) public balances;

    modifier lock(uint256) {
        require(_status != 2);
        _status = 2;
        _;
        _status = 1;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external lock(1) {
        uint256 amount = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] = 0;
    }
}
