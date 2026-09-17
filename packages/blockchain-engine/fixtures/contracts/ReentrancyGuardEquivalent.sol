// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

/// Nonstandard ReentrancyGuard equivalent (modifier with an argument).
/// Used as a negative parser test — must not crash regex/IR-lite parsing.
contract GuardedVault {
    uint256 private constant _NOT_ENTERED = 1;
    uint256 private constant _ENTERED = 2;
    uint256 private _status = _NOT_ENTERED;
    mapping(address => uint256) public balances;

    modifier noReentry(uint256) {
        require(_status != _ENTERED);
        _status = _ENTERED;
        _;
        _status = _NOT_ENTERED;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external noReentry(1) {
        uint256 amount = balances[msg.sender];
        balances[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
    }
}
