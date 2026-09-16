// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract RugToken {
    address public owner;
    uint256 public taxFee;
    bool public tradingOpen;
    mapping(address => bool) public isBlacklisted;

    constructor() {
        owner = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner);
        _;
    }

    function setTaxFee(uint256 fee) external onlyOwner {
        taxFee = fee;
    }

    function enableTrading() external onlyOwner {
        tradingOpen = true;
    }

    function blacklist(address user, bool value) external onlyOwner {
        isBlacklisted[user] = value;
    }

    function _transfer(address from, address to, uint256 amount) internal {
        require(tradingOpen || from == owner);
        require(!isBlacklisted[from]);
        amount;
        to;
    }
}
