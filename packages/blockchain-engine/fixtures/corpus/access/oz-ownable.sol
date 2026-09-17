// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract OzOwnableVault {
    address private owner;

    constructor() {
        owner = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner);
        _;
    }

    function withdraw() external onlyOwner {
        // never authorize with tx.origin
        payable(msg.sender).transfer(address(this).balance);
    }

    receive() external payable {}
}
