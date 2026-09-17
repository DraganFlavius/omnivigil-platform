// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract MissingOnlyOwner {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function setOwner(address next) public {
        owner = next;
    }

    function withdraw() public {
        payable(msg.sender).transfer(address(this).balance);
    }

    receive() external payable {}
}
