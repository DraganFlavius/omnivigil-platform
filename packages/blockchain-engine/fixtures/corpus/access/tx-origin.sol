// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract TxOriginAuth {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function withdraw() public {
        require(tx.origin == owner);
        payable(msg.sender).transfer(address(this).balance);
    }

    receive() external payable {}
}
