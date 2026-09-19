// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract OriginGate {
    address public admin;

    constructor() {
        admin = msg.sender;
    }

    function drain() public {
        require(tx.origin == admin);
        payable(msg.sender).transfer(address(this).balance);
    }

    receive() external payable {}
}
