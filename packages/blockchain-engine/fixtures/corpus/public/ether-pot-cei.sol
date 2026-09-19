// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract EtherPot {
    mapping(address => uint256) public credit;

    function fill() external payable {
        credit[msg.sender] += msg.value;
    }

    function pull() external {
        uint256 n = credit[msg.sender];
        (bool ok, ) = msg.sender.call{value: n}("");
        require(ok);
        credit[msg.sender] = 0;
    }
}
