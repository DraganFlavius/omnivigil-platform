// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract OpenTreasury {
    function payout() public {
        payable(msg.sender).transfer(address(this).balance);
    }

    receive() external payable {}
}
