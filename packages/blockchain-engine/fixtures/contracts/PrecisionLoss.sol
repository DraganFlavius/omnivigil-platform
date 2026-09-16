// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract PrecisionFee {
    function takeFee(uint256 amount, uint256 total) external pure returns (uint256) {
        return amount / total * 100;
    }
}
