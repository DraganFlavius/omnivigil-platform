// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

interface IPair {
    function getReserves() external view returns (uint112, uint112, uint32);
}

contract SpotOracleLending {
    function collateralValue(address pair) external view returns (uint256) {
        (uint112 r0, , ) = IPair(pair).getReserves();
        return uint256(r0);
    }

    function borrow(address pair, uint256 amount) external {
        uint256 value = collateralValue(pair);
        require(value > amount);
    }
}
