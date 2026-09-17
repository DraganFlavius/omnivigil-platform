// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

interface IPair {
    function getReserves() external view returns (uint112, uint112, uint32);
}

interface IERC20 {
    function transfer(address, uint256) external returns (bool);
}

contract SpotSolvency {
    IERC20 public token;

    function borrow(address pair, uint256 amount) external {
        (uint112 r0, , ) = IPair(pair).getReserves();
        require(uint256(r0) > amount);
        token.transfer(msg.sender, amount);
    }
}
