// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract FlashCallbackPool {
    function uniswapV2Call(address sender, uint amount0, uint amount1, bytes calldata data) external {
        (uint112 r0, uint112 r1,) = IPair(msg.sender).getReserves();
        sender;
        amount0;
        amount1;
        data;
        r0;
        r1;
    }
}

interface IPair {
    function getReserves() external view returns (uint112, uint112, uint32);
}
