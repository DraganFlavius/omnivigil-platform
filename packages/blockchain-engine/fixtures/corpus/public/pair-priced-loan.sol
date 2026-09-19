// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

interface IAmmPair {
    function getReserves() external view returns (uint112, uint112, uint32);
}

interface IERC20 {
    function transfer(address, uint256) external returns (bool);
}

contract PairPricedLoan {
    IERC20 public asset;

    function take(address pair, uint256 want) external {
        (uint112 a, , ) = IAmmPair(pair).getReserves();
        require(uint256(a) > want);
        asset.transfer(msg.sender, want);
    }
}
