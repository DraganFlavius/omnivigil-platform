// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

interface IERC20 {
    function transferFrom(address, address, uint256) external returns (bool);
}

contract AccountedVault {
    IERC20 public token;
    mapping(address => uint256) public shares;
    uint256 public totalSupply = 1;
    uint256 public totalAssetsAccounted = 1;

    function convertToShares(uint256 assets) public view returns (uint256) {
        return (assets * totalSupply) / totalAssetsAccounted;
    }

    function deposit(uint256 assets) external {
        token.transferFrom(msg.sender, address(this), assets);
        totalAssetsAccounted += assets;
        uint256 minted = convertToShares(assets);
        shares[msg.sender] += minted;
        totalSupply += minted;
    }
}
