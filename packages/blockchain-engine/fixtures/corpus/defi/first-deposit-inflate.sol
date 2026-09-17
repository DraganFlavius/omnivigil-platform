// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

interface IERC20 {
    function balanceOf(address) external view returns (uint256);
    function transferFrom(address, address, uint256) external returns (bool);
}

contract InflatingVault {
    IERC20 public token;
    mapping(address => uint256) public shares;
    uint256 public totalSupply;

    function convertToShares(uint256 assets) public view returns (uint256) {
        uint256 supply = totalSupply;
        if (supply == 0) return assets;
        return (assets * supply) / token.balanceOf(address(this));
    }

    function deposit(uint256 assets) external {
        uint256 minted = convertToShares(assets);
        shares[msg.sender] += minted;
        totalSupply += minted;
        token.transferFrom(msg.sender, address(this), assets);
    }
}
