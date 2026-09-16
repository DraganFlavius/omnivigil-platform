// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract NaiveVault {
    mapping(address => uint256) public shares;
    IERC20 public token;

    function totalAssets() public view returns (uint256) {
        return token.balanceOf(address(this));
    }

    function deposit(uint256 amount) external {
        uint256 supply = totalSupply();
        uint256 assets = token.balanceOf(address(this));
        uint256 minted = supply == 0 ? amount : (amount * supply) / assets;
        shares[msg.sender] += minted;
        token.transferFrom(msg.sender, address(this), amount);
    }

    function totalSupply() public view returns (uint256) {
        return 1;
    }

    function convertToShares(uint256 amount) public view returns (uint256) {
        return (amount * totalSupply()) / token.balanceOf(address(this));
    }
}

interface IERC20 {
    function balanceOf(address) external view returns (uint256);
    function transferFrom(address, address, uint256) external returns (bool);
}
