// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

interface IFeed {
    function latestRoundData()
        external
        view
        returns (uint80, int256, uint256, uint256, uint80);
}

interface IERC20 {
    function transfer(address, uint256) external returns (bool);
}

contract TwapFreshOracle {
    IFeed public feed;
    IERC20 public token;
    uint256 public obs0;
    uint256 public time0;
    uint256 public obs1;
    uint256 public time1;

    function borrow(uint256 amount) external {
        require(time1 > time0);
        (, int256 answer, , uint256 updatedAt, ) = feed.latestRoundData();
        require(updatedAt + 3600 >= block.timestamp, "stale");
        require(uint256(answer) > amount);
        token.transfer(msg.sender, amount);
    }
}
