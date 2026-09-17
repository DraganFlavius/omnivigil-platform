// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

interface IFeed {
    function latestAnswer() external view returns (int256);
}

interface IERC20 {
    function transfer(address, uint256) external returns (bool);
}

contract LatestAnswerRaw {
    IFeed public feed;
    IERC20 public token;

    function borrow(uint256 amount) external {
        int256 answer = feed.latestAnswer();
        require(uint256(answer) > amount);
        token.transfer(msg.sender, amount);
    }
}
