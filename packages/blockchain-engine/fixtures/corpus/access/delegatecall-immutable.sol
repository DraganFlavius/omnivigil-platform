// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract ImmutableDelegateProxy {
    address public immutable implementation;

    constructor(address impl) {
        implementation = impl;
    }

    fallback() external payable {
        (bool ok, ) = implementation.delegatecall(msg.data);
        require(ok);
    }
}
