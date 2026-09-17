// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract InitializedProxyLogic {
    address public owner;
    uint256 private _initialized;

    constructor() {
        _disableInitializers();
    }

    function _disableInitializers() internal {
        _initialized = 1;
    }

    function initialize(address newOwner) public {
        require(_initialized == 0);
        _initialized = 1;
        owner = newOwner;
    }
}
