// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract OpenInitialize {
    address public owner;
    address public implementation;

    function initialize(address newOwner) public {
        owner = newOwner;
    }

    function upgradeTo(address next) public {
        implementation = next;
    }

    fallback() external payable {
        address impl = implementation;
        assembly {
            let result := delegatecall(gas(), impl, 0, calldatasize(), 0, 0)
        }
    }
}
