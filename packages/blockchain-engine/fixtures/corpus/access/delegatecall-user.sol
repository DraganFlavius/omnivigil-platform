// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

contract UserDelegate {
    function exec(address target, bytes memory data) public {
        (bool ok, ) = address(target).delegatecall(data);
        require(ok);
    }
}
