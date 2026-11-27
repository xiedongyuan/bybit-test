// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transfer(
        address to,
        uint256 amount
    ) external returns (bool);
}

contract AssetTransfer {

    // ETH 转账
    function transferETH(
        address payable to,
        uint256 amount
    ) external {
        require(to != address(0), "Invalid address");

        (bool success, ) = to.call{value: amount}("");
        require(success, "ETH transfer failed");
    }

    // ERC20 转账
    function transferToken(
        address token,
        address to,
        uint256 amount
    ) external {
        require(token != address(0), "Invalid token");
        require(to != address(0), "Invalid address");

        require(
            IERC20(token).transfer(to, amount),
            "Token transfer failed"
        );
    }

    receive() external payable {}
}