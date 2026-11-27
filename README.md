## contracts 文件是 合约代码
1：Eip7702.sol 通过eip7702转移资产

2：WbtcBridge  合约转移wbtc资产来铆定 btc链上的btc资产 

## java 文件是java 代码
1：EipTransfer 类是 通过eip7702转移资产

2：java/sol 目录是：sol的token2022，构建交易以及如何通过密码学验证签名rsv的合法性

3：EcdsaRsvVerify 类是 通过密码学验证签名rsv的合法性

4：SolanaTokenBuilder 类是 构建 Token-2022 交易 Message

5: Soltransfer 类是 构建 → MPC → 验签


## 题目
1：如何通过eip7702转移资产
  先发布 Eip7702.sol
在使用 java 1：EipTransfer 类调用智能合约

2：sol的token2022，构建交易以及如何通过密码学验证签名rsv的合法性
构建 → MPC → 验签  Soltransfer - SolanaTokenBuilder - EcdsaRsvVerify

3：solidity写一个合约转移wbtc资产来铆定 btc链上的btc资产

WbtcBridge类  合约转移wbtc资产来铆定 btc链上的btc资产 
