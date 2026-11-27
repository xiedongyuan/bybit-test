package com.jucoin.wallet.reconciliation.java;

import lombok.extern.slf4j.Slf4j;
import org.web3j.crypto.Credentials;
import org.web3j.crypto.Sign;
import org.web3j.crypto.Hash;
import org.web3j.rlp.*;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.http.HttpService;
import org.web3j.protocol.core.DefaultBlockParameterName;
import org.web3j.utils.Numeric;
import org.web3j.abi.FunctionEncoder;
import org.web3j.abi.datatypes.Function;
import org.web3j.abi.datatypes.Address;
import org.web3j.abi.datatypes.generated.Uint256;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.Collections;

/**
 * 如何通过eip7702转移资产
 */
@Slf4j
public class EIP7702Transfer {

    /**
     * https://你的节点rpc 地址
     */
    private static final String RPC =
            "";

    /**
     * 你的私钥
     */
    private static final String PRIVATE_KEY =
            "";

    /**
     * Delegate 合约地址
     */
    private static final String DELEGATE_ADDRESS =
            "0x1111111111111111111111111111111111111111";

    /**
     *资产接收方的钱包地址
     */
    private static final String RECEIVER =
            "0x2222222222222222222222222222222222222222";

    /**
     *Ethereum 主网上 USDT（ERC20）的智能合约地址
     */
    private static final String USDT =
            "";

    /**
     *EIP-7702 授权并执行资产转移
     */
    public static void signEip7702() throws Exception {

        // 1. 创建 Web3j 客户端，连接以太坊 RPC 节点
        Web3j web3j = Web3j.build(new HttpService(RPC));

        // 2. 根据用户私钥创建钱包凭证
        // 后续 Authorization 签名和 Type 4 交易签名都使用该私钥
        Credentials credentials =
                Credentials.create(PRIVATE_KEY);

        // 3. 指定目标区块链 ID
        // Ethereum Mainnet 的 ChainId 为 1
        BigInteger chainId = BigInteger.ONE;

        // 4. 获取当前 EOA 钱包地址
        String sender = credentials.getAddress();

        // 5. 获取账户当前交易 Nonce
        // PENDING 表示包含待处理交易的最新 Nonce
        BigInteger txNonce = web3j.ethGetTransactionCount(
                sender,
                DefaultBlockParameterName.PENDING
        ).send().getTransactionCount();

        // 6. 构造 Authorization 授权 Nonce
        // 当授权者和外层交易发送者是同一个 EOA 时，
        // 外层交易会先消耗一个 Nonce，
        // 因此授权 Nonce 使用 txNonce + 1
        BigInteger authNonce = txNonce.add(BigInteger.ONE);

        // 7. 构造 EIP-7702 Authorization 授权签名
        // chainId：授权所属区块链
        // DELEGATE_ADDRESS：委托执行的智能合约地址
        // authNonce：授权使用的 Nonce
        // 内部通过 Keccak256 + ECDSA 生成 r、s、yParity
        Authorization authorization = signAuthorization(
                credentials,
                chainId,
                DELEGATE_ADDRESS,
                authNonce
        );

        log.info("Authorization 签名完成:");

        // 8. 构造 ERC20 转账 calldata
        // 将合约方法及参数进行 ABI 编码
        // 注意：这里必须编码 Delegate 合约的 transferToken 方法
        // 不是直接编码 USDT 合约的 transfer 方法
        String data = encodeDelegateTransferToken(
                USDT,
                RECEIVER,
                new BigInteger("100000000")
        );

        // 9. 设置 EIP-1559 Gas 参数

        // 优先手续费：1 Gwei
        BigInteger maxPriorityFee =
                BigInteger.valueOf(1_000_000_000L);

        // 最大手续费：30 Gwei
        BigInteger maxFee =
                BigInteger.valueOf(30_000_000_000L);

        // 最大 Gas 使用量
        BigInteger gasLimit =
                BigInteger.valueOf(150000);

        // 10. 构造并签署 EIP-7702 Type 4 交易
        String rawTx = buildAndSignType4Transaction(
                credentials,       // 交易发送者的钱包凭证
                chainId,            // 区块链 ID
                txNonce,            // 外层交易 Nonce
                maxPriorityFee,     // 优先手续费
                maxFee,             // 最大手续费
                gasLimit,           // Gas 限制
                sender,             // 交易目标：用户自己的 EOA
                BigInteger.ZERO,    // ETH 附带转账金额
                data,               // Delegate 合约方法的 ABI 编码
                authorization       // EIP-7702 授权列表
        );

        // 11. 广播已经签名的 Type 4 原始交易
        String txHash = web3j.ethSendRawTransaction(
                rawTx
        ).send().getTransactionHash();

        // 12. 输出交易哈希，后续可通过交易哈希查询执行结果
        log.info("Transaction Hash {} ",txHash);
        // 13. 关闭 Web3j RPC 连接
        web3j.shutdown();
    }


    /**
     * EIP-7702 Authorization 授权签名
     *
     * @param credentials    EOA 钱包凭证，包含私钥
     * @param chainId        区块链 ID，例如 Ethereum Mainnet = 1
     * @param delegateAddress 委托执行的智能合约地址
     * @param nonce          授权账户的 Nonce
     * @return Authorization 授权签名对象
     */
    public static Authorization signAuthorization(
            Credentials credentials,
            BigInteger chainId,
            String delegateAddress,
            BigInteger nonce
    ) {

        // 1. 将 Delegate 合约地址从十六进制字符串转换成字节数组
        // 例如：0x1234... 转换为 20 字节地址数据
        byte[] addressBytes =
                Numeric.hexStringToByteArray(delegateAddress);

        // 2. 构造 Authorization 原始授权数据
        // 按照 EIP-7702 规范，授权数据包含三个字段：
        // chainId：授权所属链 ID
        // address：委托执行的合约地址
        // nonce：授权账户的 Nonce
        RlpList authorizationPayload = new RlpList(
                RlpString.create(chainId),
                RlpString.create(addressBytes),
                RlpString.create(nonce)
        );

        // 3. 对授权数据进行 RLP 编码
        // 将三个字段按照 Ethereum RLP 规则编码成字节数组
        byte[] rlp = RlpEncoder.encode(authorizationPayload);

        // 4. 在 RLP 编码数据前面添加 0x05 标识
        // 0x05 是 EIP-7702 Authorization 签名使用的 MAGIC 前缀
        byte[] message = new byte[rlp.length + 1];

        message[0] = 0x05;

        // 将 RLP 数据复制到 message 数组中
        // 从下标 1 开始，保留第一个字节作为 0x05 前缀
        System.arraycopy(
                rlp, 0,
                message, 1,
                rlp.length
        );

        // 5. 对完整授权消息执行 Keccak256 哈希
        // 得到后续 ECDSA 签名使用的消息摘要
        byte[] hash = Hash.sha3(message);

        // 6. 使用 EOA 私钥进行 ECDSA 数字签名
        // credentials.getEcKeyPair() 获取钱包椭圆曲线密钥对
        // false 表示输入已经是哈希，不再进行 SHA3 二次哈希
        Sign.SignatureData signature = Sign.signMessage(
                hash,
                credentials.getEcKeyPair(),
                false
        );

        // 7. 获取签名恢复标识 yParity
        // Ethereum 签名 V 通常为 27 或 28
        // EIP-7702 使用 0 或 1
        int yParity = signature.getV()[0] - 27;

        // 8. 组装最终 Authorization 对象
        // 包含链 ID、委托地址、Nonce、签名恢复标识、R、S
        return new Authorization(
                chainId,
                addressBytes,
                nonce,
                BigInteger.valueOf(yParity),
                Numeric.toBigInt(signature.getR()),
                Numeric.toBigInt(signature.getS())
        );
    }


    /**
     * 构造并签署 EIP-7702 Type 4 交易
     *
     * @param credentials       EOA 钱包凭证，包含私钥
     * @param chainId           区块链 ID
     * @param nonce             外层交易 Nonce
     * @param maxPriorityFee    最大优先手续费
     * @param maxFee            最大总手续费
     * @param gasLimit          Gas 限制
     * @param to                交易目标地址，这里通常是用户自己的 EOA
     * @param value             转账 ETH 数量，单位 Wei
     * @param data              合约调用 ABI 编码数据
     * @param authorization     EIP-7702 授权签名对象
     * @return                  已签名的原始 Type 4 交易
     */
    public static String buildAndSignType4Transaction(
            Credentials credentials,
            BigInteger chainId,
            BigInteger nonce,
            BigInteger maxPriorityFee,
            BigInteger maxFee,
            BigInteger gasLimit,
            String to,
            BigInteger value,
            String data,
            Authorization authorization
    ) {

        // 1. 构造 Authorization Tuple 授权元组
        // 每个授权元组包含 6 个字段：
        // chainId：授权所属链 ID
        // address：被委托执行的合约地址
        // nonce：授权账户的 Nonce
        // yParity：ECDSA 公钥恢复标识
        // r：ECDSA 签名参数 r
        // s：ECDSA 签名参数 s
        RlpList authTuple = new RlpList(
                RlpString.create(authorization.chainId),
                RlpString.create(authorization.address),
                RlpString.create(authorization.nonce),
                RlpString.create(authorization.yParity),
                RlpString.create(authorization.r),
                RlpString.create(authorization.s)
        );

        // 2. 构造 Authorization List
        // EIP-7702 支持一个交易携带多个授权
        // 这里演示只携带一个 Authorization
        RlpList authorizationList = new RlpList(authTuple);

        // 3. 构造 Access List
        // 当前示例不需要访问列表，因此使用空列表
        RlpList accessList = new RlpList();

        // 4. 构造 Type 4 未签名交易
        // Type 4 交易在签名前包含 10 个字段
        //
        // 交易字段顺序：
        RlpList unsignedTransaction = new RlpList(

                RlpString.create(chainId),
                RlpString.create(nonce),
                RlpString.create(maxPriorityFee),
                RlpString.create(maxFee),
                RlpString.create(gasLimit),
                // 交易目标地址
                // EIP-7702 场景通常设置为授权者自己的 EOA 地址
                RlpString.create(
                        Numeric.hexStringToByteArray(to)
                ),
                // 本次交易附带的 ETH 数量，单位 Wei
                RlpString.create(value),
                // 合约调用数据
                RlpString.create(
                        Numeric.hexStringToByteArray(data)
                ),
                accessList,
                authorizationList
        );

        // 5. 将未签名交易进行 RLP 编码
        // 将交易的 10 个字段序列化成字节数组
        byte[] unsignedRlp =
                RlpEncoder.encode(unsignedTransaction);

        // 6. 构造外层交易签名消息
        // EIP-7702 Type 4 交易签名格式：
        // keccak256(0x04 || RLP(交易字段))
        byte[] signingMessage =
                new byte[unsignedRlp.length + 1];

        // 第一个字节设置为 0x04
        // 代表 EIP-7702 Type 4 交易类型
        signingMessage[0] = 0x04;

        // 将 RLP 编码数据复制到签名消息中
        // 从下标 1 开始，保留第一个字节作为交易类型标识
        System.arraycopy(
                unsignedRlp, 0,
                signingMessage, 1,
                unsignedRlp.length
        );

        // 7. 对完整 Type 4 签名消息进行 Keccak256 哈希
        // 得到外层交易的签名摘要
        byte[] txHash = Hash.sha3(signingMessage);

        // 8. 使用 EOA 私钥对外层交易进行 ECDSA 签名
        // 注意：这次签名与 Authorization 签名是独立的
        // Authorization：授权委托合约
        // Transaction：授权交易发送和执行
        Sign.SignatureData txSignature =
                Sign.signMessage(
                        txHash,
                        credentials.getEcKeyPair(),
                        false
                );

        // 9. 获取交易签名的 yParity
        // 签名返回的 V 通常是 27 或 28
        // Type 4 交易中使用 0 或 1
        BigInteger yParity = BigInteger.valueOf(
                txSignature.getV()[0] - 27
        );

        // 10. 构造完整的已签名交易
        // 在原来的 10 个字段后面增加 3 个签名字段：
        // yParity：签名恢复标识
        // r：ECDSA 签名参数
        // s：ECDSA 签名参数
        RlpList signedTransaction = new RlpList(
                RlpString.create(chainId),
                RlpString.create(nonce),
                RlpString.create(maxPriorityFee),
                RlpString.create(maxFee),
                RlpString.create(gasLimit),
                RlpString.create(
                        Numeric.hexStringToByteArray(to)
                ),
                RlpString.create(value),
                RlpString.create(
                        Numeric.hexStringToByteArray(data)
                ),
                accessList,
                authorizationList,
                RlpString.create(yParity),
                RlpString.create(
                        Numeric.toBigInt(txSignature.getR())
                ),
                RlpString.create(
                        Numeric.toBigInt(txSignature.getS())
                )
        );

        // 11. 对完整的 13 个字段进行 RLP 编码
        // 得到已经签名的交易数据
        byte[] signedRlp =
                RlpEncoder.encode(signedTransaction);

        // 12. 在完整 RLP 数据前面添加 Type 4 标识 0x04
        // 最终交易格式：
        // 0x04 || RLP(13 个交易字段)
        byte[] rawTransaction =
                new byte[signedRlp.length + 1];

        rawTransaction[0] = 0x04;

        // 将已签名的 RLP 数据复制到最终交易数组
        System.arraycopy(
                signedRlp, 0,
                rawTransaction, 1,
                signedRlp.length
        );

        // 13. 转换为十六进制字符串
        // 返回值可以传给 eth_sendRawTransaction 广播
        return Numeric.toHexString(rawTransaction);
    }


    /**
     * ERC20 transfer ABI 编码
     */
    public static String encodeERC20Transfer(
            String receiver,
            BigInteger amount
    ) {

        Function function = new Function(
                "transfer",
                Arrays.asList(
                        new Address(receiver),
                        new Uint256(amount)
                ),
                Collections.emptyList()
        );

        return FunctionEncoder.encode(function);
    }

    /**
     * Authorization 数据结构
     */
    public static class Authorization {

        BigInteger chainId;
        byte[] address;
        BigInteger nonce;
        BigInteger yParity;
        BigInteger r;
        BigInteger s;

        public Authorization(
                BigInteger chainId,
                byte[] address,
                BigInteger nonce,
                BigInteger yParity,
                BigInteger r,
                BigInteger s
        ) {
            this.chainId = chainId;
            this.address = address;
            this.nonce = nonce;
            this.yParity = yParity;
            this.r = r;
            this.s = s;
        }
    }
}

