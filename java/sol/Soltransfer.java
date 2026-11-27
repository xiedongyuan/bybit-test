package com.jucoin.wallet.reconciliation.java.sol;
import lombok.extern.slf4j.Slf4j;

import java.math.BigInteger;
/**
 *
 * sol的token2022，构建交易以及如何通过密码学验证签名rsv的合法性
 * 构建完交易之后，比如传个签名机，比如（签名机服务，或者mpc 服务）  获取到签名之后，验证rsv 的合法性
 */
@Slf4j
public class Soltransfer {

    public static void solTokentransfer(){

        // 交易参数 示例
        String owner = "付款人Solana地址";
        String sourceAta = "付款人的Token2022ATA";
        String mint = "Token2022Mint地址";
        String destinationAta = "收款人的Token2022ATA";

        // 从 Solana RPC 获取最新 blockhash
        String recentBlockhash = "最新Blockhash";

        BigInteger amount = new BigInteger("1000000");
        int decimals = 6;

        // 系统钱包中预先保存的 MPC secp256k1 公钥
        String expectedPublicKey =
                "04...这里填写65字节未压缩公钥Hex";

        // 第一步：构建交易 Message
        byte[] message = SolanaTokenBuilder.buildMessage(
                owner,
                sourceAta,
                mint,
                destinationAta,
                recentBlockhash,
                amount,
                decimals
        );


        log.info("交易 Message:: {}", EcdsaRsvVerify.toHex(message));

        // （示例）第二步：将交易 Message 提交给 MPC
        MpcResponse mpcResponse = MpcClient.sign(message);

        System.out.println("MPC R: " + mpcResponse.getR());
        System.out.println("MPC S: " + mpcResponse.getS());
        System.out.println("MPC V: " + mpcResponse.getV());

        // 第三步：计算与 MPC 约定的摘要
        byte[] digest = EcdsaRsvVerify.keccak256(message);

        // 第四步：密码学验证
        boolean valid = EcdsaRsvVerify.verifyRSV(
                digest,
                mpcResponse.getR(),
                mpcResponse.getS(),
                mpcResponse.getV(),
                expectedPublicKey
        );

        if (!valid) {
            throw new RuntimeException("MPC 签名验证失败！");
        }

        log.info("MPC 签名验证成功！");
    }

}
