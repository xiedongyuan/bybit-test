package com.jucoin.wallet.reconciliation.java.sol;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Base64;

/**
 * 构建 Token-2022 交易 Message
 */
public class SolanaTokenBuilder {
    private static final String TOKEN_2022_PROGRAM =
            "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

    /**
     * 构建 Token-2022 TransferChecked Message
     *
     * 假设：
     * 1. payer 和 authority 是同一个地址
     * 2. sourceAta、destinationAta 已存在
     * 3. 不涉及 TransferHook 等需要额外账户的扩展
     */
    public static byte[] buildMessage(
            String owner,
            String sourceAta,
            String mint,
            String destinationAta,
            String recentBlockhash,
            BigInteger amount,
            int decimals
    ) {

        byte[] ownerBytes = Base58.decode(owner);
        byte[] sourceBytes = Base58.decode(sourceAta);
        byte[] mintBytes = Base58.decode(mint);
        byte[] destinationBytes = Base58.decode(destinationAta);
        byte[] programBytes = Base58.decode(TOKEN_2022_PROGRAM);
        byte[] blockhashBytes = Base58.decode(recentBlockhash);

        check32(ownerBytes);
        check32(sourceBytes);
        check32(mintBytes);
        check32(destinationBytes);
        check32(programBytes);
        check32(blockhashBytes);

        if (amount.signum() <= 0 ||
                amount.compareTo(BigInteger.ONE.shiftLeft(64)) >= 0) {
            throw new IllegalArgumentException("amount 超出 u64 范围");
        }

        if (decimals < 0 || decimals > 255) {
            throw new IllegalArgumentException("decimals 不合法");
        }

        // 账户顺序：
        // 0 owner       signer + writable (fee payer)
        // 1 source ATA  writable
        // 2 dest ATA    writable
        // 3 mint        readonly
        // 4 Token-2022  readonly

        List<byte[]> accounts = Arrays.asList(
                ownerBytes,
                sourceBytes,
                destinationBytes,
                mintBytes,
                programBytes
        );

        ByteBuffer message = ByteBuffer.allocate(1024);

        // Message Header
        message.put((byte) 1); // required signatures
        message.put((byte) 0); // readonly signed accounts
        message.put((byte) 2); // readonly unsigned accounts

        // Account keys
        putShortVec(message, accounts.size());

        for (byte[] account : accounts) {
            message.put(account);
        }

        // Recent blockhash
        message.put(blockhashBytes);

        // Instructions 数量
        putShortVec(message, 1);

        // Program ID Index
        message.put((byte) 4);

        // Account indices: source, mint, destination, authority
        putShortVec(message, 4);
        message.put((byte) 1);
        message.put((byte) 3);
        message.put((byte) 2);
        message.put((byte) 0);

        // TransferChecked 指令数据
        // discriminator = 12
        // amount = u64 little-endian
        // decimals = u8
        ByteBuffer instructionData =
                ByteBuffer.allocate(10).order(ByteOrder.LITTLE_ENDIAN);

        instructionData.put((byte) 12);
        instructionData.putLong(amount.longValue());
        instructionData.put((byte) decimals);

        byte[] data = instructionData.array();

        putShortVec(message, data.length);
        message.put(data);

        return Arrays.copyOf(message.array(), message.position());
    }

    private static void putShortVec(ByteBuffer buffer, int value) {
        while (true) {
            int elem = value & 0x7F;
            value >>>= 7;

            if (value == 0) {
                buffer.put((byte) elem);
                return;
            }

            buffer.put((byte) (elem | 0x80));
        }
    }

    private static void check32(byte[] value) {
        if (value.length != 32) {
            throw new IllegalArgumentException("Solana 公钥或 Blockhash 必须为32字节");
        }
    }
}
