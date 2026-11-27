package com.jucoin.wallet.reconciliation.java.sol;
import org.bouncycastle.asn1.sec.SECNamedCurves;
import org.bouncycastle.crypto.digests.KeccakDigest;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.math.ec.ECAlgorithms;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.asn1.x9.X9ECParameters;

import java.math.BigInteger;
import java.util.Arrays;

/**
 * 核心：通过密码学验证 R、S、V
 * 这部分是重点。
 *
 * 验证分成三个步骤：
 * 1. 检查 R、S 是否在 secp256k1 合法范围内。
 * 2. 使用 ECDSA 验证 R、S 是否对应当前交易摘要。
 * 3. 根据 V 恢复公钥，并与系统事先保存的可信公钥比对。
 */
public class EcdsaRsvVerify {
    private static final X9ECParameters CURVE =
            SECNamedCurves.getByName("secp256k1");

    private static final BigInteger N = CURVE.getN();

    private static final ECDomainParameters DOMAIN =
            new ECDomainParameters(
                    CURVE.getCurve(),
                    CURVE.getG(),
                    CURVE.getN(),
                    CURVE.getH()
            );

    /**
     * 验证 MPC 返回的 RSV
     *
     * expectedPublicKey：
     * 系统预先保存的可信公钥，不能直接信任 MPC 响应里的公钥。
     */
    public static boolean verifyRSV(
            byte[] digest,
            String rHex,
            String sHex,
            int v,
            String expectedPublicKey
    ) {

        BigInteger r = new BigInteger(1, hexToBytes(rHex));
        BigInteger s = new BigInteger(1, hexToBytes(sHex));

        // 1. 检查 R、S 的合法范围
        if (r.signum() <= 0 || r.compareTo(N) >= 0) {
            throw new IllegalArgumentException("R 不合法");
        }

        if (s.signum() <= 0 || s.compareTo(N) >= 0) {
            throw new IllegalArgumentException("S 不合法");
        }

        // 2. ECDSA 公钥恢复
        int recoveryId = normalizeV(v);

        ECPoint recoveredPublicKey =
                recoverPublicKey(digest, r, s, recoveryId);

        if (recoveredPublicKey == null) {
            return false;
        }

        // 3. 使用恢复的公钥验证 ECDSA 签名
        ECDSASigner signer = new ECDSASigner();

        ECPublicKeyParameters publicKeyParameters =
                new ECPublicKeyParameters(
                        recoveredPublicKey,
                        DOMAIN
                );

        signer.init(false, publicKeyParameters);

        boolean signatureValid = signer.verifySignature(digest, r, s);

        if (!signatureValid) {
            return false;
        }

        // 4. 恢复公钥与系统可信公钥进行比较
        byte[] recoveredBytes =
                recoveredPublicKey.normalize().getEncoded(false);

        byte[] expectedBytes =
                hexToBytes(expectedPublicKey);

        ECPoint expectedPoint =
                CURVE.getCurve().decodePoint(expectedBytes);

        byte[] expectedUncompressed =
                expectedPoint.normalize().getEncoded(false);

        return Arrays.equals(recoveredBytes, expectedUncompressed);
    }

    /**
     * 根据 V 规范化 recoveryId
     * 本示例只接受 0、1、27、28。
     */
    private static int normalizeV(int v) {
        if (v == 27 || v == 28) {
            return v - 27;
        }

        if (v == 0 || v == 1) {
            return v;
        }

        throw new IllegalArgumentException(
                "不支持的 V 值：" + v
        );
    }

    /**
     * 根据 ECDSA 签名恢复公钥
     */
    private static ECPoint recoverPublicKey(
            byte[] digest,
            BigInteger r,
            BigInteger s,
            int recoveryId
    ) {

        BigInteger x = r;

        if (x.compareTo(CURVE.getCurve().getField().getCharacteristic()) >= 0) {
            return null;
        }

        // 根据 recoveryId 的奇偶性恢复 R 点
        byte[] compressed = new byte[33];

        compressed[0] = (byte) (2 + (recoveryId & 1));

        byte[] xBytes = toBytes32(x);

        System.arraycopy(xBytes, 0, compressed, 1, 32);

        ECPoint point;

        try {
            point = CURVE.getCurve().decodePoint(compressed);
        } catch (Exception e) {
            return null;
        }

        // 检查 R 是否属于正确的子群
        if (!point.multiply(N).isInfinity()) {
            return null;
        }

        BigInteger e = new BigInteger(1, digest).mod(N);

        BigInteger rInv = r.modInverse(N);

        ECPoint q = ECAlgorithms.sumOfTwoMultiplies(
                CURVE.getG(),
                e.negate().mod(N).multiply(rInv).mod(N),
                point,
                s.multiply(rInv).mod(N)
        ).normalize();

        if (q.isInfinity()) {
            return null;
        }

        return q;
    }

    /**
     * Keccak-256
     */
    public static byte[] keccak256(byte[] input) {

        KeccakDigest digest = new KeccakDigest(256);

        digest.update(input, 0, input.length);

        byte[] output = new byte[32];

        digest.doFinal(output, 0);

        return output;
    }

    private static byte[] toBytes32(BigInteger value) {

        byte[] bytes = value.toByteArray();

        byte[] result = new byte[32];

        int copyLength = Math.min(bytes.length, 32);

        System.arraycopy(
                bytes,
                bytes.length - copyLength,
                result,
                32 - copyLength,
                copyLength
        );

        return result;
    }

    public static byte[] hexToBytes(String hex) {

        if (hex.startsWith("0x")) {
            hex = hex.substring(2);
        }

        if ((hex.length() & 1) != 0) {
            hex = "0" + hex;
        }

        byte[] result = new byte[hex.length() / 2];

        for (int i = 0; i < result.length; i++) {
            result[i] = (byte) Integer.parseInt(
                    hex.substring(i * 2, i * 2 + 2), 16);
        }

        return result;
    }

    public static String toHex(byte[] bytes) {

        StringBuilder sb = new StringBuilder();

        for (byte b : bytes) {
            sb.append(String.format("%02x", b & 0xff));
        }

        return sb.toString();
    }
}
