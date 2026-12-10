/*
 * Tencent is pleased to support the open source community by making 蓝鲸加解密Java SDK（crypto-java-sdk） available.
 *
 * Copyright (C) 2021 THL A29 Limited, a Tencent company.  All rights reserved.
 *
 * 蓝鲸加解密Java SDK（crypto-java-sdk） is licensed under the MIT License.
 *
 * License for 蓝鲸加解密Java SDK（crypto-java-sdk）:
 * --------------------------------------------------------------------
 * Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
 * documentation files (the "Software"), to deal in the Software without restriction, including without limitation
 * the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and
 * to permit persons to whom the Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all copies or substantial portions of
 * the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO
 * THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF
 * CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
 * IN THE SOFTWARE.
 */

package com.tencent.bk.sdk.crypto.util;

import com.tencent.bk.sdk.crypto.exception.CryptoException;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;

/**
 * 对称加密算法AES相关操作工具类
 */
public class AESUtil extends BasicCipherUtil {
    /**
     * 加密/解密算法/工作模式/填充方式（默认CTR模式）
     */
    public static final String TRANSFORMATION_AES_CTR_NO_PADDING = "AES/CTR/NoPadding";
    /**
     * 加密/解密算法/工作模式/填充方式（带认证标签的GCM模式）
     */
    public static final String TRANSFORMATION_AES_GCM_NO_PADDING = "AES/GCM/NoPadding";
    /**
     * 默认加密/解密算法/工作模式/填充方式
     */
    private static final String CIPHER_ALGORITHM = TRANSFORMATION_AES_CTR_NO_PADDING;
    /**
     * GCM工作模式下的初始化向量长度（推荐12字节）
     */
    private static final int GCM_IV_LENGTH = 12;
    /**
     * GCM工作模式下的认证标签长度（单位：bit）
     */
    private static final int GCM_TAG_BIT_LENGTH = 128;
    /**
     * GCM工作模式下的认证标签长度（单位：byte）
     */
    private static final int GCM_TAG_BYTE_LENGTH = GCM_TAG_BIT_LENGTH / 8;
    /**
     * 随机数发生器，用于生成GCM模式随机IV
     */
    private static final SecureRandom RANDOM = new SecureRandom();

    /**
     * 加密数据（默认使用AES/CTR/NoPadding）
     *
     * @param data 待加密数据
     * @param key  密钥
     * @return byte[] 加密后的数据
     */
    public static byte[] encrypt(byte[] data, byte[] key) throws Exception {
        return encrypt(data, key, CIPHER_ALGORITHM);
    }

    /**
     * 使用指定的AES工作模式加密数据
     *
     * @param data           待加密数据
     * @param key            密钥
     * @param transformation 算法/工作模式/填充方式，支持 {@link #TRANSFORMATION_AES_CTR_NO_PADDING}
     *                       和 {@link #TRANSFORMATION_AES_GCM_NO_PADDING}
     * @return byte[] 加密后的数据
     */
    public static byte[] encrypt(byte[] data, byte[] key, String transformation) throws Exception {
        if (data == null || data.length == 0) {
            return data;
        }
        if (key == null || key.length == 0) {
            throw new CryptoException("encrypt key is invalid: null or empty");
        }
        boolean gcmMode = isGcmTransformation(transformation);
        Cipher cipher = Cipher.getInstance(transformation);
        byte[] iv = initEncryptCipher(cipher, key, gcmMode);

        byte[] finalData = cipher.doFinal(data);
        if (iv == null) {
            throw new RuntimeException(String.format("CIPHER_ALGORITHM %s is invalid", transformation));
        }
        byte[] finalDataWithIv = new byte[finalData.length + iv.length];
        System.arraycopy(iv, 0, finalDataWithIv, 0, iv.length);
        System.arraycopy(finalData, 0, finalDataWithIv, iv.length, finalData.length);
        return finalDataWithIv;
    }

    /**
     * 对输入流中的数据加密，并写入到输出流中（默认使用AES/CTR/NoPadding）
     * 注意：该方法不对输入流与输出流做关闭操作，需要外层调用方自行处理
     *
     * @param key 密钥
     * @param in  输入流
     * @param out 输出流
     */
    public static void encrypt(String key, InputStream in, OutputStream out) throws Exception {
        encrypt(key, in, out, CIPHER_ALGORITHM);
    }

    /**
     * 使用指定的AES工作模式对输入流中的数据加密，并写入到输出流中
     * 注意：该方法不对输入流与输出流做关闭操作，需要外层调用方自行处理
     *
     * @param key            密钥
     * @param in             输入流
     * @param out            输出流
     * @param transformation 算法/工作模式/填充方式，支持 {@link #TRANSFORMATION_AES_CTR_NO_PADDING}
     *                       和 {@link #TRANSFORMATION_AES_GCM_NO_PADDING}
     */
    public static void encrypt(String key, InputStream in, OutputStream out, String transformation) throws Exception {
        boolean gcmMode = isGcmTransformation(transformation);
        byte[] keyBytes = key.getBytes(StandardCharsets.UTF_8);
        Cipher cipher = Cipher.getInstance(transformation);
        byte[] arr = initEncryptCipher(cipher, keyBytes, gcmMode);
        if (arr == null) {
            throw new RuntimeException(String.format("CIPHER_ALGORITHM %s is invalid", transformation));
        }
        out.write(arr);
        write(in, out, cipher);
    }

    /**
     * 解密数据（默认使用AES/CTR/NoPadding）
     *
     * @param data 待解密数据
     * @param key  密钥
     * @return byte[] 解密后的数据
     */
    public static byte[] decrypt(byte[] data, byte[] key) throws Exception {
        return decrypt(data, key, CIPHER_ALGORITHM);
    }

    /**
     * 使用指定的AES工作模式解密数据
     *
     * @param data           待解密数据
     * @param key            密钥
     * @param transformation 算法/工作模式/填充方式，支持 {@link #TRANSFORMATION_AES_CTR_NO_PADDING}
     *                       和 {@link #TRANSFORMATION_AES_GCM_NO_PADDING}
     * @return byte[] 解密后的数据
     */
    public static byte[] decrypt(byte[] data, byte[] key, String transformation) throws Exception {
        if (data == null || data.length == 0) {
            return data;
        }
        if (key == null || key.length == 0) {
            throw new CryptoException("decrypt key is invalid: null or empty");
        }
        boolean gcmMode = isGcmTransformation(transformation);
        Cipher cipher = Cipher.getInstance(transformation);
        int ivLength = gcmMode ? GCM_IV_LENGTH : cipher.getBlockSize();
        int minLength = gcmMode ? (GCM_IV_LENGTH + GCM_TAG_BYTE_LENGTH) : ivLength;
        if (data.length < minLength) {
            throw new CryptoException("Unexpected encrypted data length: " + data.length);
        }
        AlgorithmParameterSpec paramSpec = getDecryptParamSpec(data, ivLength, gcmMode);
        cipher.init(Cipher.DECRYPT_MODE, getKeySpec(cipher, key), paramSpec);
        byte[] dataWithoutIv = new byte[data.length - ivLength];
        System.arraycopy(data, ivLength, dataWithoutIv, 0, data.length - ivLength);
        return cipher.doFinal(dataWithoutIv);
    }

    /**
     * 对输入流中的数据解密，并写入到输出流中（默认使用AES/CTR/NoPadding）
     * 注意：该方法不对输入流与输出流做关闭操作，需要外层调用方自行处理
     *
     * @param key 密钥
     * @param in  输入流
     * @param out 输出流
     */
    public static void decrypt(String key, InputStream in, OutputStream out) throws Exception {
        decrypt(key, in, out, CIPHER_ALGORITHM);
    }

    /**
     * 使用指定的AES工作模式对输入流中的数据解密，并写入到输出流中
     * 注意：该方法不对输入流与输出流做关闭操作，需要外层调用方自行处理
     *
     * @param key            密钥
     * @param in             输入流
     * @param out            输出流
     * @param transformation 算法/工作模式/填充方式，支持 {@link #TRANSFORMATION_AES_CTR_NO_PADDING}
     *                       和 {@link #TRANSFORMATION_AES_GCM_NO_PADDING}
     */
    public static void decrypt(String key, InputStream in, OutputStream out, String transformation) throws Exception {
        boolean gcmMode = isGcmTransformation(transformation);
        byte[] keyBytes = key.getBytes(StandardCharsets.UTF_8);
        Cipher cipher = Cipher.getInstance(transformation);
        int ivLength = gcmMode ? GCM_IV_LENGTH : cipher.getBlockSize();
        byte[] iv = readIv(in, ivLength);
        AlgorithmParameterSpec paramSpec = gcmMode
            ? new GCMParameterSpec(GCM_TAG_BIT_LENGTH, iv)
            : new IvParameterSpec(iv);
        cipher.init(Cipher.DECRYPT_MODE, getKeySpec(cipher, keyBytes), paramSpec);
        write(in, out, cipher);
    }

    private static boolean isGcmTransformation(String transformation) {
        if (TRANSFORMATION_AES_GCM_NO_PADDING.equals(transformation)) {
            return true;
        }
        if (TRANSFORMATION_AES_CTR_NO_PADDING.equals(transformation)) {
            return false;
        }
        throw new IllegalArgumentException("Unsupported AES transformation: " + transformation);
    }

    private static byte[] initEncryptCipher(Cipher cipher, byte[] key, boolean gcmMode) throws Exception {
        SecretKeySpec keySpec = getKeySpec(cipher, key);
        if (gcmMode) {
            byte[] iv = new byte[GCM_IV_LENGTH];
            RANDOM.nextBytes(iv);
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, new GCMParameterSpec(GCM_TAG_BIT_LENGTH, iv));
            return iv;
        }
        cipher.init(Cipher.ENCRYPT_MODE, keySpec);
        return cipher.getIV();
    }

    private static AlgorithmParameterSpec getDecryptParamSpec(byte[] data, int ivLength, boolean gcmMode) {
        byte[] iv = new byte[ivLength];
        System.arraycopy(data, 0, iv, 0, iv.length);
        return gcmMode ? new GCMParameterSpec(GCM_TAG_BIT_LENGTH, iv) : new IvParameterSpec(iv);
    }

    private static SecretKeySpec getKeySpec(Cipher cipher, byte[] key)
        throws NoSuchAlgorithmException, NoSuchProviderException {
        KeyGenerator kgen = KeyGenerator.getInstance("AES");
        SecureRandom random = SecureRandom.getInstance("SHA1PRNG", "SUN");
        random.setSeed(key);
        kgen.init(cipher.getBlockSize() * 8, random);
        return new SecretKeySpec(kgen.generateKey().getEncoded(), "AES");
    }
}
