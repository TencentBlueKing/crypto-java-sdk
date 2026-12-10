package com.tencent.bk.sdk.util;

import com.tencent.bk.sdk.crypto.util.SM4InputStream;
import com.tencent.bk.sdk.crypto.util.SM4OutputStream;
import com.tencent.bk.sdk.crypto.util.SM4Util;
import com.tencent.bk.sdk.crypto.util.StreamUtils;
import org.apache.commons.codec.digest.DigestUtils;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Random;

public class SM4StreamTest {
    @Test
    public void inputAndOutputTest() throws IOException {
        byte[] data = createTempData(1024);
        String key = "secretKey";

        // 明文转换成密文
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        SM4OutputStream sm4OutputStream = new SM4OutputStream(output, key);
        ByteArrayInputStream plainInputStream = new ByteArrayInputStream(data);
        StreamUtils.copy(plainInputStream, sm4OutputStream);
        byte[] encryptData = output.toByteArray();
        String encryptDataMd5 = DigestUtils.md5Hex(encryptData);
        Assertions.assertNotEquals(DigestUtils.md5Hex(data), encryptDataMd5);

        byte[] keyData = key.getBytes(StandardCharsets.UTF_8);
        byte[] decryptData = SM4Util.decrypt(keyData, encryptData);
        Assertions.assertArrayEquals(data, decryptData);

        // 密文转换成明文
        assertSuccessDecrypt(data, new ByteArrayInputStream(encryptData), key, StreamUtils.BUFFER_SIZE);
    }

    @Test
    public void bufferSizeTest() throws IOException {
        byte[] data = createTempData(10240);
        String secretKey = "secretKey";
        byte[] key = secretKey.getBytes(StandardCharsets.UTF_8);
        byte[] encryptData = SM4Util.encrypt(key, data);

        assertSuccessDecrypt(data, new ByteArrayInputStream(encryptData), secretKey, 102);
        assertSuccessDecrypt(data, new ByteArrayInputStream(encryptData), secretKey, 1024);
        assertSuccessDecrypt(data, new ByteArrayInputStream(encryptData), secretKey, 10240);
        int randomSize = new Random().nextInt(65535);
        assertSuccessDecrypt(data, new ByteArrayInputStream(encryptData), secretKey, randomSize);
    }

    @Test
    public void dataSizeTest() throws IOException {
        String secretKey = "secretKey";
        byte[] key = secretKey.getBytes(StandardCharsets.UTF_8);

        byte[] data = createTempData(1);
        assertSuccessDecrypt(data, new ByteArrayInputStream(SM4Util.encrypt(key, data)), secretKey, 1023);

        byte[] data2 = createTempData(8192);
        assertSuccessDecrypt(data2, new ByteArrayInputStream(SM4Util.encrypt(key, data2)), secretKey, 1023);

        byte[] data3 = createTempData(65535);
        assertSuccessDecrypt(data3, new ByteArrayInputStream(SM4Util.encrypt(key, data3)), secretKey, 1023);
    }

    @Test
    public void flushShouldNotResetCounterTest() throws IOException {
        String key = "BkRepoQaSm4Key16";
        byte[] chunk1 = "BK_REPO_CHUNK_01".getBytes(StandardCharsets.UTF_8);
        byte[] chunk2 = "BK_REPO_CHUNK_02".getBytes(StandardCharsets.UTF_8);

        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        try (SM4OutputStream sm4Out = new SM4OutputStream(outBuf, key)) {
            sm4Out.write(chunk1);
            sm4Out.flush();
            sm4Out.write(chunk2);
            sm4Out.flush();
        }

        byte[] cipherStream = outBuf.toByteArray();
        Assertions.assertEquals(16 + chunk1.length + chunk2.length, cipherStream.length);

        byte[] c1 = Arrays.copyOfRange(cipherStream, 16, 32);
        byte[] c2 = Arrays.copyOfRange(cipherStream, 32, 48);
        byte[] xorC = new byte[16];
        byte[] xorP = new byte[16];
        for (int i = 0; i < 16; i++) {
            xorC[i] = (byte) (c1[i] ^ c2[i]);
            xorP[i] = (byte) (chunk1[i] ^ chunk2[i]);
        }
        Assertions.assertFalse(Arrays.equals(xorC, xorP), "CTR keystream must not be reused after flush()");

        byte[] expected = new byte[chunk1.length + chunk2.length];
        System.arraycopy(chunk1, 0, expected, 0, chunk1.length);
        System.arraycopy(chunk2, 0, expected, chunk1.length, chunk2.length);
        assertSuccessDecrypt(expected, new ByteArrayInputStream(cipherStream), key, StreamUtils.BUFFER_SIZE);

        // 非16字节对齐的多次分块写入与中途 flush
        ByteArrayOutputStream multiChunkPlain = new ByteArrayOutputStream();
        ByteArrayOutputStream multiChunkCipher = new ByteArrayOutputStream();
        int[] chunkSizes = new int[]{7, 13, 19, 3, 25, 100};
        try (SM4OutputStream sm4Out = new SM4OutputStream(multiChunkCipher, key)) {
            for (int size : chunkSizes) {
                byte[] chunk = createTempData(size);
                multiChunkPlain.write(chunk);
                sm4Out.write(chunk);
                sm4Out.flush();
            }
        }
        assertSuccessDecrypt(
            multiChunkPlain.toByteArray(),
            new ByteArrayInputStream(multiChunkCipher.toByteArray()),
            key,
            17
        );
    }

    @Test
    public void closeIdempotentAndEmptyStreamTest() throws IOException {
        String key = "secretKey";
        ByteArrayOutputStream emptyCipherOut = new ByteArrayOutputStream();
        SM4OutputStream sm4Out = new SM4OutputStream(emptyCipherOut, key);
        sm4Out.close();
        // 重复 close 不应报错或破坏流
        sm4Out.close();
        Assertions.assertThrows(IOException.class, () -> sm4Out.write(1));
        assertSuccessDecrypt(new byte[0], new ByteArrayInputStream(emptyCipherOut.toByteArray()), key, 64);
    }

    @Test
    public void gcmStreamEncryptAndDecryptTest() throws IOException {
        String key = "secretKeyGcm";
        byte[] data = createTempData(10240);

        ByteArrayOutputStream cipherOut = new ByteArrayOutputStream();
        try (SM4OutputStream sm4Out = new SM4OutputStream(
            cipherOut,
            key,
            SM4Util.TRANSFORMATION_SM4_GCM_NO_PADDING
        )) {
            sm4Out.write(data, 0, 3000);
            sm4Out.flush();
            sm4Out.write(data, 3000, data.length - 3000);
        }

        byte[] cipherBytes = cipherOut.toByteArray();
        // 12字节IV + 密文 + 16字节GCM认证标签
        Assertions.assertEquals(12 + data.length + 16, cipherBytes.length);

        for (int bufSize : new int[]{102, 512, StreamUtils.BUFFER_SIZE}) {
            try (SM4InputStream sm4In = new SM4InputStream(
                new ByteArrayInputStream(cipherBytes),
                key,
                bufSize,
                SM4Util.TRANSFORMATION_SM4_GCM_NO_PADDING
            )) {
                ByteArrayOutputStream plainOut = new ByteArrayOutputStream();
                StreamUtils.copy(sm4In, plainOut);
                Assertions.assertArrayEquals(data, plainOut.toByteArray());
            }
        }

        // 篡改密文应导致GCM认证标签校验失败
        byte[] tampered = cipherBytes.clone();
        tampered[tampered.length - 1] ^= 0x01;
        Assertions.assertThrows(IllegalStateException.class, () -> {
            try (SM4InputStream sm4In = new SM4InputStream(
                new ByteArrayInputStream(tampered),
                key,
                SM4Util.TRANSFORMATION_SM4_GCM_NO_PADDING
            )) {
                StreamUtils.copy(sm4In, new ByteArrayOutputStream());
            }
        });
    }

    private byte[] createTempData(int size) {
        byte[] data = new byte[size];
        new Random().nextBytes(data);
        return data;
    }

    private void assertSuccessDecrypt(byte[] except, InputStream in, String key, int size) throws IOException {
        SM4InputStream sm4InputStream = new SM4InputStream(in, key, size);
        ByteArrayOutputStream plainOutputStream = new ByteArrayOutputStream();
        StreamUtils.copy(sm4InputStream, plainOutputStream);
        Assertions.assertArrayEquals(except, plainOutputStream.toByteArray());
    }
}
