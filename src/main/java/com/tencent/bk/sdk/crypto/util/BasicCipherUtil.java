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

import javax.crypto.Cipher;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * 基础加解密操作工具类
 */
public class BasicCipherUtil {

    protected static void write(InputStream in, OutputStream out, Cipher cipher) throws Exception {
        byte[] iBuffer = new byte[1024];
        int len;
        while ((len = in.read(iBuffer)) != -1) {
            byte[] oBuffer = cipher.update(iBuffer, 0, len);
            if (oBuffer != null) {
                out.write(oBuffer);
            }
        }
        byte[] oBuffer = cipher.doFinal();
        if (oBuffer != null) {
            out.write(oBuffer);
        }
    }

    /**
     * 从输入流头部完整读取指定长度的IV字节
     *
     * @param in       输入流
     * @param ivLength IV长度
     * @return IV字节数组
     * @throws IOException 读取异常
     */
    protected static byte[] readIv(InputStream in, int ivLength) throws IOException {
        byte[] iv = new byte[ivLength];
        int offset = 0;
        while (offset < ivLength) {
            int read = in.read(iv, offset, ivLength - offset);
            if (read == -1) {
                throw new IllegalStateException("Broken iv data.");
            }
            offset += read;
        }
        return iv;
    }
}
