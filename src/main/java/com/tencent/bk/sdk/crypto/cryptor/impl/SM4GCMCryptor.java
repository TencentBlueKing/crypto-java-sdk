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

package com.tencent.bk.sdk.crypto.cryptor.impl;

import com.tencent.bk.sdk.crypto.annotation.Cryptor;
import com.tencent.bk.sdk.crypto.annotation.CryptorTypeEnum;
import com.tencent.bk.sdk.crypto.cryptor.AbstractSymmetricCryptor;
import com.tencent.bk.sdk.crypto.cryptor.consts.CryptorNames;
import com.tencent.bk.sdk.crypto.exception.CryptoException;
import com.tencent.bk.sdk.crypto.util.SM4Util;
import lombok.NonNull;
import org.slf4j.helpers.FormattingTuple;
import org.slf4j.helpers.MessageFormatter;

import java.io.InputStream;
import java.io.OutputStream;

/**
 * 使用国密算法SM4/GCM/NoPadding的认证加解密实现
 */
@Cryptor(name = CryptorNames.SM4_GCM, type = CryptorTypeEnum.SYMMETRIC, priority = 1)
public class SM4GCMCryptor extends AbstractSymmetricCryptor {

    @Override
    public String getName() {
        return CryptorNames.SM4_GCM;
    }

    @Override
    public byte[] encryptIndeed(@NonNull byte[] key, @NonNull byte[] message) {
        return SM4Util.encrypt(key, message, SM4Util.TRANSFORMATION_SM4_GCM_NO_PADDING);
    }

    @Override
    public byte[] decryptIndeed(@NonNull byte[] key, @NonNull byte[] encryptedMessage) {
        return SM4Util.decrypt(key, encryptedMessage, SM4Util.TRANSFORMATION_SM4_GCM_NO_PADDING);
    }

    @Override
    public void encryptIndeed(String key, InputStream in, OutputStream out) {
        try {
            SM4Util.encrypt(key, in, out, SM4Util.TRANSFORMATION_SM4_GCM_NO_PADDING);
        } catch (Exception e) {
            FormattingTuple msg = MessageFormatter.format(
                "Fail to encrypt using SM4_GCM, key.len={}",
                key.length()
            );
            throw new CryptoException(msg.getMessage(), e);
        }
    }

    @Override
    public void decryptIndeed(String key, InputStream in, OutputStream out) {
        try {
            SM4Util.decrypt(key, in, out, SM4Util.TRANSFORMATION_SM4_GCM_NO_PADDING);
        } catch (Exception e) {
            FormattingTuple msg = MessageFormatter.format(
                "Fail to decrypt using SM4_GCM, key.len={}",
                key.length()
            );
            throw new CryptoException(msg.getMessage(), e);
        }
    }
}
