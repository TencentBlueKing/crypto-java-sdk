

[![license](https://img.shields.io/badge/license-MIT-brightgreen.svg?style=flat)](https://github.com/TencentBlueKing/crypto-java-sdk/blob/master/LICENSE.txt) [![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](https://github.com/TencentBlueKing/crypto-java-sdk/pulls)

## Overview

crypto-java-sdk是蓝鲸Java系产品使用的一套加解密算法工具包，该工具包提供统一的加解密算法接口，并基于底层国密算法库提供默认的国密算法实现，支持灵活的自定义扩展，基于蓝鲸各产品间的约定使用统一的配置与参数，屏蔽细节，便于上层业务开箱即用以及切换使用多种加解密算法。  

## Features

对称加密：
- SM4（默认使用国密算法 `SM4/CTR/NoPadding` 进行加解密，保持存量密文兼容）
- SM4_GCM（使用国密算法 `SM4/GCM/NoPadding` 进行认证加解密，提供密文完整性与防篡改校验）
- AES（默认使用国际算法 `AES/CTR/NoPadding` 进行加解密，保持存量密文兼容）
- AES_GCM（使用国际算法 `AES/GCM/NoPadding` 进行认证加解密，提供密文完整性与防篡改校验）
- None（用于某些不加密的场景）

非对称加密：
- SM2（使用国密算法SM2进行加解密）
- RSA（使用国际算法RSA进行加解密）

## Getting started

### Installation

### maven
```
<dependency>
  <groupId>com.tencent.bk.sdk</groupId>
  <artifactId>crypto-java-sdk</artifactId>
  <version>${version}</version>
</dependency>
```

#### gradle
```
implementation "com.tencent.bk.sdk:crypto-java-sdk:${version}"
```

### Usage

#### 1. 引入依赖包
Maven坐标：  
com.tencent.bk.sdk:crypto-java-sdk:${version}  


#### 2. SDK对外提供的接口
对称加密：  
com.tencent.bk.sdk.crypto.cryptor.SymmetricCryptor  
非对称加密：  
com.tencent.bk.sdk.crypto.cryptor.ASymmetricCryptor  

#### 3. 使用SDK内提供的默认实现
对称加密：  
```java
SymmetricCryptor cryptor = SymmetricCryptorFactory.getCryptor(CryptorNames.SM4);
String KEY = "12345678";
String MESSAGE = "abcdefg中文";
// 加密
String encryptedMessage = cryptor.encrypt(KEY, MESSAGE);
// 解密
String decryptedMessage = cryptor.decrypt(KEY, encryptedMessage);
```
非对称加密：  
```java
ASymmetricCryptor cryptor = ASymmetricCryptorFactory.getCryptor(CryptorNames.SM2);

KeyPair keyPair = SM2Util.genKeyPair();
String MESSAGE = "abcdefg中文";
// 加密
String encryptedMessage = cryptor.encrypt(keyPair.getPublic(), MESSAGE);
// 解密
String decryptedMessage = cryptor.decrypt(keyPair.getPrivate(), encryptedMessage);
```

#### 3.1 指定 GCM 认证加密模式（SM4/GCM/NoPadding、AES/GCM/NoPadding）

为保证向后兼容，`CryptorNames.SM4` / `CryptorNames.AES` 以及 `SM4Util` / `AESUtil` / `SM4OutputStream` / `SM4InputStream` 的默认方法均继续使用 CTR 模式（`SM4/CTR/NoPadding`、`AES/CTR/NoPadding`），不影响已有调用方与存量密文解密。

对于需要密文完整性保护与防篡改校验的新业务或安全加固场景，推荐使用 GCM 认证加密模式（12 字节随机 IV + 128 位认证标签，密文被篡改时解密会抛出异常）：

**方式一：通过 `SymmetricCryptorFactory` 指定 `SM4_GCM` / `AES_GCM`（推荐）**
```java
// 使用 SM4/GCM/NoPadding，密文元数据前缀为 [Cipher:::SM4_GCM]
SymmetricCryptor sm4GcmCryptor = SymmetricCryptorFactory.getCryptor(CryptorNames.SM4_GCM);
String sm4GcmCipher = sm4GcmCryptor.encrypt(KEY, MESSAGE);
String sm4GcmPlain = sm4GcmCryptor.decrypt(KEY, sm4GcmCipher);

// 使用 AES/GCM/NoPadding，密文元数据前缀为 [Cipher:::AES_GCM]
SymmetricCryptor aesGcmCryptor = SymmetricCryptorFactory.getCryptor(CryptorNames.AES_GCM);
String aesGcmCipher = aesGcmCryptor.encrypt(KEY, MESSAGE);
String aesGcmPlain = aesGcmCryptor.decrypt(KEY, aesGcmCipher);
```
> 平滑迁移提示：由于密文自带元数据前缀（如 `[Cipher:::SM4]` 与 `[Cipher:::SM4_GCM]`），解密时可通过 `CryptorMetaUtil.getCryptorNameFromCipher(cipher)` 解析出对应的加密器名称，从而同时兼容存量 CTR 密文与新写入的 GCM 密文。

**方式二：通过工具类 / 流式接口显式传入算法模式**
```java
// SM4Util 指定 SM4/GCM/NoPadding（默认不传为 SM4/CTR/NoPadding）
byte[] sm4Encrypted = SM4Util.encrypt(keyBytes, messageBytes, SM4Util.TRANSFORMATION_SM4_GCM_NO_PADDING);
byte[] sm4Decrypted = SM4Util.decrypt(keyBytes, sm4Encrypted, SM4Util.TRANSFORMATION_SM4_GCM_NO_PADDING);

// AESUtil 指定 AES/GCM/NoPadding（默认不传为 AES/CTR/NoPadding）
byte[] aesEncrypted = AESUtil.encrypt(messageBytes, keyBytes, AESUtil.TRANSFORMATION_AES_GCM_NO_PADDING);
byte[] aesDecrypted = AESUtil.decrypt(aesEncrypted, keyBytes, AESUtil.TRANSFORMATION_AES_GCM_NO_PADDING);

// SM4OutputStream / SM4InputStream 指定 SM4/GCM/NoPadding
try (SM4OutputStream out = new SM4OutputStream(outputStream, KEY, SM4Util.TRANSFORMATION_SM4_GCM_NO_PADDING)) {
    out.write(messageBytes);
}
try (SM4InputStream in = new SM4InputStream(inputStream, KEY, SM4Util.TRANSFORMATION_SM4_GCM_NO_PADDING)) {
    // 读取解密后的明文
}
```
> 注意事项：
> 1. 使用 `SM4OutputStream` / `CipherOutputStream` 时，必须通过 `try-with-resources` 或显式调用 `close()` 完成流关闭（GCM 认证标签在 `close()` 时写入）；中途调用 `flush()` 仅刷新底层输出流，不会重置密码器状态。
> 2. 标准单次 GCM 解密需在读取完整密文并校验认证标签后才能输出明文，因此流式 GCM 解密会在内存中缓冲数据，建议用于敏感配置、凭据或中小体积文件；超大文件流式加解密需评估内存占用。

#### 4. 自定义项目特有的加解密算法实现
**对称加密（以CBC模式的AES为例）**    
（1）编写自定义的SymmetricCryptor实现类（需要有无参数构造函数），可继承自AbstractSymmetricCryptor或实现SymmetricCryptor接口；  
（2）为实现类添加Cryptor注解，指定名称、类型与优先级（若名称不重复可不指定），示例代码如下：
```java
package com.tencent.bk.job.common.encrypt;

import com.tencent.bk.job.common.exception.CryptoException;
import com.tencent.bk.job.common.util.crypto.AESUtils;
import com.tencent.bk.sdk.crypto.annotation.Cryptor;
import com.tencent.bk.sdk.crypto.annotation.CryptorTypeEnum;
import com.tencent.bk.sdk.crypto.cryptor.AbstractSymmetricCryptor;
import org.slf4j.helpers.FormattingTuple;
import org.slf4j.helpers.MessageFormatter;

/**
 * 使用AES/CBC/NoPadding的加密实现
 */
@Cryptor(name = JobCryptorNames.AES_CBC, type = CryptorTypeEnum.SYMMETRIC)
public class AESCryptor extends AbstractSymmetricCryptor {

    @Override
    public String getName() {
        return JobCryptorNames.AES_CBC;
    }

    @Override
    public byte[] encryptIndeed(@NonNull byte[] key, @NonNull byte[] message) {
        try {
            return AESUtils.encrypt(message, key);
        } catch (Exception e) {
            FormattingTuple msg = MessageFormatter.format(
                "Fail to encrypt using AES_CBC, key.len={}, message.len={}",
                key.length,
                message.length
            );
            throw new CryptoException(msg.getMessage(), e);
        }
    }

    @Override
    public byte[] decryptIndeed(@NonNull byte[] key, @NonNull byte[] encryptedMessage) {
        try {
            return AESUtils.decrypt(encryptedMessage, key);
        } catch (Exception e) {
            FormattingTuple msg = MessageFormatter.format(
                "Fail to decrypt using AES_CBC, key.len={}, encryptedMessage.len={}",
                key.length,
                encryptedMessage.length
            );
            throw new CryptoException(msg.getMessage(), e);
        }
    }
}
```
（3）将实现类注册为Service提供者  
在项目资源目录resources下创建META-INF/services/com.tencent.bk.sdk.crypto.cryptor.SymmetricCryptor文件，文件中内容填写自定义实现类的全限定名（每行一个），示例效果如下图：
![服务配置实例](docs/resources/img/service_config_symmetricCryptor.png)

（4）使用自定义的加解密算法
```java
SymmetricCryptor cryptor = SymmetricCryptorFactory.getCryptor(JobCryptorNames.AES_CBC);
String KEY = "12345678";
String MESSAGE = "abcdefg中文";
// 加密
String encryptedMessage = cryptor.encrypt(KEY, MESSAGE);
// 解密
String decryptedMessage = cryptor.decrypt(KEY, encryptedMessage);
```


**非对称加密（以自定义RSA为例）**    
（1）编写自定义的ASymmetricCryptor实现类（需要有无参数构造函数），可继承自AbstractASymmetricCryptor或实现ASymmetricCryptor接口；  
（2）为实现类添加Cryptor注解，指定名称、类型与优先级（若名称不重复可不指定），示例代码如下：
```java
package com.tencent.bk.job.common.encrypt;

import com.tencent.bk.job.common.exception.CryptoException;
import com.tencent.bk.job.common.util.crypto.RSAUtils;
import com.tencent.bk.sdk.crypto.annotation.Cryptor;
import com.tencent.bk.sdk.crypto.annotation.CryptorTypeEnum;
import com.tencent.bk.sdk.crypto.cryptor.AbstractASymmetricCryptor;
import org.slf4j.helpers.FormattingTuple;
import org.slf4j.helpers.MessageFormatter;

/**
 * 使用自定义RSA的非对称加密实现
 */
@Cryptor(name = JobCryptorNames.RSA_CUSTOM, type = CryptorTypeEnum.ASYMMETRIC, priority = 1)
public class RSACryptor extends AbstractASymmetricCryptor {

    @Override
    public String getName() {
        return JobCryptorNames.RSA_CUSTOM;
    }

    @Override
    public byte[] encryptIndeed(@NonNull PublicKey publicKey, @NonNull byte[] message) {
        try {
            return RSAUtils.encryptToBytes(publicKey, message);
        } catch (Exception e) {
            FormattingTuple msg = MessageFormatter.format(
                "Fail to encrypt using RSA_CUSTOM, publicKey.len={}, message.len={}",
                publicKey.getEncoded().length,
                message.length
            );
            throw new CryptoException(msg.getMessage(), e);
        }
    }

    @Override
    public byte[] decryptIndeed(@NonNull PrivateKey privateKey, @NonNull byte[] encryptedMessage) {
        try {
            return RSAUtils.decryptToBytes(privateKey, encryptedMessage);
        } catch (Exception e) {
            FormattingTuple msg = MessageFormatter.format(
                "Fail to decrypt using RSA_CUSTOM, privateKey.len={}, encryptedMessage.len={}",
                privateKey.getEncoded().length,
                encryptedMessage.length
            );
            throw new CryptoException(msg.getMessage(), e);
        }
    }
}
```
（3）将实现类注册为Service提供者  
在项目资源目录resources下创建META-INF/services/com.tencent.bk.sdk.crypto.cryptor.ASymmetricCryptor文件，文件中内容填写自定义实现类的全限定名（每行一个），示例效果如下图：
![服务配置实例](docs/resources/img/service_config_asymmetricCryptor.png)

（4）使用自定义的加解密算法
```java
ASymmetricCryptor cryptor = ASymmetricCryptorFactory.getCryptor(JobCryptorNames.RSA_CUSTOM);

PublicKey publicKey = RSAUtils.getPublicKey("xxx");
PrivateKey privateKey = RSAUtils.getPrivateKey("xxx");
String MESSAGE = "abcdefg中文";
// 加密
String encryptedMessage = cryptor.encrypt(publicKey, MESSAGE);
// 解密
String decryptedMessage = cryptor.decrypt(privateKey, encryptedMessage);
```


## Roadmap

TODO

## Support

- [蓝鲸论坛](https://bk.tencent.com/s-mart/community)
- [蓝鲸 DevOps 在线视频教程](https://bk.tencent.com/s-mart/video/)
- 联系我们，技术交流QQ群：

<img src="https://github.com/Tencent/bk-PaaS/raw/master/docs/resource/img/bk_qq_group.png" width="250" hegiht="250" align=center />


## BlueKing Community

- [BK-CI](https://github.com/Tencent/bk-ci)：蓝鲸持续集成平台是一个开源的持续集成和持续交付系统，可以轻松将你的研发流程呈现到你面前。
- [BK-BCS](https://github.com/Tencent/bk-bcs)：蓝鲸容器管理平台是以容器技术为基础，为微服务业务提供编排管理的基础服务平台。
- [BK-PaaS](https://github.com/Tencent/bk-PaaS)：蓝鲸PaaS平台是一个开放式的开发平台，让开发者可以方便快捷地创建、开发、部署和管理SaaS应用。
- [BK-SOPS](https://github.com/Tencent/bk-sops)：标准运维（SOPS）是通过可视化的图形界面进行任务流程编排和执行的系统，是蓝鲸体系中一款轻量级的调度编排类SaaS产品。
- [BK-CMDB](https://github.com/Tencent/bk-cmdb)：蓝鲸配置平台是一个面向资产及应用的企业级配置管理平台。
- [BK-JOB](https://github.com/Tencent/bk-job)：蓝鲸作业平台(Job)是一套运维脚本管理系统，具备海量任务并发处理能力。

## Contributing

如果你有好的意见或建议，欢迎给我们提 Issues 或 Pull Requests，为蓝鲸开源社区贡献力量。

## License

基于 MIT 协议， 详细请参考[LICENSE](LICENSE.txt)

## Acknowledgments

[TencentKonaSMSuite](https://github.com/Tencent/TencentKonaSMSuite)  
