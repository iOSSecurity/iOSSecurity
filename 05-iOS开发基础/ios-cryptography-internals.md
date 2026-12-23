# iOS 密码学底层架构：CryptoKit、Security.framework 与 Secure Enclave (SEP) 实战

> [⬅️ 返回 05-iOS开发基础](./README.md) | [✅ Swift/ObjC 安全编码速查](../06-iOS代码审计/secure-coding-patterns.md) | [🏠 返回主目录](../README.md)

深入理解 iOS 密码学 API 分层以及 **SEP (Secure Enclave Processor)** 如何保护文件系统与 Keychain 密钥，有助于研发与安全团队正确选型加密方案，彻底杜绝硬编码密钥与脆弱算法误用。

---

## 一、iOS 四层密码学框架体系对比

| 框架层级 | 代表 API | 适用语言与版本 | 安全推荐度与适用场景 |
| :--- | :--- | :--- | :--- |
| **1. CryptoKit (首选现代层)** | `AES.GCM`、`ChaChaPoly`、`SHA256`、`HMAC`、`Curve25519`、`SecureEnclave.P256` | Swift (iOS 13+) | **强烈推荐**：强类型安全、自动管理随机 Nonce、内存清零优化，极大降低误用概率 |
| **2. Security.framework (密钥与证书层)** | `SecItemAdd`、`SecKeyCreateRandomKey`、`SecAccessControl`、`SecTrustEvaluateWithError`、`SecRandomCopyBytes` | Swift & ObjC (全版本) | 管理 Keychain 钥匙串、X.509 证书链校验、生成硬件保护非对称密钥及密码学安全随机数 |
| **3. CommonCrypto (传统底层 C 库)** | `CCCrypt`、`CC_SHA256`、`CCKeyDerivationPBKDF` | C / ObjC / Swift | 仅建议在维护旧 ObjC 代码或必须兼容特定非标准算法时使用（极易误配 ECB 模式或固定 IV） |
| **4. Secure Enclave (硬件信任根)** | `kSecAttrTokenIDSecureEnclave` / `CryptoKit.SecureEnclave` | 硬件协处理器 (A7+) | **最高安全等级**：NIST P-256 私钥在 SEP 内部生成并**永不离开安全隔区内存**，仅对外提供签名与 ECDH 密钥协商能力 |

---

## 二、Data Protection（文件级硬件加密）密钥派生架构

iOS 并非用单一静态密钥加密整个闪存，而是基于 **APFS + SEP 硬件 AES 引擎** 构建了严密的四级密钥层次结构：

```
  [设备硬件 UID 密钥 (固化在 SEP，永不可导出)]  +  [用户锁屏密码 Passcode (经 SEP PBKDF2 硬件防爆破派生)]
                                      │
                                      ▼
                     [ Class Key (四大保护类别密钥) ]
                                      │ (包裹加密每个文件独立的密钥)
                                      ▼
                  [ Per-File Key (每个沙盒文件独享 256-bit AES 密钥) ]
```

### 四大文件保护等级 (`NSFileProtectionKey`) 安全对比

| 保护等级常量 | 密钥何时驻留内存 | 典型适用场景 |
| :--- | :--- | :--- |
| **`NSFileProtectionComplete`** (`.complete`) | **仅在设备解锁期间**；锁屏约 10 秒后 Class Key 立即从内存卸载 | 支付记录、聊天记录、身份证件缓存、离线敏感文档（**最推荐**） |
| **`NSFileProtectionCompleteUnlessOpen`** | 解锁后可创建/打开；若锁屏前已打开文件句柄可继续后台读写 | 后台持续下载或上传的加密敏感媒体流 |
| **`NSFileProtectionCompleteUntilFirstUserAuthentication`** | 设备开机后首次输入密码解锁起保持可用，直至设备关机重启 | 系统默认等级；适合需支持后台推送刷新与静默同步的常规应用数据 |
| **`NSFileProtectionNone`** (`.none`) | 仅绑定硬件 UID，不绑定用户密码 | **严禁用于任何敏感业务数据** |

---

## 三、Secure Enclave 硬件私钥签名实战范式 (Swift `CryptoKit`)

对于高安全金融鉴权、防设备克隆与无密码登录，推荐使用 **Secure Enclave 硬件 P-256 私钥**完成挑战签名（Challenge-Response），即使设备遭遇物理镜像提取，攻击者也无法导出私钥本体：

```swift
import CryptoKit
import Foundation
import Security

func createHardwareProtectedSigningKey() throws -> SecureEnclave.P256.Signing.PrivateKey {
    // 要求必须已设置设备密码，且每次签名需通过当前录入的 Face ID / Touch ID 硬件验证
    guard let accessControl = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault,
        kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
        [.privateKeyUsage, .biometryCurrentSet],
        nil
    ) else {
        throw NSError(domain: "CryptoError", code: -1)
    }

    // 私钥完全在 SEP 芯片内部生成，dataRepresentation 仅返回经 SEP 硬件加密包裹后的密文 Blob
    return try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl)
}
```
