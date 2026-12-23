# 开源 iOS 漏洞靶场防御剖析与安全修复对照手册 (DVIA-v2 / iGoat-Swift / OVIA)

> [⬅️ 返回 07-iOS病毒分析](./README.md) | [🛡️ 安全编码最佳实践](../06-iOS代码审计/secure-coding-patterns.md) | [🏠 返回主目录](../README.md)

为了帮助安全研究员与 iOS 研发工程师实现 **“靶场练习 → 根因剖析 → 生产级修复”** 的完整闭环，本手册面向三大知名开源靶场（**[DVIA-v2](https://github.com/prateek147/DVIA-v2)**、**[OWASP iGoat-Swift](https://github.com/OWASP/iGoat-Swift)**、**[OVIA](https://github.com/oversecured/OversecuredVulnerableiOSApp)**），按 OWASP MASVS 七大域系统拆解经典关卡的代码成因、审计检测特征与工程修复方案。

---

## 一、三大开源靶场定位与练习建议

| 靶场名称 | 核心定位 | 最适合演练的能力维度 |
| :--- | :--- | :--- |
| **DVIA-v2** (Swift) | 覆盖面最全的综合教学靶场 | 本地数据存储 (Plist/Realm/CoreData/Keychain)、日志/剪切板、URL Scheme、WebView、TLS 通信与基础抗逆向防护 |
| **OWASP iGoat-Swift** | 闯关引导式官方学习平台 | 严格对齐 OWASP MASTG 的密码学误用、服务端认证缺陷、本地数据泄露与逐步提示式源码审计 |
| **OVIA (Oversecured)** | 贴近真实企业级复杂组件漏洞 | 深度链式缺陷：Universal Links / URL Scheme 任意路由、WebView 文件跨域、反序列化 (`NSKeyedUnarchiver`)、格式化字符串与内存安全 |

---

## 二、典型靶场漏洞根因、审计特征与生产级修复对照表

### 1. 本地不安全数据存储 (`MASVS-STORAGE`)
- **靶场典型关卡**：DVIA-v2 *Local Data Storage*（Plist / UserDefaults / CoreData / Realm / Keychain / Couchbase）、iGoat *Local Data Storage*。
- **漏洞根因**：将用户密码、会话 Token、银行卡号或个人敏感信息直接写入未加密的 `UserDefaults`、`.sqlite`、默认无密钥 `Realm()`，或在 Keychain 中误配 `kSecAttrAccessibleAlways`。
- **白盒/黑盒检测特征**：
  - 白盒：[`ios_sast_scan.py`](../06-iOS代码审计/scripts/ios_sast_scan.py) 命中 `ios-userdefaults-sensitive-key`、`ios-keychain-accessible-always`、`ios-file-protection-none`；
  - 黑盒：在授权测试设备上导出沙盒 `Library/Preferences/*.plist`、`Documents/*.sqlite`、`Cache.db` 可直接读出明文。
- **生产级修复方案**：
  1. 凭证类数据统一存入 Keychain 并设置 `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`；
  2. 大容量敏感本地库采用 **SQLCipher** 或带 64 字节随机 `encryptionKey`（密钥存 Keychain）的 **Realm**；
  3. 对敏感文件施加 `.completeFileProtection` 与 `isExcludedFromBackup = true`。

### 2. 脆弱密码学与硬编码密钥 (`MASVS-CRYPTO`)
- **靶场典型关卡**：DVIA-v2 *Broken Cryptography*、iGoat *Crypto Challenges*。
- **漏洞根因**：在客户端硬编码固定 AES 密钥与全零 IV、使用 AES-ECB 模式导致密文块可预测、或使用 MD5/SHA1/DES 处理敏感校验。
- **白盒/黑盒检测特征**：
  - 白盒：Semgrep 命中 `ios-aes-ecb-mode-swift`、`ios-weak-cipher-des-rc4-swift`、`ios-weak-hash-md5-sha1-swift`；
  - 黑盒：运行 [`crypto-audit.js`](../02-iOS安全测试/frida-audit/crypto-audit.js) 触发 `COMPLIANCE WARNING`。
- **生产级修复方案**：
  - 全面采用 Apple 原生 **`CryptoKit`**（`AES.GCM` 认证加密 + 随机 Nonce、`SHA256`、`HMAC<SHA256>`）；密钥由服务端按会话安全派生或由 **Secure Enclave (`SecureEnclave.P256`)** 硬件生成，严禁明文写死在代码或二进制中。

### 3. 本地生物识别逻辑缺陷 (`MASVS-AUTH`)
- **靶场典型关卡**：DVIA-v2 *Touch/Face ID Authentication*、iGoat *Authentication*。
- **漏洞根因**：仅调用 `LAContext.evaluatePolicy(...)` 并在回调中判断 `if success { enterMainApp() }`，鉴权状态与后端会话令牌/硬件密钥完全解耦。
- **审计检测特征**：Semgrep 命中 `ios-biometrics-boolean-only-swift`；代码审查发现生物识别成功分支未解封任何加密凭据。
- **生产级修复方案**：
  - 创建受 `SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil)` 保护的 Keychain 密钥或签发凭证；只有硬件 SEP 完成生物验证后才会解密出用于换取业务会话的真实 Token 或完成硬件私钥签名。

### 4. 网络传输与证书校验缺陷 (`MASVS-NETWORK`)
- **靶场典型关卡**：DVIA-v2 *Network Layer Security*、OVIA *Insecure TLS*。
- **漏洞根因**：`Info.plist` 全局开启 `NSAllowsArbitraryLoads = YES`，或在 `URLSessionDelegate` 中直接放行 `URLCredential(trust: serverTrust)`。
- **审计检测特征**：[`ipa_audit.py`](../04-iOS安全工具/scripts/ipa_audit.py) 命中 `IOS-NW-01` (HIGH)；Semgrep 命中 `ios-urlsession-trust-all-certs-swift`。
- **生产级修复方案**：
  - 保持默认 ATS 强制 HTTPS (TLS 1.2+)，对核心域名在 `Info.plist` 配置原生 **`NSPinnedDomains`**（SPKI SHA-256 主备双公钥固定）。

### 5. URL Scheme 劫持、WebView 越权与不安全反序列化 (`MASVS-PLATFORM` & `MASVS-CODE`)
- **靶场典型关卡**：DVIA-v2 *Application Patching / WebView*、OVIA *Deep Link / WebView / File Access / Deserialization*。
- **漏洞根因**：
  1. `application(_:open:options:)` 未校验目标域名直接将 `url` 查询参数加载到特权 `WKWebView`；
  2. `WKWebView` 开启 `allowFileAccessFromFileURLs` 或 JSBridge 未核验 `securityOrigin.host`；
  3. 使用旧版 `NSKeyedUnarchiver.unarchiveObject(with:)` 解析来自外部文件或 IPC 的归档数据。
- **生产级修复方案**：
  1. 外部跳转严格实施**静态路由白名单 + 参数类型强校验**，高敏场景采用经 HTTPS 域名双向绑定的 **Universal Links**；
  2. `WKWebView` 关闭一切本地文件跨域开关，JSBridge 强制核验 `isMainFrame && protocol == "https" && allowedHosts.contains(host)`；
  3. 反序列化全面迁移至 `Codable` (JSON) 或开启 `requiresSecureCoding = true` 的 `NSSecureCoding`。

### 6. 客户端完整性与运行环境感知 (`MASVS-RESILIENCE`)
- **靶场典型关卡**：DVIA-v2 *Jailbreak Detection / Anti-Debugging / Binary Protection*。
- **漏洞根因**：单点 ObjC 布尔方法返回 `isJailbroken`、未开启符号剥离或将核心风控判断完全放在客户端离线执行。
- **生产级修复方案**：
  - 树立**“客户端永不可绝对信任”**架构原则：核心业务鉴权、金额校验、风控决策一律收口在服务端；客户端结合 `IOSSecuritySuite`、编译期定向混淆与多点环境指纹采集加密上报服务端风控引擎协同处置。
