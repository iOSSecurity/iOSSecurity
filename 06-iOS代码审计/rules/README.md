# iOS 白盒代码审计规则集 (Semgrep 51 条 + SwiftLint 安全规则)

> [⬅️ 返回 06-iOS代码审计](../README.md) | [⚙️ 零依赖 Python SAST 扫描器](../scripts/README.md) | [🏠 返回主目录](../../README.md)

本目录提供两套开箱即用、对齐 **OWASP MASVS v2** 的企业级 iOS 白盒代码审计规则资产：
1. **[`ios-security.semgrep.yml`](./ios-security.semgrep.yml)** — **51 条** Semgrep SAST 规则，全面覆盖 **Swift、SwiftUI、Objective-C/C、`Info.plist` 与 `*.entitlements`**；
2. **[`.swiftlint.security.yml`](./.swiftlint.security.yml)** — 11 条可直接并入 Xcode 构建阶段的 SwiftLint 安全自定义规则；
3. **[`tests/`](./tests/vulnerable_sample.swift)** — 覆盖 Swift、Objective-C 与 `Info.plist` 的正反例验证测试夹具。

---

## 一、Semgrep 规则分类覆盖概览（51 条）

| OWASP MASVS 安全域 | 规则数量 | 核心检测场景 |
| :--- | :---: | :--- |
| **`MASVS-CRYPTO`**（密码学与密钥） | 11 条 | Swift/ObjC 弱哈希 (`MD5`/`SHA1`)、淘汰算法 (`DES`/`3DES`/`RC4`/`RC2`)、`AES-ECB`、弱随机数、RSA PKCS#1 弱填充、硬编码 PEM 私钥与云 AK |
| **`MASVS-STORAGE`**（存储与隐私） | 14 条 | Swift/ObjC Keychain `Always*` & iCloud 同步、`FileProtectionType.none`、`UserDefaults` & SwiftUI `@AppStorage` 敏感键、全局 `UIPasteboard`、未加密 SQLite/Realm、`URLCache` 磁盘缓存、敏感日志与 `os.Logger(.public)` |
| **`MASVS-NETWORK`**（网络传输安全） | 10 条 | `Info.plist` ATS 全局/WebView 例外、`UIFileSharingEnabled`、`get-task-allow`、`URLSession`/Alamofire/AFNetworking 证书绕过、`SecTrustSetAnchorCertificatesOnly(false)`、非 Secure Cookie |
| **`MASVS-PLATFORM`**（平台与 WebView） | 7 条 | Swift/ObjC 废弃 `UIWebView`、`WKWebView` 跨域文件访问、`evaluateJavaScript` DOM XSS、JSBridge 与 `WKURLSchemeHandler` 及 `openURL` 白名单核查 |
| **`MASVS-AUTH`**（身份认证） | 2 条 | `LAContext.evaluatePolicy` 硬件绑定核查与 `.biometryAny` 降级提醒 |
| **`MASVS-CODE`**（代码质量与反序列化） | 7 条 | Swift/ObjC 不安全 `NSKeyedUnarchiver` 反序列化、`XMLParser` XXE 外部实体注入、`NSPredicate` 逻辑注入、无边界 C 字符串函数、`NSLog` 格式化字符串与 `unsafeBitCast` |

---

## 二、快速运行扫描

```bash
# 1. Semgrep 扫描 iOS 工程并导出 SARIF
semgrep --config 06-iOS代码审计/rules/ios-security.semgrep.yml \
  --sarif -o ios-sast-report.sarif \
  /path/to/your-ios-project

# 2. SwiftLint 安全规则本地/Xcode 阶段快速拦截
swiftlint lint --config 06-iOS代码审计/rules/.swiftlint.security.yml

# 3. 无 Semgrep 环境下，使用本仓库零依赖 Python SAST 扫描器
python3 06-iOS代码审计/scripts/ios_sast_scan.py /path/to/your-ios-project --format sarif -o results.sarif
```
