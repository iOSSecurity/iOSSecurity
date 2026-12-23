# 06 - iOS 代码审计与白盒安全开发 (iOS Source Code Audit & DevSecOps)

> [⬅️ 返回主目录](../README.md) | [🔍 Semgrep/SwiftLint](./rules/README.md) | [⚙️ SAST/隐私 API 审计](./scripts/README.md) | [🛡️ 安全编码](./secure-coding-patterns.md) | [🔬 CodeQL 指南](./codeql-and-custom-rules-guide.md) | [📦 供应链安全](./xcode-supply-chain-security.md)

本模块提供针对 Objective-C 与 Swift 源代码的白盒安全审计方法论、高危 API 检索规则、典型漏洞代码对比（不安全 vs 安全写法）以及自动化 SAST 扫描工具集。

---

## 一、iOS 白盒代码审计高危 Sink 点速查表

在拿到 iOS 项目源码进行审计时，可通过正则或 AST 工具重点搜索以下高危 API 与配置项：

| 审计维度 | 重点检索关键词 / API (Sinks) | 潜在安全隐患 |
| :--- | :--- | :--- |
| **1. 配置文件审计 (`Info.plist` / `*.entitlements`)** | `NSAllowsArbitraryLoads`、`NSExceptionDomains`、`CFBundleURLSchemes`、`get-task-allow`、`com.apple.developer.associated-domains` | 降级允许 HTTP 明文传输、调试开关遗留、URL Scheme 劫持或未授权唤醒 |
| **2. 本地不安全存储** | `NSUserDefaults`、`standardUserDefaults`、`writeToFile:`、`NSSearchPathForDirectoriesInDomains`、`sqlite3_open`、`NSFileProtectionNone` | 敏感凭据明文落盘，或文件保护等级被显式降级为无保护 |
| **3. 钥匙串 (`Keychain`) 配置** | `SecItemAdd`、`SecItemUpdate`、`kSecAttrAccessibleAlways`、`kSecAttrAccessibleAlwaysThisDeviceOnly` | 钥匙串权限过大，设备未解锁状态下仍可被提取 |
| **4. 脆弱密码学实现** | `CCCrypt`、`kCCOptionECBMode`、`CC_MD5`、`CC_SHA1`、`kCCAlgorithmDES`、`rand()`、`srandom()` | 硬编码密钥/IV、使用 ECB 模式或已被淘汰的哈希与对称加密算法 |
| **5. 网络与证书校验绕过** | `didReceiveChallenge:`、`credentialForTrust:`、`SecTrustEvaluate`、`allowInvalidCertificates`、`validatesDomainName = NO` | 自定义证书校验回调中直接调用 `completionHandler(NSURLSessionAuthChallengeUseCredential, ...)` 无条件放行任意伪造证书 |
| **6. WebView 与跨端交互** | `UIWebView`、`WKWebView`、`addScriptMessageHandler`、`evaluateJavaScript:`、`allowFileAccessFromFileURLs`、`javaScriptCanOpenWindowsAutomatically` | 恶意网页通过 JSBridge 越权调用原生高危能力、DOM XSS 或通过 `file://` 协议跨域读取沙盒文件 |
| **7. 统一链接与外部跳转** | `application:openURL:options:`、`scene:openURLContexts:`、`continueUserActivity:` | 未对传入的 `url.host` / `query` 参数做严格白名单校验，导致任意 WebView 加载（伪协议 SSRF/XSS）或未授权页面路由跳转 |
| **8. 日志与调试信息泄露** | `NSLog(`、`print(`、`debugPrint(`、`os_log(`、`#ifdef DEBUG` | 未通过宏在 Release 编译时彻底剥离日志，或将外部输入直接作为 `NSLog(input)` 第一参数引发格式化字符串漏洞 |

---

## 二、典型漏洞代码审计与安全修复示例

### 1. SSL/TLS 证书校验不当（中间人攻击风险）
- **不安全代码（无条件信任所有服务端证书）**：
  ```objc
  // ❌ 高危：在 URLSession 委托中直接信任 serverTrust，彻底丧失 HTTPS 防劫持能力
  - (void)URLSession:(NSURLSession *)session didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge
   completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential * _Nullable))completionHandler {
      if ([challenge.protectionSpace.authenticationMethod isEqualToString:NSURLAuthenticationMethodServerTrust]) {
          NSURLCredential *card = [[NSURLCredential alloc] initWithTrust:challenge.protectionSpace.serverTrust];
          completionHandler(NSURLSessionAuthChallengeUseCredential, card);
          return;
      }
      completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
  }
  ```
- **安全修复方案（实施公钥哈希固定 Public Key Pinning）**：
  - 使用 `SecTrustEvaluateWithError` 校验系统信任链后，提取服务端证书的 **SPKI (Subject Public Key Info)** SHA-256 哈希，并与客户端预置的公钥哈希白名单比对（或使用 Apple 官方 `Info.plist` 中的 `NSPinnedDomains` 配置）。

### 2. LocalAuthentication (FaceID / TouchID) 逻辑绕过
- **不安全代码（仅校验布尔回调）**：
  ```swift
  // ❌ 风险：攻击者可通过 Frida 一行脚本将 success 篡改为 true 即可绕过
  context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "验证身份") { success, error in
      if success {
          self.loginSuccess()
      }
  }
  ```
- **安全修复方案（基于 Keychain + Secure Enclave 硬件密码学绑定）**：
  ```swift
  // ✅ 安全：将敏感私钥或 Token 存入受生物识别保护的 Keychain 项中，由 SEP 硬件强制验签后才释放数据
  let access = SecAccessControlCreateWithFlags(
      nil,
      kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
      .biometryCurrentSet, // 指纹或面容变更后自动失效
      nil
  )!
  ```

### 3. `WKWebView` JSBridge 与跨域文件读取
- **不安全代码**：
  ```objc
  // ❌ 高危1：开启 allowFileAccessFromFileURLs 允许本地 HTML 读取沙盒任意文件
  [configuration.preferences setValue:@YES forKey:@"allowFileAccessFromFileURLs"];
  // ❌ 高危2：注册 JSBridge 但未在 didReceiveScriptMessage: 中校验 message.frameInfo.request.URL.host
  [userContentController addScriptMessageHandler:self name:@"nativeBridge"];
  ```
- **安全修复方案**：
  - 严禁开启 `allowFileAccessFromFileURLs`；
  - 在 `userContentController:didReceiveScriptMessage:` 中强制校验 `message.frameInfo.isMainFrame` 以及 `message.frameInfo.securityOrigin.host` 是否属于受信任的企业白名单域名。

---

## 三、iOS 自动化代码审计工具 (SAST & Linters)

| 工具名称 | 类型 | 核心功能与特点 | 链接 |
| :--- | :--- | :--- | :--- |
| **Semgrep** | 静态代码分析 (SAST) | 原生支持 Swift 与 Objective-C 语法树匹配，内置大量 OWASP MASVS 规则，支持快速编写自定义 YAML 审计规则 | [semgrep/semgrep](https://github.com/semgrep/semgrep) |
| **CodeQL** | 语义代码分析引擎 | GitHub 官方污点追踪与数据流分析引擎，支持 Swift 与 Objective-C/C++ 复杂跨函数漏洞挖掘 | [github/codeql](https://github.com/github/codeql) |
| **MobSF** | 源码 & 二进制审计 | 支持直接上传 iOS 源码压缩包（`.zip`）或 `.ipa`，自动匹配高危 API、权限配置与硬编码凭证 | [MobSF/Mobile-Security-Framework-MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) |
| **Insider CLI** | 移动 SAST 扫描器 | 针对 Swift / Objective-C 的轻量级静态安全漏洞扫描命令行工具（对齐 OWASP Top Mobile） | [insidersec/insider](https://github.com/insidersec/insider) |
| **iOSSecAudit** | 静态安全审计 | 阿里巴巴开源的 iOS 代码与二进制静态风险扫描工具 | [alibaba/iOSSecAudit](https://github.com/alibaba/iOSSecAudit) |
| **SwiftLint** | 代码规范与质量检查 | Realm 开源的 Swift 静态检查工具，可通过 `custom_rules` 正则配置禁止调用不安全 API（如明文 `print`、脆弱加密等） | [realm/SwiftLint](https://github.com/realm/SwiftLint) |
| **OCLint** | C/C++/ObjC 静态分析 | 基于 Clang AST 的静态代码分析工具，可检测空指针、死代码、高圈复杂度与自定义安全缺陷 | [oclint/oclint](https://github.com/oclint/oclint) |
| **iOS-Security-Scanners** | CI/CD 安全扫描集成 | 汇总适用于 iOS 持续集成流水线的静态安全检查脚本与配置 | [yevh/iOS-Security-Scanners](https://github.com/yevh/iOS-Security-Scanners) |

---

## 四、iOS 安全编码规范与防御指南

- **[felixgr/secure-ios-app-dev](https://github.com/felixgr/secure-ios-app-dev)** — 系统化的 iOS 安全应用开发最佳实践清单（涵盖网络、存储、输入验证、加固）。
- **[OWASP iOS Developer Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mobile_Application_Security_Cheat_Sheet.html)** — OWASP 官方移动开发安全速查手册。
- **[ender01/iOS-application-security](https://github.com/ender01/iOS-application-security)** — iOS 客户端常见安全隐患与安全编码示例。
- **[harleo/iOSPriSec](https://github.com/harleo/iOSPriSec)** — 专注于 iOS 隐私保护与数据安全的开发指南。
- **[chrizel/iOS-Security-and-Privacy-Guide](https://github.com/chrizel/iOS-Security-and-Privacy-Guide)** — iOS 平台安全与隐私配置参考。
