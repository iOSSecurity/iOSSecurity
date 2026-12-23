# iOS 运行时合规观测脚本集 (Frida Defensive Audit Scripts)

> [⬅️ 返回 02-iOS安全测试](../README.md) | [🏠 返回主目录](../../README.md)

本目录提供一组**只读观测型（Read-Only Observability）**运行时安全审计脚本，用于帮助 AppSec 与 QA 工程师在**合法授权的测试环境**中，自动检测被测 iOS 应用是否触发了违反 **OWASP MASVS v2** 基线的运行时行为（如弱加密算法、不安全的 Keychain 权限、向 `NSUserDefaults` 明文写入凭据、明文 HTTP 请求、剪切板静默读取或 `WKWebView` 安全隐患）。

> ⚠️ **安全与合规说明**：所有脚本均为只读日志观测模式，不修改应用执行流，仅限用于开发者自测或获得书面授权的安全评估项目。

---

## 一、脚本清单（9 个核心合规与盘点域，全覆盖 OWASP MASVS）

| 脚本文件 | 对应 MASVS 域 | 观测目标与合规告警内容 |
| :--- | :---: | :--- |
| [`crypto-audit.js`](./crypto-audit.js) | `MASVS-CRYPTO` | 监听 `CCCrypt`、`CC_MD5`、`CC_SHA1`，自动识别弱算法（DES/3DES/RC4/MD5/SHA1）以及不安全的 AES-ECB 模式并打印调用栈 |
| [`storage-audit.js`](./storage-audit.js) | `MASVS-STORAGE` | 监听 `NSUserDefaults` 写入与 `SecItemAdd`/`SecItemUpdate` 调用，自动告警疑似明文凭据键名及过宽的 `kSecAttrAccessibleAlways*` 权限 |
| [`pasteboard-log-audit.js`](./pasteboard-log-audit.js) | `MASVS-STORAGE` | 监听 `UIPasteboard` 静默读取/无过期敏感写入以及 Release 构建中 `NSLog` 疑似敏感凭据输出 |
| [`sandbox-state-audit.js`](./sandbox-state-audit.js) | `MASVS-STORAGE` | 只读快照检查共享 `NSHTTPCookieStorage` (`Secure`/`HttpOnly` 标志) 与 `NSURLCache` 磁盘缓存占用状态 |
| [`biometrics-auth-audit.js`](./biometrics-auth-audit.js) | `MASVS-AUTH` | 监听 `LAContext evaluatePolicy` 生物识别策略调用，核查认证是否与硬件 `SecAccessControl` Keychain 凭据绑定 |
| [`network-audit.js`](./network-audit.js) | `MASVS-NETWORK` | 监听 `NSURLSession` 请求 URL 与自定义 `didReceiveChallenge:` 回调，实时告警明文 HTTP 流量并确认证书校验回调触发状态 |
| [`webview-url-audit.js`](./webview-url-audit.js) | `MASVS-PLATFORM` | 监听 `WKWebView` 请求加载、`evaluateJavaScript:` 与外部 `openURL:` 调用，辅助审计明文 HTTP 页面、未校验路由与 JS 注入面 |
| [`deeplink-ipc-audit.js`](./deeplink-ipc-audit.js) | `MASVS-PLATFORM` | 监听 Universal Links (`continueUserActivity:`) 与外部传入 URL Scheme 路由委托调用，审计外部深度链接入口 |
| [`runtime-inventory-audit.js`](./runtime-inventory-audit.js) | `MASVS-RESILIENCE` | 只读盘点应用沙盒内加载的全部动态库镜像与高敏感 ObjC 类名暴露面（辅助 SBOM 核验与混淆验收） |

---

## 二、快速使用方式

在已连接授权测试设备并启动 `frida-server`（或集成 `FridaGadget` 的测试包）后，运行以下命令加载单个或多个审计脚本：

```bash
# 1. 观测密码学 API 合规性（启动时附加）
frida -U -f com.example.yourapp -l 02-iOS安全测试/frida-audit/crypto-audit.js

# 2. 观测本地存储、Keychain 与剪切板隐私合规
frida -U -n "YourAppName" -l 02-iOS安全测试/frida-audit/storage-audit.js

# 3. 观测明文 HTTP 与自定义 TLS 证书校验回调
frida -U -n "YourAppName" -l 02-iOS安全测试/frida-audit/network-audit.js

# 4. 观测 WebView 与 URL Scheme 交互面
frida -U -n "YourAppName" -l 02-iOS安全测试/frida-audit/webview-url-audit.js
```
