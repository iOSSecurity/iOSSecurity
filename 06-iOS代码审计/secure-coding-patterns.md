# iOS 安全编码最佳实践速查手册 (Swift & Objective-C)

> [⬅️ 返回 06-iOS代码审计](./README.md) | [🏠 返回主目录](../README.md)

本手册面向 iOS 研发与安全工程师，针对 OWASP MASVS v2 核心安全域，提供**可直接复制落地的现代 Swift (`CryptoKit` / `Security` / `WebKit`) 安全编码范式**，帮助团队在编码阶段从源头消除高危漏洞。

---

## 一、现代密码学 (`CryptoKit` 替代老旧 CommonCrypto)

### 1. 对称加密：使用 `AES.GCM`（认证加密，自带防篡改 Tag 与随机 Nonce）
```swift
import CryptoKit
import Foundation

func encryptSensitiveData(_ plaintext: Data, using key: SymmetricKey) throws -> Data {
    // 每次加密自动生成密码学安全的 96-bit 随机 Nonce，杜绝固定 IV 与 ECB 模式
    let sealedBox = try AES.GCM.seal(plaintext, using: key)
    guard let combined = sealedBox.combined else {
        throw NSError(domain: "CryptoError", code: -1)
    }
    return combined // 格式: Nonce (12B) + Ciphertext + AuthTag (16B)
}

func decryptSensitiveData(_ combined: Data, using key: SymmetricKey) throws -> Data {
    let sealedBox = try AES.GCM.SealedBox(combined: combined)
    return try AES.GCM.open(sealedBox, using: key)
}
```

### 2. 安全哈希与密码学随机数
```swift
import CryptoKit
import Security

// ✅ 使用 SHA-256 替代 MD5/SHA-1
let digest = SHA256.hash(data: Data("payload".utf8))
let hexHash = digest.map { String(format: "%02x", $0) }.joined()

// ✅ 生成密码学安全的随机字节（替代 rand/random）
func generateSecureRandomBytes(count: Int) -> Data? {
    var bytes = Data(count: count)
    let status = bytes.withUnsafeMutableBytes { ptr in
        SecRandomCopyBytes(kSecRandomDefault, count, ptr.baseAddress!)
    }
    return status == errSecSuccess ? bytes : nil
}
```

---

## 二、安全本地存储（Keychain + 文件加密保护 + 剪切板过期）

### 1. Keychain 规范写入（含设备锁屏保护与不跨设备同步）
```swift
import Foundation
import Security

func saveTokenToKeychain(service: String, account: String, tokenData: Data) -> OSStatus {
    // 先清理旧项避免 errSecDuplicateItem
    let deleteQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
    ]
    SecItemDelete(deleteQuery as CFDictionary)

    let addQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecValueData as String: tokenData,
        // ✅ 仅在设备解锁后可访问，且不随 iCloud/iTunes 备份迁移到其他设备
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    ]
    return SecItemAdd(addQuery as CFDictionary, nil)
}
```

### 2. 沙盒敏感文件保护与禁止 iCloud 备份
```swift
func writeProtectedFile(_ data: Data, to url: URL) throws {
    // ✅ 写入时强制启用完全文件加密保护（设备锁屏后硬件密钥即卸载）
    try data.write(to: url, options: [.atomic, .completeFileProtection])

    // ✅ 禁止敏感本地缓存随 iCloud 自动备份上传
    var mutableURL = url
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try mutableURL.setResourceValues(values)
}
```

### 3. 剪切板敏感数据设置仅本机可见与自动过期
```swift
import UIKit

func copySensitiveTextSafely(_ text: String, expireAfter seconds: TimeInterval = 60) {
    let item: [String: Any] = [UIPasteboard.typeAutomatic: text]
    let options: [UIPasteboard.OptionsKey: Any] = [
        .localOnly: true, // ✅ 禁止通过通用剪切板 (Handoff) 同步至其他 Apple 设备
        .expirationDate: Date().addingTimeInterval(seconds), // ✅ 60秒后自动清除
    ]
    UIPasteboard.general.setItems([item], options: options)
}
```

---

## 三、网络通信安全（Apple 官方 `NSPinnedDomains` 公钥固定）

自 iOS 14 起，Apple 官方原生支持在 `Info.plist` 中配置 **`NSPinnedDomains`**（基于 SPKI SHA-256 公钥哈希固定），无需手动编写易出错的底层证书回调，且天然支持备用公钥（Backup Pin）以防证书轮换断服：

```xml
<key>NSAppTransportSecurity</key>
<dict>
    <key>NSAllowsArbitraryLoads</key>
    <false/>
    <key>NSPinnedDomains</key>
    <dict>
        <key>api.example.com</key>
        <dict>
            <key>NSIncludesSubdomains</key>
            <true/>
            <key>NSPinnedLeafIdentities</key>
            <array>
                <dict>
                    <key>SPKI-SHA256-BASE64</key>
                    <string>PRIMARY_PUBLIC_KEY_SPKI_SHA256_BASE64=</string>
                </dict>
                <dict>
                    <key>SPKI-SHA256-BASE64</key>
                    <string>BACKUP_PUBLIC_KEY_SPKI_SHA256_BASE64=</string>
                </dict>
            </array>
        </dict>
    </dict>
</dict>
```

---

## 四、`WKWebView` 与外部 URL 路由安全封装

### 1. `WKWebView` JSBridge 强制来源校验与安全序列化
```swift
import WebKit

final class SafeJSBridgeHandler: NSObject, WKScriptMessageHandler {
    private let allowedHosts: Set<String> = ["app.example.com", "pay.example.com"]

    func userContentController(
        _ userContentController: WKUserContentController,
        didReceive message: WKScriptMessage
    ) {
        // ✅ 1. 仅允许主框架 (Main Frame) 且 HTTPS 受信任域名调用原生特权接口
        let origin = message.frameInfo.securityOrigin
        guard message.frameInfo.isMainFrame,
              origin.protocol == "https",
              allowedHosts.contains(origin.host) else {
            return
        }
        // ✅ 2. 严格白名单路由分发与参数类型校验
        handleTrustedMessage(name: message.name, body: message.body)
    }

    // ✅ 3. 向前端回传数据时通过 JSONSerialization 编码，彻底杜绝字符串拼接 DOM XSS
    func sendCallback(to webView: WKWebView, payload: [String: Any]) {
        guard let jsonData = try? JSONSerialization.data(withJSONObject: payload),
              let jsonString = String(data: jsonData, encoding: .utf8) else { return }
        webView.evaluateJavaScript("window.onNativeCallback(\(jsonString));", completionHandler: nil)
    }
}
```

### 2. URL Scheme / Universal Links 入口参数严格校验
```swift
func handleIncomingURL(_ url: URL) -> Bool {
    guard url.scheme == "myapp",
          let components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
        return false
    }
    // ✅ 白名单限定可跳转的路由路径，严禁将外部 query 中的 url 参数直接丢给 WebView 加载
    switch components.host {
    case "product":
        guard let itemId = components.queryItems?.first(where: { $0.name == "id" })?.value,
              itemId.allSatisfy(\.isNumber) else { return false }
        navigateToProduct(id: itemId)
        return true
    default:
        return false
    }
}
```

---

## 五、生产环境日志脱敏 (`os.Logger`) 与后台快照防泄露

```swift
import os
import UIKit

// ✅ 使用统一日志系统 os.Logger，对敏感字段显式标记 privacy: .private（非调试设备自动显示 <private>）
let authLogger = Logger(subsystem: "com.example.app", category: "Auth")
func logLoginEvent(userId: String, statusCode: Int) {
    authLogger.info("Login finished for user=\(userId, privacy: .private) code=\(statusCode, privacy: .public)")
}

// ✅ 退后台时覆盖高斯模糊遮罩，防止 Library/SplashBoard/Snapshots/ 截屏泄露支付/隐私页面
func applicationWillResignActive(_ application: UIApplication) {
    addBlurPrivacyOverlay()
}
func applicationDidBecomeActive(_ application: UIApplication) {
    removeBlurPrivacyOverlay()
}
```
