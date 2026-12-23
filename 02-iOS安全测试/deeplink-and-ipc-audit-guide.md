# iOS 深度链接 (URL Scheme / Universal Links) 与 App Extensions 攻击面审计指南

> [⬅️ 返回 02-iOS安全测试](./README.md) | [🛡️ Swift/ObjC 安全编码速查](../06-iOS代码审计/secure-coding-patterns.md) | [🏠 返回主目录](../README.md)

iOS 的应用沙盒虽能有效隔离本地文件，但应用为了支持营销引流、第三方登录/支付回调、桌面小组件与系统分享，必须通过 **URL Scheme、Universal Links、App Clips 与 App Extensions** 对外暴露交互入口。这些跨应用边界正是客户端越权与钓鱼攻击的高发区域。

---

## 一、Custom URL Scheme vs Universal Links 安全性对比

| 维度 | Custom URL Scheme (`myapp://...`) | Universal Links (`https://app.example.com/...`) |
| :--- | :--- | :--- |
| **唯一性保障** | ❌ **无全局唯一性**：任意第三方恶意 App 都可注册相同 `myapp://` Scheme 实施**劫持** | ✅ **强唯一性**：依托 HTTPS 域名所有权 + 服务端 `apple-app-site-association` (AASA) 双向绑定 |
| **敏感回调安全性** | ⚠️ OAuth `code`、支付结果等通过 URL Scheme 回调存在被同机恶意应用截获风险 | ✅ 系统直接路由给经过签名与 `TeamID` 核验的唯一合法 App |
| **安全建议** | 仅用于非敏感页面引流，严禁承载认证 Token 或直接触发转账/修改密码操作 | **所有涉及登录回调、敏感路由与金融跳转的场景均必须优先使用 Universal Links** |

---

## 二、深度链接五大高危漏洞模式与审计方法

1. **任意 WebView 加载 / 开放重定向（伪协议 XSS/钓鱼）**
   - **高危模式**：`myapp://webview?url=https://evil.com/phish` 未对 `url` 参数做域名白名单校验，直接喂给带原生 JSBridge 权限的 `WKWebView`。
   - **审计要点**：全局检索 `openURL`、`openURLContexts`、`onOpenURL`、`continueUserActivity`，追踪外部 `URL` 的 `host` 与 `queryItems` 是否流入 `WKWebView.load` 或内部路由分发器。
2. **未授权敏感操作触发（客户端 CSRF）**
   - **高危模式**：外部网页通过 `<a href="myapp://action/logout">` 或 `myapp://transfer?to=attacker&amount=100` 直接触发敏感业务操作而无二次弹窗确认。
   - **修复原则**：任何来自外部深度链接的状态变更操作必须强制弹出原生二次确认页或重新触发密码/生物识别核验。
3. **AASA (`apple-app-site-association`) 服务端配置审计**
   - 核查 `https://<domain>/.well-known/apple-app-site-association`：
     - 响应必须为纯 HTTPS `200 OK`（**严禁经过 HTTP 301/302 重定向**），Content-Type 为 `application/json`；
     - 检查 `details.components` 路径规则是否过度宽泛（例如直接放行 `"/" : "*"`），将本不该唤起 App 的管理后台/敏感回调路径错误暴露给客户端路由。
4. **泛域名 Associated Domains (`applinks:*.example.com`)**
   - 若某废弃测试子域存在子域名接管风险，泛域名声明可能导致攻击者接管 Universal Links 信任链（本仓库 [`entitlements_audit.py`](../04-iOS安全工具/scripts/entitlements_audit.py) 会自动标记 `ENT-06` 告警）。

---

## 三、App Extensions & App Groups 跨进程共享面审计

iOS 应用常包含 **WidgetKit 小组件、Notification Service Extension（推送解密扩展）、Share Extension（分享扩展）与 Custom Keyboard**。它们与主 App 运行在**不同沙盒进程**中，通过以下机制共享数据：

| 共享机制 | 安全审计要点 | 最佳防护实践 |
| :--- | :--- | :--- |
| **App Groups 共享容器** (`group.com.example.*`) | `UserDefaults(suiteName:)` 与共享目录中存放了主 App 的明文会话 Token 或敏感业务库 | 共享目录仅存放脱敏展示数据（如小组件摘要），并开启 `NSFileProtectionCompleteUntilFirstUserAuthentication` 或更高等级 |
| **Keychain Access Groups** | 扩展组件被赋予了过宽的通配符 Keychain 访问组 (`TEAM.*`) | 遵循最小权限原则，为扩展单独划分仅包含其必需令牌的专用 Keychain Group，避免暴露主 App 支付密钥 |
| **Notification Service Extension** | 收到远程推送密文后在扩展内解密展示：需审计是否明文打印推送内容至系统日志，或未校验推送载荷格式引发解析崩溃 | 解密密钥存放在受保护 Keychain 中，严格限制推送载荷长度与 JSON 结构校验 |
| **第三方自定义键盘防护** | 支付密码与敏感输入框若允许第三方输入法接入，可能遭恶意键盘记录输入内容 | 在 `AppDelegate` 实现 `application(_:shouldAllowExtensionPointIdentifier:)` 对 `.keyboard` 在敏感页返回 `false`，并始终对密码框启用 `isSecureTextEntry = true` |
