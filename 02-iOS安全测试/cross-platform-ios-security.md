# 跨平台框架 iOS 安全审计指南 (Flutter / React Native / Hybrid / KMP)

> [⬅️ 返回 02-iOS安全测试](./README.md) | [🌐 现代网络抓包指南](./network-mitm-setup-guide.md) | [🏠 返回主目录](../README.md)

现代企业级 iOS App 往往并非纯 Swift/Objective-C 开发，而是广泛采用 **Flutter、React Native、WebView Hybrid / 离线小程序容器以及 Kotlin Multiplatform (KMP)**。跨平台架构在显著提升研发效率的同时，也引入了区别于原生 iOS 的独特安全审计面。

---

## 一、四大主流跨平台框架在 iOS IPA 中的快速识别特征

解压 `.ipa` 后检查 `Payload/<AppName>.app/` 目录即可快速判定应用技术栈：

| 跨平台框架 | IPA 内核心特征文件 | 核心业务代码所在位置 |
| :--- | :--- | :--- |
| **Flutter** | `Frameworks/Flutter.framework` + `Frameworks/App.framework` | Dart 代码经 AOT 编译为原生 ARM64 机器码存于 `Frameworks/App.framework/App`（资源位于 `flutter_assets/`） |
| **React Native** | `main.jsbundle` / `Frameworks/hermes.framework` | 未编译的压缩 JS 包 (`main.jsbundle`) 或 Hermes 字节码（Magic: `c6 1f bc 03`） |
| **Hybrid / 小程序容器** | `www/`、`assets/*.zip`、大量 `.html`/`.js`、Cordova/Capacitor/UniApp 插件 | 本地离线的 H5/JS 资源包 + 原生 `WKWebView` JSBridge |
| **Kotlin Multiplatform (KMP)** | `Frameworks/shared.framework`（导出大量 `Shared*` ObjC 桥接类） | Kotlin/Native 编译产物（与 Swift 互操作层位于 `shared.framework`） |

---

## 二、Flutter on iOS 专项安全审计要点

1. **网络抓包盲区与 TLS 审计**：
   - Flutter 的 Dart `HttpClient` 使用自带的 **BoringSSL** 且默认**完全忽略 iOS 系统 Wi-Fi HTTP 代理与系统用户根证书**；
   - **合规自测建议**：研发测试包应提供代理调试开关（通过 `HttpOverrides` 在 Debug/QA 环境支持代理），生产测试时配合 **`rvictl` + Wireshark** 验证全链路 TLS 版本与是否存在明文 HTTP 或 `badCertificateCallback = (_, __, ___) => true` 全局放行证书的高危写法（常见高发漏洞！）。
2. **AOT 二进制符号与业务硬编码**：
   - 若 Release 构建未开启 **`--obfuscate --split-debug-info`**，Dart 类名、方法名与字符串表会完整保留在 `App.framework/App` 对象池中；
   - 审计重点：检查 `flutter_assets/` 下是否明文残留 `.env`、`config.json`、私钥文件或测试环境凭证。
3. **本地存储与 `Platform Channels` 桥接安全**：
   - 检查是否误用 `shared_preferences`（底层为明文 `NSUserDefaults`）存放 Token，敏感数据必须使用 `flutter_secure_storage` 并确认配置了 `KeychainAccessibility.first_unlock_this_device` 或 `unlocked_this_device`；
   - 审计原生端 `FlutterMethodChannel` / `FlutterEventChannel` 处理器：验证参数类型与来源边界，防恶意插件或 WebView 穿透调用原生特权通道。

---

## 三、React Native on iOS 专项安全审计要点

1. **JS Bundle / Hermes 字节码敏感信息泄露**：
   - 无论 `main.jsbundle` 是否经过 Metro 混淆或编译为 Hermes 字节码（`.hbc`），**前端 JS 中的任何常量字符串均可被静态提取**；
   - 审计重点：检索 `API_KEY`、`SECRET`、`PRIVATE_KEY`、内网测试域名、硬编码认证头以及遗留的 `console.log` 敏感输出。
2. **本地明文存储 (`AsyncStorage`)**：
   - React Native 默认的 `@react-native-async-storage/async-storage` 在 iOS 沙盒中以明文文件或 SQLite 存储，严禁存放用户密码、JWT 刷新令牌或支付凭据，应迁移至 `react-native-keychain`。
3. **热更新包 (CodePush / OTA Bundle) 完整性校验**：
   - 若应用使用远程 JS 热更新机制，必须审计下载通道是否强制 HTTPS 且在加载执行前**验证非对称数字签名（RSA/ECDSA）**，防止中间人或被攻破的 CDN 投毒注入恶意 JS Bundle。
4. **Native Modules (`RCT_EXPORT_METHOD`) 权限边界**：
   - 审计暴露给 JS 层的原生文件读写、网络代理与系统调用桥接方法，校验文件路径规范化防目录遍历。

---

## 四、Hybrid / 离线 H5 与小程序容器安全审计要点

1. **离线资源包防篡改校验**：下载解压到本地沙盒的 `.zip` 离线包必须在解压前校验服务端下发的 **ECDSA/RSA 签名**，并在解压时防御 **Zip Slip（`../../` 路径穿越覆盖沙盒敏感文件）**。
2. **`WKURLSchemeHandler` 自定义协议安全**：拦截 `myapp-res://` 等自定义 Scheme 读取本地文件时，必须通过 `standardizedFileURL` 强约束目标路径严格落在预设的离线包根目录内，严禁允许读取 `Library/Preferences/` 或 `Documents/`。
3. **JSBridge 域名白名单隔离**：所有暴露给 H5 的高危原生能力（获取设备信息、读取 Token、发起支付、打开系统相册/定位）必须在原生侧强制校验 `message.frameInfo.isMainFrame && origin.protocol == "https"` 且 `origin.host` 命中严格白名单（防 `*.example.com.evil.com` 前缀/后缀绕过）。
