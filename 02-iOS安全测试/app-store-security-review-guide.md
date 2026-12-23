# iOS App Store 安全与隐私上架审核防拒审指南

> [⬅️ 返回 02-iOS安全测试](./README.md) | [🔒 隐私合规指南](./privacy-compliance-guide.md) | [🏠 返回主目录](../README.md)

许多安全合规与底层技术改造（如引入商业加固、接入三方风控 SDK、使用系统 API、配置隐私文案）若未提前对照 **Apple App Store Review Guidelines** 做预检，极易在提审阶段触发自动化机审拦截（`ITMS-*` 错误）或人工审核拒审。本指南系统梳理高频安全/隐私拒审红线与上线前预审自查表。

---

## 一、高频安全与隐私类拒审条款及规避方案

| 审核条款 / 报错码 | 常见触发原因 | 合规规避与修复方案 |
| :--- | :--- | :--- |
| **`ITMS-91053` (Missing API Declaration)** | 代码或三方 SDK 调用了 Apple 规定的 5 大类 **Required Reason API**，但未在 `PrivacyInfo.xcprivacy` 声明合法原因码 | 提交前运行本仓库 [`privacy_api_audit.py`](../06-iOS代码审计/scripts/privacy_api_audit.py) 自动扫描源码并核验/生成 `PrivacyInfo.xcprivacy` |
| **`ITMS-91056` / SDK 签名缺失** | 引入了 Apple 公布的百余款常用第三方 SDK，但未升级至带 **XCFramework 数字签名与隐私清单** 的版本 | 升级至官方最新带签名 XCFramework 版本，通过 [`ipa_audit.py`](../04-iOS安全工具/scripts/ipa_audit.py) 检查 `SDK Privacy Coverage` |
| **`ITMS-90809` (Deprecated API Usage)** | 主二进制或旧版第三方静态库/SDK 残留已废弃的 **`UIWebView`** 符号引用 | 使用 [`ipa_audit.py`](../04-iOS安全工具/scripts/ipa_audit.py) 递归扫描主程序及 `Frameworks/` 目录，彻底清除并替换为 `WKWebView` |
| **Guideline 2.5.1 (Private API Usage)** | 为做深度环境探测或底层加固，直接硬编码调用私有框架或未公开 Selector（如 `LSApplicationWorkspace`） | 严禁直接链接私有框架或调用私有 API；运行时检测需遵循公开系统 API 与合规边界 |
| **Guideline 2.5.2 (Executable Code Download)** | 客户端尝试通过热更新动态下发可执行原生机器码、动态加载未签名二进制或改变 App 核心审核功能 | 严禁任何形式的原生二进制热更新；JS/H5 仅允许在 `WKWebView` 或 `JavaScriptCore` 内运行且不得改变应用核心业务形态 |
| **Guideline 5.1.1 / 5.1.2 (Data Collection & ATT)** | 未弹出 ATT 请求即采集 IDFA；拒绝 ATT 后仍通过开机时间/磁盘容量/IP 组合实施设备指纹追踪；缺少账号删除功能 | 严格执行“同意隐私政策前零采集”、接入 `ATTrackingManager`、在 App 内提供便捷的**账号永久注销删除通道** |
| **出口加密合规 (`ITSAppUsesNonExemptEncryption`)** | 每次上传 TestFlight / App Store 都被弹窗要求手动填写出口合规问卷，或误报自定义加密算法 | 若仅使用标准 HTTPS / Apple 系统 `CryptoKit` / 认证加密，可在 `Info.plist` 显式配置 `ITSAppUsesNonExemptEncryption = NO`；若含非豁免自定义加密，须按规定提交年度自评报告 |
| **Guideline 4.3 (Spam / 过度混淆误伤)** | 无差别全局注入大量垃圾类/雷同混淆马甲模板代码，导致机审误判为马甲包 | 仅对核心加签/加密静态库实施定向 LLVM 混淆（详见 [OLLVM 混淆指南](../08-iOS安全产品/ollvm-and-llvm-pass-guide.md)），严禁堆砌无意义垃圾类 |

---

## 二、App Store 提审前 5 分钟自动化安全预检流水线

在将 `.ipa` 上传至 App Store Connect (`xcrun altool` / Transporter) 之前，强烈建议先在本地或 CI 执行以下三连检查：

```bash
# 1. 源码级 Required Reason API 扫描与 PrivacyInfo.xcprivacy 交叉比对
python3 06-iOS代码审计/scripts/privacy_api_audit.py /path/to/your-ios-project --fail-on-missing

# 2. 白盒源码安全与依赖 SBOM 扫描（拦截 ATS/弱加密/UIWebView/get-task-allow）
python3 06-iOS代码审计/scripts/ios_sast_scan.py /path/to/your-ios-project --fail-on-error

# 3. 归档产物 IPA 静态体检（核验 PIE/Canary/Privacy Manifest/Frameworks/签名类型）
python3 04-iOS安全工具/scripts/ipa_audit.py build/Release.ipa --format html -o preflight-audit.html --fail-on-high

# 4. 与上个线上已上架版本做安全基线回归 Diff（防范意外新增隐私权限或高危 SDK）
python3 04-iOS安全工具/scripts/ipa_diff.py release_prev.ipa build/Release.ipa --fail-on-regression
```
