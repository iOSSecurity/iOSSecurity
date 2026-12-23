# iOS 隐私合规与 `PrivacyInfo.xcprivacy` 审计实战指南

> [⬅️ 返回 02-iOS安全测试](./README.md) | [🏠 返回主目录](../README.md)

在现代 iOS 应用安全评估中，**隐私合规（Privacy Compliance）** 与传统客户端漏洞测试同等重要。企业级 iOS App 必须同时满足 **Apple App Store 审核政策（Privacy Manifests / SDK 签名 / ATT）** 以及 **中国法律法规（GB/T 35273-2020、工信部 App 隐私专项整治、央行 JR/T 0092）** 的双重合规要求。

---

## 一、Apple 隐私清单 (`PrivacyInfo.xcprivacy`) 核心审计项

自 **2024 年 5 月 1 日** 起，Apple 强制要求所有新上架及更新的 iOS App 及其包含的常见第三方 SDK 必须声明 `PrivacyInfo.xcprivacy` 文件，否则将被 App Store Connect 自动拒审。

### 1. 隐私清单四大核心字段核查

| 键名 (`Key`) | 作用说明 | 安全与合规审计要点 |
| :--- | :--- | :--- |
| **`NSPrivacyTracking`** | 布尔值，声明 App 或 SDK 是否使用数据进行跨应用追踪（Tracking） | 若为 `true`，必须配合 **App Tracking Transparency (ATT)** 弹窗征得用户同意，且严禁在用户拒绝前采集 IDFA |
| **`NSPrivacyTrackingDomains`** | 字符串数组，列出用于追踪的互联网域名 | 当用户拒绝 ATT 授权时，iOS 系统将自动阻断 App 向此列表域名的网络请求；需核查是否存在未申报的隐蔽埋点/归因域名 |
| **`NSPrivacyCollectedDataTypes`** | 声明收集的用户数据类型（位置、设备 ID、联系方式、诊断日志等）、是否关联用户身份及是否用于追踪 | 必须与 App Store Connect 填写的**隐私营养标签（Privacy Nutrition Labels）**及实际抓包上报字段 100% 一致，防止“少报、漏报” |
| **`NSPrivacyAccessedAPITypes`** | 声明调用的 **Required Reason API（受限原因 API）** 及合法使用原因码 | 重点核查是否存在借用系统属性进行**设备指纹追踪（Fingerprinting）**的违规行为 |

### 2. 五类高关注度 Required Reason API 清单

安全审计与代码审查时，需重点确认以下 5 类 API 的调用目的与声明原因码（Reason Code）是否一致：

| API 类别标识符 | 涉及典型系统 API | 合规风险说明 |
| :--- | :--- | :--- |
| **`NSPrivacyAccessedAPICategoryFileTimestamp`** | `NSFileCreationDate`、`stat()`、`getattrlist()` | 严禁读取系统目录时间戳用于生成设备唯一指纹 |
| **`NSPrivacyAccessedAPICategorySystemBootTime`** | `systemUptime`、`mach_absolute_time()`、`sysctl(KERN_BOOTTIME)` | 仅可用于测量应用内耗时或日志计算，禁止将开机时间上传服务端做设备标识 |
| **`NSPrivacyAccessedAPICategoryDiskSpace`** | `volumeAvailableCapacityKey`、`statfs()` | 禁止收集精确磁盘总容量/剩余空间组合作为设备指纹特征 |
| **`NSPrivacyAccessedAPICategoryActiveKeyboards`** | `UITextInputMode.activeInputModes` | 除定制输入法或明确文本场景外，不得静默采集用户已安装键盘列表 |
| **`NSPrivacyAccessedAPICategoryUserDefaults`** | `NSUserDefaults` | 需声明访问自身容器 (`CA92.1`) 或 App Group (`1C8F.1`) 的合法用途，禁止跨容器探测第三方特征 |

### 3. 第三方 SDK 签名与清单核验
- Apple 规定百余款主流第三方 SDK（广告、统计、崩溃监控、支付、推送等）不仅需要自带 `PrivacyInfo.xcprivacy`，还必须以 **XCFramework 签名形式** 集成；
- 可使用本仓库工具 [`ipa_audit.py`](../04-iOS安全工具/scripts/ipa_audit.py) 自动检测 IPA 主包及 `Frameworks/` 目录下是否存在 `PrivacyInfo.xcprivacy` 缺失风险。

---

## 二、国内监管与移动金融隐私合规核心检查表

对照 **《个人信息保护法》**、**GB/T 35273-2020** 及工信部/央行移动应用检测规范，iOS 测试应覆盖以下动态抓包与行为核查项：

| 检测编号 | 合规检查项 | 动态测试验证方法 | 常见违规表现 |
| :---: | :--- | :--- | :--- |
| **PRIV-01** | **隐私政策明示与同意前零采集** | 卸载重装 App，打开代理抓包工具（Charles/Burp），**在首次启动未点击“同意隐私政策”前**观察所有发出请求 | 未点击同意前即初始化第三方统计/推送/风控 SDK，并上传 IDFV、设备型号、IP、运营商或软件列表 |
| **PRIV-02** | **IDFA 与 ATT 授权规范** | 在系统设置或首次弹窗中点击“要求 App 不跟踪”，抓包检查接口中 `idfa` 字段 | 仍尝试收集替代设备指纹（如强关联系统开机时间、电池状态、剪切板标记、IP+UA 组合追踪） |
| **PRIV-03** | **剪切板 (`UIPasteboard`) 静默读取** | 在其他 App 复制一段含口令/链接的测试文本，切换回被测 App 观察 iOS 顶部“粘贴自...”系统横幅提示 | 非用户主动点击粘贴或口令识别场景下，每次冷启动/切前台都静默读取全局剪切板内容并上传 |
| **PRIV-04** | **权限最小化与拒绝可用性** | 逐一拒绝定位、相册、相机、通讯录、蓝牙、本地网络权限，测试核心功能及页面跳转 | 用户拒绝非核心权限后 App 闪退、无法使用基本功能，或在每次切换页面时频繁弹窗索权（强制/高频索权） |
| **PRIV-05** | **相册与定位精准度最小化** | 检查权限申请是否适配 iOS 14+ 的 `PHPickerViewController`（无需全相册授权）及“大致位置”选项 | 仅需上传单张头像却强制索取“所有照片”访问权限；仅需城市天气却索取“始终允许精准定位” |
| **PRIV-06** | **账号注销与数据彻底删除** | 在 App 内查找账号注销入口，完成注销流程后验证旧 Token 失效情况及沙盒/Keychain 清理状态 | 未提供便捷注销通道、注销设置不合理障碍，或注销后本地 Keychain/数据库仍残留用户明文隐私记录 |
| **PRIV-07** | **超范围 URL Scheme 探测** | 审计 `Info.plist` 中的 `LSApplicationQueriesSchemes` 数组 | 声明几十上百个竞品或金融类 App Scheme 用于静默探测用户手机上安装的应用列表（构建用户画像） |

---

## 三、快速静态自检命令

```bash
# 1. 检查 IPA 包内（含主包与所有 Frameworks）包含哪些 PrivacyInfo.xcprivacy 文件
unzip -l Target.ipa | grep -i "PrivacyInfo.xcprivacy"

# 2. 解析并查看主包隐私清单内容
plutil -p Payload/App.app/PrivacyInfo.xcprivacy

# 3. 检查 Info.plist 中声明探测的外部应用列表 (LSApplicationQueriesSchemes)
plutil -extract LSApplicationQueriesSchemes xml1 -o - Payload/App.app/Info.plist

# 4. 使用本仓库内置静态体检脚本一键执行全面合规与安全体检
python3 04-iOS安全工具/scripts/ipa_audit.py Target.ipa --format markdown -o compliance-report.md
```
