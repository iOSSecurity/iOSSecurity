# iOS 二进制与 IPA 静态安全分析工具集 (`ipa_audit.py` & `macho_inspector.py`)

> [⬅️ 返回 04-iOS安全工具](../README.md) | [🏠 返回主目录](../../README.md)

本目录内置七款**零第三方依赖（仅使用 Python 3 标准库）**的跨平台 iOS 静态分析工具（亦可通过统一入口 [`scripts/iossec.py`](../../scripts/iossec.py) 一键调用），可在 macOS、Linux、Windows 上直接运行（无需 Xcode / `otool` / `plutil`）：

1. **[`ipa_audit.py`](./ipa_audit.py) (v3)** — `.ipa` / `.app` 全自动静态安全体检与 OWASP MASVS 合规检查工具（支持 **HTML 可视化报告 / Markdown / JSON**、香农熵值、Swift/ObjC 元数据暴露、SDK Privacy Manifest 覆盖率统计与 CI 门禁）。
2. **[`ipa_diff.py`](./ipa_diff.py)** — **双版本 IPA 安全基线回归对比工具**，自动对比基线版本与待发版本的新增/修复风险、新增隐私权限、新增嵌入式 SDK 与熵值/体积变动，支持 `--fail-on-regression` 发版阻断门禁。
3. **[`macho_inspector.py`](./macho_inspector.py) (v2)** — 跨平台 Mach-O 二进制深度检视器，原生解析 Universal Fat / Thin 64-bit Header、Flags、Segments/Sections、**W^X (`rwx`) 违规段检测**、`LC_LOAD_DYLIB`、`LC_SYMTAB`/`LC_DYSYMTAB`、`LC_DYLD_EXPORTS_TRIE`、`LC_BUILD_VERSION`、`LC_UUID`、`LC_ENCRYPTION_INFO_64` 与 `LC_DYLD_CHAINED_FIXUPS`。
4. **[`plist_inspector.py`](./plist_inspector.py)** — 跨平台二进制/XML `.plist`、`PrivacyInfo.xcprivacy` 与 CMS 签名 `.mobileprovision` 解码搜索工具（替代 macOS 专属 `plutil` 与 `security cms -D`）。
5. **[`entitlements_audit.py`](./entitlements_audit.py)** — 跨平台 `.entitlements` 与 `.mobileprovision` 权限安全审计器（检测 `get-task-allow`、私有 `com.apple.private.*`、代码签名/W^X 弱化、通配符 Keychain/Associated Domains 及敏感能力盘点）。
6. **[`aasa_audit.py`](./aasa_audit.py)** — Universal Links `apple-app-site-association` (AASA) 本地/在线安全配置审计器（校验 128KB 体积上限、禁止 HTTP 重定向、全局通配符路径过宽与 `<TeamID>.<BundleID>` 规范）。
7. **[`xcode_project_audit.py`](./xcode_project_audit.py)** — Xcode 工程 `project.pbxproj` 编译保护与构建期供应链脚本审计器（检测 `LD_NO_PIE`、ARC 关闭、脚本沙盒关闭与 `PBXShellScriptBuildPhase` 远程下载执行后门）。

---

## 一、`ipa_audit.py` (v3) 核心检测能力

| 检测维度 | 检测内容 | 对应 MASVS 域 |
| :--- | :--- | :--- |
| **`Info.plist` 配置深度审计** | ATS 全局明文放行 (`NSAllowsArbitraryLoads`)、WebView 明文例外、例外域名列表、`NSPinnedDomains` 公钥固定识别、iTunes 文件共享 (`UIFileSharingEnabled`)、自定义 URL Scheme、`LSApplicationQueriesSchemes` 超范围应用探测告警、隐私权限声明清单、最低支持系统版本 | `MASVS-NETWORK` / `MASVS-STORAGE` / `MASVS-PLATFORM` |
| **Apple 隐私清单 (`PrivacyInfo.xcprivacy`)** | 检查主包是否缺失隐私清单、校验 Plist 完整性、识别 `NSPrivacyTracking = true` 但缺失 ATT 弹窗文案 (`NSUserTrackingUsageDescription`) 的合规冲突 | `MASVS-STORAGE` / Apple 审核合规 |
| **签名与权限 (`embedded.mobileprovision`)** | 解析 CMS 签名内的 XML Plist，识别开发/企业/Ad-Hoc/App Store 签名类型，检测高危调试开关 `get-task-allow` 及 App Groups / Keychain Groups / Associated Domains | `MASVS-RESILIENCE` |
| **Mach-O 二进制保护头解析** | 原生解析 **Universal Fat Binary** 与 64-bit Thin Mach-O 头，自动检查 **PIE (ASLR)** 标志、`arm64` / `arm64e` 切片以及 `LC_ENCRYPTION_INFO_64` (`cryptid`) FairPlay 加密状态 | `MASVS-CODE` / `MASVS-RESILIENCE` |
| **嵌入式 Frameworks / `.dylib` 递归扫描** | 递归遍历 `Frameworks/` 下的所有动态库与三方 SDK，检测 **Stack Canary**、`UIWebView` 废弃引用残留及子框架 Privacy Manifest 存在情况 | `MASVS-CODE` / `MASVS-PLATFORM` |
| **敏感信息与高危符号扫描** | 检查 **Stack Canary**、**ARC**、废弃 `UIWebView`、不安全 C 字符串 API (`strcpy`/`sprintf`/`gets`)、硬编码私钥/云 AK 特征及残留明文 HTTP URL | `MASVS-CODE` / `MASVS-CRYPTO` / `MASVS-NETWORK` |

---

## 二、快速使用

```bash
# 1. 终端直接输出文本体检摘要（支持 .ipa 文件或解压后的 .app 目录）
python3 04-iOS安全工具/scripts/ipa_audit.py /path/to/Target.ipa

# 2. 导出单文件 HTML 可视化报告或 Markdown 合规评估报告
python3 04-iOS安全工具/scripts/ipa_audit.py /path/to/Target.ipa --format html -o audit-report.html
python3 04-iOS安全工具/scripts/ipa_audit.py /path/to/Target.ipa --format markdown -o audit-report.md

# 3. 导出 JSON 并作为 CI/CD 安全门禁（发现 HIGH 高危问题时返回非零退出码 2）
python3 04-iOS安全工具/scripts/ipa_audit.py /path/to/Target.ipa --format json -o audit-report.json --fail-on-high
# 4. 双版本发版前安全回归对比（发现新增高/中危回归风险返回退出码 2）
python3 04-iOS安全工具/scripts/ipa_diff.py baseline_v1.ipa candidate_v2.ipa --format markdown -o diff.md --fail-on-regression

# 5. 使用跨平台 Mach-O 检视器解析任意二进制结构（无需 macOS otool）
python3 04-iOS安全工具/scripts/macho_inspector.py Payload/App.app/App
python3 04-iOS安全工具/scripts/macho_inspector.py Payload/App.app/App --json -o macho.json
```

---

## 三、运行单元测试

本目录附带覆盖 `ipa_audit.py`、`ipa_diff.py` 与 `macho_inspector.py` 的完整自动化测试套件（[`test_ipa_audit.py`](./test_ipa_audit.py)、[`test_ipa_diff.py`](./test_ipa_diff.py) & [`test_macho_inspector.py`](./test_macho_inspector.py)）：

```bash
python3 -m unittest discover -s 04-iOS安全工具/scripts -p "test_*.py" -v
```
