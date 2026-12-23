# 更新日志 (Changelog)

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 规范记录重大架构演进与版本里程碑。

---

## [3.0.0] - 2026-12

### 🎉 架构级升级（从“资源导航列表”全面演进为“知识库 + 跨平台零依赖安全工具套件 + DevSecOps 规则平台”）

#### 新增实用工具套件（纯 Python 3 标准库零依赖，跨 macOS / Linux / Windows）
- **统一命令行入口 (`scripts/iossec.py`)**：一键调度 9 大子命令（`audit` / `diff` / `macho` / `plist` / `sast` / `privacy` / `triage` / `verify` / `search`）+ 根目录 `Makefile`。
- **二进制与 IPA 静态分析四件套 (`04-iOS安全工具/scripts/`)**：
  - `ipa_audit.py` (v3)：全面审计 `Info.plist`、`PrivacyInfo.xcprivacy`（含三方 SDK 覆盖率）、`embedded.mobileprovision`、Fat/64-bit Mach-O、香农熵值、Swift/ObjC 元数据暴露与嵌入式 `Frameworks/`，支持导出 **HTML 可视化报告 / Markdown / JSON** 与 CI 门禁；
  - `ipa_diff.py`：双版本 IPA 发版前安全基线回归对比门禁工具；
  - `macho_inspector.py` (v2)：跨平台 Mach-O 深度检视器（支持 `LC_SYMTAB`/`LC_DYSYMTAB`/`LC_DYLD_EXPORTS_TRIE` 与 `rwx` W^X 违规段检测）；
  - `plist_inspector.py`：跨平台二进制/XML `.plist` 与 CMS `.mobileprovision` 解码检索器。
- **白盒代码审计与隐私合规双工具 (`06-iOS代码审计/scripts/`)**：
  - `ios_sast_scan.py` (v2)：覆盖 Swift/SwiftUI/ObjC/C/`Info.plist`/`*.entitlements` 及 `Podfile.lock`/`Package.resolved` (SBOM)，支持行内抑制与 **SARIF 2.1.0** 导出；
  - `privacy_api_audit.py`：扫描全部 5 大类 Apple Required Reason API 并交叉校验/生成 `PrivacyInfo.xcprivacy`（预防 `ITMS-91053`）；
  - `pre-commit-hook.sh`：本地 Git 提交前自动安全门禁钩子。
- **应急取证初筛工具 (`07-iOS病毒分析/scripts/sysdiagnose_triage.py`)**：解析 `sysdiagnose` 压缩归档中的 `Shutdown.log` 异常路径与 `.ips` 高敏解析器崩溃聚类。
- **全站全文检索引擎 (`scripts/kb_search.py`)** 与 **全仓质量/外链巡检工具 (`scripts/verify_repo.py` v2)**。

#### 新增审计规则与只读合规观测脚本
- **51 条 Semgrep iOS 安全规则**（`06-iOS代码审计/rules/ios-security.semgrep.yml`）+ **11 条 SwiftLint 安全自定义规则**（`.swiftlint.security.yml`）+ Swift/ObjC/Plist/Entitlements 正反例验证夹具。
- **8 个 Frida 只读合规观测脚本**（`02-iOS安全测试/frida-audit/`），全面覆盖 OWASP MASVS 七大安全域与运行时资产盘点。

#### 新增 26+ 篇高深度专题技术文档与 109 词条术语表
- 覆盖：Apple 开源源码地图、2020–2026 顶会论文与 CVE 案例库、iOS 安全学习路线图 (L1–L4)、面试高频题库、OWASP MASVS 评估报告模板、隐私合规与 App Store 防拒审指南、现代抓包与跨平台框架审计 (Flutter/RN/Hybrid)、DevSecOps 四维合规矩阵、PAC/PPL/SPTM/TXM/Exclaves/MIE 缓解演进、XNU/Mach IPC/XPC 安全、无线协议安全、Mach-O/`dyld4`/ARM64/Swift 6/ObjC Runtime/SEP 密码学底层、OLLVM 混淆、低误报 RASP 架构、取证应急 SOP 与开源靶场修复对照。
- 新增 `GLOSSARY.md`（109 个核心术语）、`LICENSE` (MIT)、`CONTRIBUTING.md`、`.gitignore`、Issue/PR 模板与 GitHub Actions CI 流水线（56+ 项单元测试全绿）。

#### 外链健康度全量清洗
- 实测巡检全仓 248+ 外部链接：清理全部确认 404 死链与私有 401 链接，将 14 个迁移的 GitHub 仓库修正为规范直达 URL，并为历史经典停更工具统一补充 `[经典归档]` 标识。

---

## [1.0.0] - 2021-07 ~ 2023-10
- 初始版本创建：整理基础 iOS 安全书籍、论坛、越狱项目、逆向工具与离线 PDF / 技能树脑图资源。
