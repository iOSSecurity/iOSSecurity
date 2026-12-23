# `iOSSecurity` 跨平台零依赖统一命令行套件 (`scripts/iossec.py`)

> [⬅️ 返回主目录](../README.md) | [🌐 English README](../README_EN.md) | [⚙️ `Makefile`](../Makefile)

[`iossec.py`](./iossec.py) 是本仓库所有零依赖 Python 安全工具的统一命令行入口——**无需安装 Xcode、`otool`、`plutil`、Semgrep 或任何第三方 `pip` 包**，仅靠系统自带 Python 3 即可在 **macOS / Linux / Windows** 上完整运行全部 12 大安全审计子命令。

---

## 一、12 大核心子命令总览

| 子命令 | 对应底层脚本 | 核心功能与 CI 退出码门禁 |
| :--- | :--- | :--- |
| **`audit`** | [`04-iOS安全工具/scripts/ipa_audit.py`](../04-iOS安全工具/scripts/ipa_audit.py) | `.ipa`/`.app` 全自动静态安全体检（ATS、隐私清单、签名、Mach-O、熵值、SDK 递归扫描、HTML/MD/JSON），`--fail-on-high` 返回 `2` |
| **`diff`** | [`04-iOS安全工具/scripts/ipa_diff.py`](../04-iOS安全工具/scripts/ipa_diff.py) | 双版本发版前安全回归对比（新增/消除告警、新增权限、新增 SDK），`--fail-on-regression` 返回 `2` |
| **`macho`** | [`04-iOS安全工具/scripts/macho_inspector.py`](../04-iOS安全工具/scripts/macho_inspector.py) | 跨平台 Fat/Thin Mach-O 深度检视器（Flags、Segments、Dylibs、UUID、Symtab、W^X `rwx` 告警） |
| **`plist`** | [`04-iOS安全工具/scripts/plist_inspector.py`](../04-iOS安全工具/scripts/plist_inspector.py) | 跨平台二进制/XML `.plist`、`.xcprivacy` 与 CMS `.mobileprovision` 解码与 `--search` 递归检索 |
| **`entitlements`** | [`04-iOS安全工具/scripts/entitlements_audit.py`](../04-iOS安全工具/scripts/entitlements_audit.py) | `.entitlements` / `.mobileprovision` 深度风险审计（`get-task-allow`、私有权限、通配符、W^X 弱化），`--fail-on-high` 返回 `2` |
| **`aasa`** | [`04-iOS安全工具/scripts/aasa_audit.py`](../04-iOS安全工具/scripts/aasa_audit.py) | Universal Links `apple-app-site-association` 本地或 `--live` 在线无重定向 HTTPS 审计 |
| **`xcode`** | [`04-iOS安全工具/scripts/xcode_project_audit.py`](../04-iOS安全工具/scripts/xcode_project_audit.py) | `project.pbxproj` 安全编译选项（PIE/ARC/脚本沙盒/符号剥离）与构建期 Shell 供应链后门检测，`--fail-on-high` 返回 `2` |
| **`sast`** | [`06-iOS代码审计/scripts/ios_sast_scan.py`](../06-iOS代码审计/scripts/ios_sast_scan.py) | Swift/SwiftUI/ObjC/C/Plist/Entitlements 白盒 SAST 与 `Podfile.lock`/`Package.resolved` SBOM 扫描（支持 **SARIF 2.1.0**），`--fail-on-error` 返回 `2` |
| **`privacy`** | [`06-iOS代码审计/scripts/privacy_api_audit.py`](../06-iOS代码审计/scripts/privacy_api_audit.py) | Apple 5 大类 Required Reason API 源码扫描、`PrivacyInfo.xcprivacy` 交叉比对与初始清单生成，`--fail-on-missing` 返回 `2` |
| **`triage`** | [`07-iOS病毒分析/scripts/sysdiagnose_triage.py`](../07-iOS病毒分析/scripts/sysdiagnose_triage.py) | iOS `sysdiagnose` 应急取证快速初筛（`Shutdown.log` 异常路径与 `.ips` 高敏解析器崩溃聚类） |
| **`search`** | [`scripts/kb_search.py`](./kb_search.py) | 跨全仓 55+ 篇指南、109 词条术语表、CVE 案例库与 51 条 Semgrep 规则的毫秒级全文检索 |
| **`verify`** | [`scripts/verify_repo.py`](./verify_repo.py) | 仓库自身本地断链、外链存活 (`--check-external`)、YAML/JS/Python 语法校验与 `--stats` 量化统计 |

---

## 二、标准退出码约定（便于 CI/CD 集成）

- **`0`**：执行成功且未触发阻断级安全门禁；
- **`1`**：参数错误、目标路径不存在或文件解析失败；
- **`2`**：在开启阻断标志（`--fail-on-high` / `--fail-on-error` / `--fail-on-regression` / `--fail-on-missing`）时命中高危安全缺陷或合规缺失。
