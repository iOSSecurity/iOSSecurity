# 安全策略与负责任披露指南 (Security Policy)

感谢你关注并共同维护 **《iOS 安全测试与安全研究》(`iOSSecurity`)** 开源项目。

---

## 一、支持范围

本策略适用于本仓库自带的自动化审计工具与脚本：
- `scripts/iossec.py`、`scripts/verify_repo.py`、`scripts/kb_search.py`
- `04-iOS安全工具/scripts/`（`ipa_audit.py`、`ipa_diff.py`、`macho_inspector.py`、`plist_inspector.py`、`entitlements_audit.py`）
- `06-iOS代码审计/scripts/`（`ios_sast_scan.py`、`privacy_api_audit.py`、`pre-commit-hook.sh`）
- `07-iOS病毒分析/scripts/`（`sysdiagnose_triage.py`）

---

## 二、报告本仓库工具自身的安全缺陷

如果你在使用本仓库内置脚本时发现了安全隐患（例如：解析畸形 `.ipa`/`.tar.gz`/`.plist` 时的路径穿越 Zip-Slip、HTML 报告导出 XSS 转义遗漏、正则回溯 ReDoS 等），请按以下方式负责任地反馈：

1. 优先通过 GitHub 仓库的 **Security Advisories (Private Vulnerability Reporting)** 渠道提交，避免在修复前公开细节；
2. 报告中请附带：影响文件路径、复现步骤、最小脱敏构造样本及建议修复方案；
3. 我们将在收到报告后尽快核实并在补丁中同步补充自动化回归单元测试。

---

## 三、合规与伦理边界声明

- 本项目提供的全部安全测试方法论、只读合规观测脚本、白盒规则、CVE 历史复盘与静态分析工具，**严格限定于合法授权的安全评估、软件防御研发与学术研究**；
- 严禁向本仓库提交任何未公开 0-day 武器化利用代码、盗版商业教材或未经授权的企业目标 IPA / 密钥资产。
