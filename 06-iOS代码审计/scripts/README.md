# 零依赖 iOS 白盒源码 SAST、SBOM 与隐私 API 审计工具集

> [⬅️ 返回 06-iOS代码审计](../README.md) | [🔍 Semgrep 51 条规则集](../rules/README.md) | [🏠 返回主目录](../../README.md)

本目录内置两款**无需安装 Semgrep / CodeQL、仅依赖 Python 3 标准库**的跨平台 iOS 白盒静态审计工具：

1. **[`ios_sast_scan.py`](./ios_sast_scan.py) (v2)** — 扫描 **Swift / SwiftUI / Objective-C / C / `Info.plist` / `*.entitlements` / `Podfile.lock` / `Package.resolved`**，支持行内抑制与 **SARIF 2.1.0** 导出；
2. **[`privacy_api_audit.py`](./privacy_api_audit.py)** — 扫描源码中调用的全部 **5 大类 Apple Required Reason API**，自动与工程中的 `PrivacyInfo.xcprivacy` 交叉比对（预防 App Store `ITMS-91053` 拒审），并支持一键生成合规初始隐私清单 (`--generate-manifest`)。

---

## 一、`ios_sast_scan.py` (v2) 核心能力

- **27 条内置 OWASP MASVS v2 静态规则**：覆盖弱加密、硬编码私钥/云 AK、Keychain 权限、SwiftUI `@AppStorage`、`NSKeyedUnarchiver` 反序列化、`URLCache`、Cookie Secure 标志、TLS 证书校验、`WKWebView` 与危险 C 函数；
- **行内精准抑制机制**：对经审计确认的误报行支持添加 `// ios-sast-ignore` 或 `// ios-sast-ignore: <rule_id>`；
- **SBOM 依赖提取与风险识别**：自动解析 `Podfile.lock`（CocoaPods）与 `Package.resolved`（SwiftPM v1/v2），输出第三方依赖清单并告警老旧高危依赖（如 `AFNetworking < 4.0`）。

---

## 二、快速使用

```bash
# 1. 扫描整个 iOS 工程（自动跳过 Pods / Carthage / DerivedData，可叠加 --exclude）
python3 06-iOS代码审计/scripts/ios_sast_scan.py /path/to/your-ios-project --exclude GeneratedMocks

# 2. 导出 Markdown 白盒审计报告
python3 06-iOS代码审计/scripts/ios_sast_scan.py /path/to/your-ios-project --format markdown -o sast-report.md

# 3. 导出 SARIF 2.1.0 并作为 CI/CD 阻断门禁（存在 ERROR 级别风险时返回退出码 2）
python3 06-iOS代码审计/scripts/ios_sast_scan.py /path/to/your-ios-project --format sarif -o results.sarif --fail-on-error

# 4. 扫描 Required Reason API 并与 PrivacyInfo.xcprivacy 交叉比对（缺失申报返回退出码 2）
python3 06-iOS代码审计/scripts/privacy_api_audit.py /path/to/your-ios-project --fail-on-missing

# 5. 根据源码实际调用自动生成初始合规 PrivacyInfo.xcprivacy
python3 06-iOS代码审计/scripts/privacy_api_audit.py /path/to/your-ios-project --generate-manifest PrivacyInfo.xcprivacy

# 6. 安装本地 Git pre-commit 拦截钩子（每次提交前自动扫描暂存区 iOS 文件）
cp 06-iOS代码审计/scripts/pre-commit-hook.sh /path/to/your-ios-project/.git/hooks/pre-commit
chmod +x /path/to/your-ios-project/.git/hooks/pre-commit
```

---

## 三、运行单元测试

```bash
python3 -m unittest discover -s 06-iOS代码审计/scripts -p "test_*.py" -v
```
