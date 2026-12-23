# 企业级 iOS DevSecOps 流水线与多维合规映射矩阵

> [⬅️ 返回 02-iOS安全测试](./README.md) | [🔒 隐私合规指南](./privacy-compliance-guide.md) | [🏠 返回主目录](../README.md)

本指南为企业安全团队（AppSec）与 iOS 研发团队提供**可直接落地的四维合规对照矩阵、全生命周期安全卡点 (SDL) 规范，以及集成仓库内置工具的 CI/CD 自动化安全门禁模板**。

---

## 一、四维移动安全与隐私合规映射矩阵

将国际技术标准（**OWASP MASVS v2**）、国内金融与隐私国标（**央行 JR/T 0092-2019**、**国标 GB/T 35273-2020**）及 **Apple App Store 审核硬性要求** 统一映射，实现“一次检测、多重合规”：

| 安全控制域 | OWASP MASVS v2 | 央行 JR/T 0092-2019 (金融规范) | 国标 GB/T 35273-2020 (隐私规范) | Apple App Store 审核要求 | 本仓库对应自动化工具 / 资产 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **数据存储与密钥保护** | `MASVS-STORAGE-1/2` | 敏感数据禁止明文落盘；密钥依托硬件安全区保护 | 个人信息去标识化与最小化本地留存 | Keychain 合理 `Accessible`；禁止未授权 `UIFileSharingEnabled` | [`ios_sast_scan.py`](../06-iOS代码审计/scripts/ios_sast_scan.py)、[`storage-audit.js`](./frida-audit/storage-audit.js) |
| **密码学算法合规** | `MASVS-CRYPTO-1/2` | 禁用弱算法 (MD5/SHA1/DES/ECB)，支持国密 SM2/SM3/SM4 或 AES-GCM | 敏感个人信息传输与存储加密 | 出口加密合规声明 (`ITSAppUsesNonExemptEncryption`) | [`ios-security.semgrep.yml`](../06-iOS代码审计/rules/ios-security.semgrep.yml)、[`crypto-audit.js`](./frida-audit/crypto-audit.js) |
| **网络通信与证书校验** | `MASVS-NETWORK-1/2` | 全链路 HTTPS (TLS 1.2+)，核心交易接口证书/公钥固定 | 个人敏感信息传输通道加密防窃听 | 强制 ATS（严禁无理由开启 `NSAllowsArbitraryLoads`） | [`ipa_audit.py`](../04-iOS安全工具/scripts/ipa_audit.py)、[`network-audit.js`](./frida-audit/network-audit.js) |
| **隐私清单与权限合规** | `MASVS-STORAGE` / Privacy | 明确告知隐私政策、权限最小化申请 | 同意前零采集、禁止静默读剪切板、支持便捷注销 | 强制 `PrivacyInfo.xcprivacy` + 三方 SDK 签名 + ATT 弹窗 | [`ipa_audit.py`](../04-iOS安全工具/scripts/ipa_audit.py)、[`privacy-compliance-guide.md`](./privacy-compliance-guide.md) |
| **组件与 WebView 隔离** | `MASVS-PLATFORM-1/2` | 防止外部恶意调用与 H5 越权调用原生支付接口 | 防止未授权第三方通过跨端接口窃取用户资料 | 全面禁止已废弃的 `UIWebView`（上架自动拒审） | [`ios-security.semgrep.yml`](../06-iOS代码审计/rules/ios-security.semgrep.yml)、[`webview-url-audit.js`](./frida-audit/webview-url-audit.js) |
| **编译保护与供应链安全** | `MASVS-CODE-1~4` | 开启 PIE/Stack Canary/ARC，消除三方组件高危漏洞 | 第三方 SDK 独立合规评估与清单公示 | Release 包严禁包含 `get-task-allow = true` 调试权限 | [`ipa_audit.py`](../04-iOS安全工具/scripts/ipa_audit.py)、[`macho_inspector.py`](../04-iOS安全工具/scripts/macho_inspector.py) |
| **客户端抗逆向与韧性** | `MASVS-RESILIENCE` | 防重打包、防调试、防越狱、核心代码混淆保护 | 防止客户端被篡改后非法窃取或伪造用户数据 | 禁止动态下发可执行机器码 (Guideline 2.5.2) | [`hardening-evaluation-guide.md`](../08-iOS安全产品/hardening-evaluation-guide.md) |

---

## 二、iOS 移动安全研发全生命周期 (SDL) 四大评审卡点

```
[卡点1: 需求与隐私评审] ──> [卡点2: PR 编码门禁] ──> [卡点3: 提测 IPA 静态体检] ──> [卡点4: 发版前动态合规验收]
 审核新增隐私权限/SDK清单    SwiftLint + Semgrep    ipa_audit.py --fail-on-high    代理抓包同意前零采集检查
 核定敏感数据存储与加密方案  ios_sast_scan (SARIF)  SBOM 依赖扫描 + 签名核验       Frida只读观测 + 报告归档
```

---

## 三、开箱即用的 GitHub Actions iOS DevSecOps 流水线模板

将以下工作流集成到企业 iOS 代码仓库（`.github/workflows/ios-devsecops.yml`），即可在每次 Pull Request 与发版构建时自动触发源码 SAST、Semgrep 与 IPA 静态安全门禁：

```yaml
name: iOS DevSecOps Security Gate

on:
  pull_request:
    branches: [main, release/*]
  workflow_dispatch:

permissions:
  contents: read
  security-events: write

jobs:
  source-sast-scan:
    name: White-box SAST & SBOM Scan
    runs-on: ubuntu-latest
    steps:
      - name: Checkout iOS App Repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - name: Run Zero-Dependency iOS SAST & Export SARIF
        run: |
          python3 scripts/ios_sast_scan.py . \
            --format sarif \
            -o ios-sast.sarif \
            --fail-on-error

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ios-sast.sarif

  ipa-binary-audit:
    name: Release IPA Static Security Audit
    runs-on: macos-latest
    steps:
      - name: Checkout Repository
        uses: actions/checkout@v4

      # (前置步骤：执行 xcodebuild archive & exportArchive 生成 build/App.ipa)

      - name: Audit IPA Security & Privacy Manifest Compliance
        run: |
          python3 scripts/ipa_audit.py build/App.ipa \
            --format html -o ipa-audit-report.html \
            --fail-on-high

      - name: Upload HTML Audit Report Artifact
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: ios-ipa-audit-report
          path: ipa-audit-report.html
```

---

## 四、GitLab CI 快速集成片段 (`.gitlab-ci.yml`)

```yaml
ios_sast_gate:
  stage: test
  image: python:3.11-slim
  script:
    - python3 scripts/ios_sast_scan.py . --format markdown -o sast-report.md --fail-on-error
  artifacts:
    when: always
    paths:
      - sast-report.md

ios_ipa_audit_gate:
  stage: verify
  image: python:3.11-slim
  script:
    - python3 scripts/ipa_audit.py build/Release.ipa --format html -o ipa-audit.html --fail-on-high
  artifacts:
    when: always
    paths:
      - ipa-audit.html
```
