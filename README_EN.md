# iOS Security Testing & Research Knowledge Base (`iOSSecurity`)

> 🌐 [🇨🇳 切换至中文完整主索引 (`README.md`)](./README.md) | [📖 Glossary (109 Terms)](./GLOSSARY.md) | [📜 Changelog](./CHANGELOG.md) | [🛡️ Security Policy](./SECURITY.md)

[![Awesome](https://awesome.re/badge.svg)](https://github.com/iOSSecurity/iOSSecurity)
[![Platform](https://img.shields.io/badge/Platform-iOS%20%7C%20iPadOS%20%7C%20macOS-000000?logo=apple)](https://support.apple.com/guide/security/welcome/web)
[![OWASP](https://img.shields.io/badge/Standard-OWASP%20MASVS%20%26%20MASTG-blue)](https://mas.owasp.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

**`iOSSecurity`** is an open-source, engineering-grade knowledge base and **zero-dependency cross-platform security toolkit** covering modern iOS / Apple Silicon security testing, reverse engineering, static & white-box code auditing, privacy compliance (`PrivacyInfo.xcprivacy`), forensics, and application hardening.

---

## 🚀 Quick Start: Unified Zero-Dependency CLI Suite (`scripts/iossec.py`)

Requires **Python 3 standard library only** (works on macOS, Linux, and Windows — no Xcode, `otool`, or `plutil` required):

```bash
# Discover all 12 built-in security subcommands
python3 scripts/iossec.py --help

# 1. Static OWASP MASVS & Privacy Manifest audit on an .ipa/.app (HTML/MD/JSON + CI gate)
python3 scripts/iossec.py audit Target.ipa --format html -o report.html --fail-on-high

# 2. Two-version release security & supply-chain regression diff
python3 scripts/iossec.py diff v1.ipa v2.ipa --format markdown -o diff.md --fail-on-regression

# 3. Cross-platform Mach-O deep inspector (Fat/Thin, Flags, Segments, W^X anomalies)
python3 scripts/iossec.py macho Payload/App.app/App

# 4. Cross-platform binary/XML .plist & CMS .mobileprovision decoder & keyword search
python3 scripts/iossec.py plist Payload/App.app/Info.plist --search http

# 5. Apple Entitlements deep security risk auditor
python3 scripts/iossec.py entitlements App.entitlements --fail-on-high

# 6. Universal Links (apple-app-site-association / AASA) configuration auditor
python3 scripts/iossec.py aasa apple-app-site-association.json

# 7. Xcode project.pbxproj hardening & Build Phase supply-chain backdoor auditor
python3 scripts/iossec.py xcode /path/to/MyApp.xcodeproj --fail-on-high

# 8. Zero-dependency Swift/ObjC/Plist/Entitlements SAST & SBOM scanner (SARIF 2.1.0)
python3 scripts/iossec.py sast /path/to/ios-project --format sarif -o results.sarif --fail-on-error

# 9. Apple Required Reason API scanner & starter PrivacyInfo.xcprivacy generator (ITMS-91053)
python3 scripts/iossec.py privacy /path/to/ios-project --fail-on-missing

# 10. iOS sysdiagnose forensic triage (Shutdown.log anomalies & high-risk .ips crash clustering)
python3 scripts/iossec.py triage sysdiagnose.tar.gz --format markdown -o triage.md

# 11. Full-text search across all 55+ guides, Glossary, CVEs & Semgrep rules
python3 scripts/iossec.py search "SPTM" --limit 10

# 12. Run complete local CI validation (links, YAML, JS, Python syntax & 65+ unit tests)
make all
```

---

## 📚 Eight Core Knowledge Modules

| # | Module Directory | Highlights |
| :-: | :--- | :--- |
| **01** | [`01-iOS安全资源/`](./01-iOS安全资源/README.md) | Curated books, iOS/macOS skill mind maps, 2020–2026 conference papers (BlackHat/OBTS/USENIX/CCS), Apple OSS source map, interview prep |
| **02** | [`02-iOS安全测试/`](./02-iOS安全测试/README.md) | OWASP MASVS v2 checklist & report template, 9 read-only Frida compliance scripts, `PrivacyInfo.xcprivacy` & App Store review guide, MITM/`rvictl`, Flutter/RN/Hybrid & Deep Link audit, DevSecOps CI matrix |
| **03** | [`03-iOS安全研究/`](./03-iOS安全研究/README.md) | L1–L4 learning roadmap, hardware mitigations (SEP/PAC/PPL/SPTM/TXM/Exclaves/MIE-EMTE), XNU/Mach IPC/XPC (`audit_token_t`), AWDL/Find My wireless security, `libFuzzer` guide |
| **04** | [`04-iOS安全工具/`](./04-iOS安全工具/README.md) | Categorized iOS reverse-engineering tool matrix, LLDB/Mach-O/IPSW CLI cheatsheet, and 6 built-in zero-dependency Python binary/plist/AASA/entitlements tools |
| **05** | [`05-iOS开发基础/`](./05-iOS开发基础/README.md) | Mach-O & `dyld4` Chained Fixups, ARM64/arm64e & PAC assembly cheatsheet, Swift 6 ABI & memory safety, ObjC Runtime & 4 Hook internals, CryptoKit/SEP architecture |
| **06** | [`06-iOS代码审计/`](./06-iOS代码审计/README.md) | 51 Semgrep rules + 11 SwiftLint rules + Git `pre-commit` hook, zero-dependency SAST/SBOM & Required Reason API scanners, secure coding patterns, CodeQL Swift taint modeling |
| **07** | [`07-iOS病毒分析/`](./07-iOS病毒分析/README.md) | 2019–2026 notable Apple CVEs, spyware IR SOP (MVT/iLEAPP), `Manifest.db` SQLite forensics, built-in `sysdiagnose` triage tool, and vulnerable lab defense guides (DVIA-v2/iGoat/OVIA) |
| **08** | [`08-iOS安全产品/`](./08-iOS安全产品/README.md) | Commercial & open-source hardening matrix, LLVM/OLLVM compiler obfuscation guide, low-false-positive RASP architecture, and hardening acceptance checklist |

---

## 🤝 Contributing & License

- See [`CONTRIBUTING.md`](./CONTRIBUTING.md) and [`SECURITY.md`](./SECURITY.md) before opening PRs or reporting issues.
- Released under the [MIT License](./LICENSE). All materials and tools are strictly for authorized security testing, defensive engineering, and educational research.
