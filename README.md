# 《iOS 安全测试与安全研究》知识库 (iOS Security Testing & Research)

![iOSSecurity](https://socialify.git.ci/iOSSecurity/iOSSecurity/image?description=1&font=Inter&forks=1&issues=1&name=1&owner=0&pattern=Floating%20Cogs&pulls=1&stargazers=1&theme=Light)

[![Awesome](https://awesome.re/badge.svg)](https://github.com/iOSSecurity/iOSSecurity)
[![Platform](https://img.shields.io/badge/Platform-iOS%20%7C%20iPadOS%20%7C%20macOS-000000?logo=apple)](https://support.apple.com/zh-cn/guide/security/welcome/web)
[![OWASP](https://img.shields.io/badge/Standard-OWASP%20MASVS%20%26%20MASTG-blue)](https://mas.owasp.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![English](https://img.shields.io/badge/README-English-informational)](./README_EN.md)
[![Author](https://img.shields.io/badge/Author-0e0w-orange)](https://github.com/0e0w)

本项目致力于系统整理和沉淀 **iOS 安全测试、逆向工程、底层安全机制、漏洞研究、代码审计与安全加固** 领域的优秀开源项目、权威书籍、工具链与实战方法论。打破 iOS 的安全壁垒，直至封神！向伟大的乔布斯致敬！作者：[0e0w](https://github.com/0e0w)

> 📅 项目创建于 2021 年 7 月 17 日，已全面重构升级，覆盖现代 iOS 15 ~ 最新 Apple Silicon 安全架构（Rootless 越狱、TrollStore、PAC / PPL / SPTM & TXM / Exclaves / **MIE 硬件内存完整性强制**、`PrivacyInfo.xcprivacy` 隐私清单、OWASP MASVS v2 规范及全套自动化审计工具链）。

---

## 🧭 知识库专题导航 (Directory & Modules)

本项目采用 **“总览索引 + 八大专题深度手册”** 架构，你既可以在本页快速检索全部资源，也可以点击进入各子目录阅读对应的深度技术指南：

| 模块编号 | 专题名称 | 本页快速锚点 | 专题深度手册 (Sub-README) | 核心内容概览 |
| :---: | :--- | :--- | :--- | :--- |
| **01** | **iOS 安全资源** | [跳转到 #01](#01-ios安全资源) | [📖 进入 `01-iOS安全资源/README.md`](./01-iOS安全资源/README.md) | 经典书籍、技能图谱、顶会演讲、国家/行业标准、安全社区与 Awesome 合集 |
| **02** | **iOS 安全测试** | [跳转到 #02](#02-ios安全测试) | [📖 进入 `02-iOS安全测试/README.md`](./02-iOS安全测试/README.md) | OWASP MASVS 七大域完整测试清单 (Checklist)、常用检测命令与企业测试规范 |
| **03** | **iOS 安全研究** | [跳转到 #03](#03-ios安全研究) | [📖 进入 `03-iOS安全研究/README.md`](./03-iOS安全研究/README.md) | iOS 纵深安全架构 (SEP/PAC/PPL/SPTM)、历代越狱与 TrollStore 研究、代码混淆与逆向 |
| **04** | **iOS 安全工具** | [跳转到 #04](#04-ios安全工具) | [📖 进入 `04-iOS安全工具/README.md`](./04-iOS安全工具/README.md) | 动态插桩、IPA 下载脱壳、静态分析/固件提取、网络抓包、重签名与 Fuzzing 工具全景 |
| **05** | **iOS 开发基础** | [跳转到 #05](#05-ios开发基础) | [📖 进入 `05-iOS开发基础/README.md`](./05-iOS开发基础/README.md) | ObjC/Swift Runtime 底层、Mach-O 格式与 `dyld` 加载、ARM64 寄存器约定、四大 Hook 原理 |
| **06** | **iOS 代码审计** | [跳转到 #06](#06-ios代码审计) | [📖 进入 `06-iOS代码审计/README.md`](./06-iOS代码审计/README.md) | 白盒审计高危 Sink 点速查、典型脆弱代码与安全修复对比、SAST 自动化扫描工具 |
| **07** | **iOS 病毒分析与靶场** | [跳转到 #07](#07-ios病毒分析) | [📖 进入 `07-iOS病毒分析/README.md`](./07-iOS病毒分析/README.md) | 飞马 (Pegasus) / 三角测量 / XcodeGhost 样本剖析、MVT 取证工具、DVIA-v2 等漏洞靶场 |
| **08** | **iOS 安全产品** | [跳转到 #08](#08-ios安全产品) | [📖 进入 `08-iOS安全产品/README.md`](./08-iOS安全产品/README.md) | iOS 编译期混淆 (OLLVM/VMP)、运行时自保护 (RASP)、白盒加密技术及国内外主流安全厂商 |
| **09** | **iOS 安全老师与学者** | [跳转到 #09](#09-ios安全老师) | — | 致敬国内外优秀的 iOS 安全研究者、布道者与研究团队 |

### 🛠️ 仓库内置实战工具、审计规则与专题指南 (Built-in Practical Toolkit & Deep-Dive Guides)

本仓库不仅提供体系化资源导航，还内置了**开箱即用的跨平台统一 CLI 套件（[`scripts/iossec.py`](./scripts/README.md) 汇聚 12 大子命令 + [`Makefile`](./Makefile)）、51 条 Semgrep + 11 条 SwiftLint 安全规则 + Git `pre-commit` 本地拦截钩子、9 个覆盖 OWASP MASVS 全域的 Frida 只读观测脚本、32 篇深度技术指南、109 词条术语表、[`README_EN.md`](./README_EN.md)、[`SECURITY.md`](./SECURITY.md) 与 [`CHANGELOG.md`](./CHANGELOG.md)**：

| 实战资产 / 专题指南 | 路径 | 核心用途 |
| :--- | :--- | :--- |
| **统一命令行入口 (`iossec.py`) & 套件手册** | [🚀 `scripts/README.md`](./scripts/README.md) / [⚙️ `Makefile`](./Makefile) | 单入口调度 `audit`/`diff`/`macho`/`plist`/`entitlements`/`aasa`/`xcode`/`sast`/`privacy`/`triage`/`verify`/`search` 十二大零依赖命令，`make all` 一键全检 |
| **IPA / 对比 / Mach-O / Plist / 权限 / AASA / Xcode** | [🛠️ `04-iOS安全工具/scripts/`](./04-iOS安全工具/scripts/README.md) | 零依赖 Python 跨平台七件套：覆盖 IPA 体检、双版本回归、Mach-O、Plist、Entitlements、AASA 与 `project.pbxproj` 供应链脚本审计 |
| **零依赖 SAST / SBOM 与 Required Reason API 审计** | [⚙️ `06-iOS代码审计/scripts/`](./06-iOS代码审计/scripts/README.md) | 无需 Semgrep 的纯 Python 双工具：`ios_sast_scan.py`（Swift/ObjC/Plist/Entitlements + SBOM + **SARIF 2.1.0**）与 `privacy_api_audit.py`（防 `ITMS-91053` 隐私 API 核验与清单生成） |
| **Semgrep (51 条) + SwiftLint 安全规则集** | [🔍 `06-iOS代码审计/rules/`](./06-iOS代码审计/rules/README.md) | 51 条对齐 OWASP MASVS v2 的 Semgrep 规则 + 11 条 SwiftLint Xcode 安全自定义规则，配套 Swift/ObjC/Plist/Entitlements 正反例测试夹具 |
| **Frida 运行时合规观测脚本集 (9 个域全覆盖)** | [📡 `02-iOS安全测试/frida-audit/`](./02-iOS安全测试/frida-audit/README.md) | 只读观测型运行时审计脚本：全覆盖密码学、存储/Keychain、剪切板/日志、Cookie/URLCache、生物识别、明文 HTTP/TLS、`WKWebView`、Universal Links 与镜像/类盘点 |
| **iOS 安全评估报告与 Checklist 模板** | [📋 `02-iOS安全测试/checklist-template.md`](./02-iOS安全测试/checklist-template.md) | 可直接复用的企业级 OWASP MASVS v2 渗透测试与合规验收报告模板（25 项检查清单 + 漏洞标准模板） |
| **iOS 隐私合规与 `PrivacyInfo.xcprivacy` 指南** | [🔒 `02-iOS安全测试/privacy-compliance-guide.md`](./02-iOS安全测试/privacy-compliance-guide.md) | Apple 隐私清单、5 类 Required Reason API、ATT 与国内监管动态合规检查表 |
| **App Store 安全与隐私上架审核防拒审指南** | [🏪 `02-iOS安全测试/app-store-security-review-guide.md`](./02-iOS安全测试/app-store-security-review-guide.md) | `ITMS-91053`、`UIWebView`、Guideline 2.5.1/2.5.2、出口加密声明与提审前自动化四连预检 |
| **现代 iOS 网络抓包与 `rvictl` 流量分析指南** | [🌐 `02-iOS安全测试/network-mitm-setup-guide.md`](./02-iOS安全测试/network-mitm-setup-guide.md) | iOS 15+ 证书信任链、HTTP/3 (QUIC) 与非代理流量 `rvictl` + Wireshark 捕获排障手册 |
| **iOS 安全测试与逆向研究环境搭建指南** | [🖥️ `02-iOS安全测试/pentest-env-setup-guide.md`](./02-iOS安全测试/pentest-env-setup-guide.md) | macOS 工作站装机清单、非越狱合规评估与授权越狱 (Dopamine/palera1n) USB 通道双轨配置 |
| **跨平台框架 iOS 安全审计指南 (Flutter/RN/Hybrid)** | [🧩 `02-iOS安全测试/cross-platform-ios-security.md`](./02-iOS安全测试/cross-platform-ios-security.md) | Flutter AOT/BoringSSL、React Native Hermes、`AsyncStorage`、离线 H5 Zip Slip 与 KMP 安全审计 |
| **深度链接与 App Extensions 攻击面审计指南** | [🔗 `02-iOS安全测试/deeplink-and-ipc-audit-guide.md`](./02-iOS安全测试/deeplink-and-ipc-audit-guide.md) | URL Scheme 劫持、Universal Links (AASA) 配置审计、App Groups 共享容器与第三方键盘防护 |
| **企业级 iOS DevSecOps 与四维合规矩阵** | [🏗️ `02-iOS安全测试/devsecops-and-compliance-matrix.md`](./02-iOS安全测试/devsecops-and-compliance-matrix.md) | OWASP MASVS v2 ↔ JR/T 0092 ↔ GB/T 35273 ↔ App Store 映射表及 GitHub/GitLab CI 安全门禁模板 |
| **iOS 安全工程师学习路线图 (L1 → L4)** | [🗺️ `03-iOS安全研究/learning-roadmap.md`](./03-iOS安全研究/learning-roadmap.md) | 串联八大模块的四阶段成长路线图（应用测试 → 动静逆向 → 审计加固 → 内核/硬件研究）与里程碑 |
| **Apple 安全缓解机制演进全景 (PAC/SPTM/MIE)** | [🛡️ `03-iOS安全研究/security-mitigations-deep-dive.md`](./03-iOS安全研究/security-mitigations-deep-dive.md) | 深度解析 BootROM、SEP、`kalloc_type`/`xzone malloc`、PAC、PPL → SPTM/TXM、Exclaves 与同步 EMTE/MIE 架构 |
| **XNU 内核、Mach IPC 与 XPC 服务安全审计** | [🔩 `03-iOS安全研究/xnu-and-ipc-internals.md`](./03-iOS安全研究/xnu-and-ipc-internals.md) | XNU 三层架构、Mach Port 权限模型、XPC `audit_token_t` 鉴权与 Seatbelt 沙盒/I/O Kit 审计要点 |
| **Apple 无线协议与近场通信安全研究指南** | [📡 `03-iOS安全研究/wireless-and-proximity-security.md`](./03-iOS安全研究/wireless-and-proximity-security.md) | AWDL / AirDrop / Continuity BLE / Find My 滚动公钥密码模型 / UWB 测距安全与 SEEMOO 工具链 |
| **iOS / Darwin 覆盖率引导 Fuzzing 实践指南** | [🧪 `03-iOS安全研究/fuzzing-ios-guide.md`](./03-iOS安全研究/fuzzing-ios-guide.md) | `libFuzzer` + ASan/UBSan Harness 构造、macOS 同源框架 Fuzzing、真机 Stalker 与崩溃分诊规范 |
| **LLDB / Mach-O / IPSW 高频命令行速查** | [⌨️ `04-iOS安全工具/lldb-and-cli-cheatsheet.md`](./04-iOS安全工具/lldb-and-cli-cheatsheet.md) | `otool`/`nm`/`codesign`/`ipsw`/`lldb`/`idevicesyslog`/`rvictl` 实战高频命令组合 |
| **Mach-O 二进制格式与 `dyld4` 深度解析** | [🧬 `05-iOS开发基础/macho-and-dyld4-internals.md`](./05-iOS开发基础/macho-and-dyld4-internals.md) | Fat/Thin Mach-O 布局、`LC_DYLD_CHAINED_FIXUPS` 与进程启动加载时序图解 |
| **ARM64 / arm64e 与 PAC 逆向汇编速查** | [⚡ `05-iOS开发基础/arm64-and-pac-cheatsheet.md`](./05-iOS开发基础/arm64-and-pac-cheatsheet.md) | ARM64 寄存器约定、高频逆向指令、ObjC/Swift 汇编特征与 `arm64e` PAC 签名/验签指令全解 |
| **Swift ABI、元数据与 Swift 6 内存安全** | [🦅 `05-iOS开发基础/swift-abi-and-memory-safety.md`](./05-iOS开发基础/swift-abi-and-memory-safety.md) | Swift Name Mangling 速读、`__swift5_*` 反射元数据、`Unsafe*` 审计雷区与 Swift 6 并发安全 |
| **iOS 密码学底层架构与 Secure Enclave (SEP)** | [🔐 `05-iOS开发基础/ios-cryptography-internals.md`](./05-iOS开发基础/ios-cryptography-internals.md) | `CryptoKit` / `Security.framework` / `CommonCrypto` 分层、Data Protection 四级密钥派生与 SEP 硬件签名 |
| **ObjC Runtime 内存布局与四大 Hook 底层剖析** | [🔩 `05-iOS开发基础/objc-runtime-and-hook-internals.md`](./05-iOS开发基础/objc-runtime-and-hook-internals.md) | `isa`/`class_rw_t`/`objc_msgSend` 汇编快路径、`fishhook` 符号表寻址链与蓝队 `dladdr`/哈希防 Hook 检测 |
| **Swift / ObjC 安全编码最佳实践速查** | [✅ `06-iOS代码审计/secure-coding-patterns.md`](./06-iOS代码审计/secure-coding-patterns.md) | `CryptoKit`、Keychain、文件加密、`NSPinnedDomains`、`WKWebView` 与 `os.Logger` 脱敏代码范式 |
| **CodeQL 语义污点分析与三层白盒体系** | [🔬 `06-iOS代码审计/codeql-and-custom-rules-guide.md`](./06-iOS代码审计/codeql-and-custom-rules-guide.md) | 零依赖快检 + Semgrep + CodeQL (Swift/ObjC) Source→Sink 建模与自定义规则最佳实践 |
| **iOS 构建期与软件供应链安全指南** | [📦 `06-iOS代码审计/xcode-supply-chain-security.md`](./06-iOS代码审计/xcode-supply-chain-security.md) | Xcode Build Phase 脚本投毒防护、脚本沙盒、CocoaPods/SwiftPM 锁定与 XCFramework 签名验真 |
| **2020–2026 顶会演讲与学术论文索引** | [🎤 `01-iOS安全资源/conferences-and-papers.md`](./01-iOS安全资源/conferences-and-papers.md) | BlackHat / DEF CON / OBTS / USENIX Security / ACM CCS / Apple SEAR Blog / Project Zero 前沿研究精选 |
| **Apple 开源核心源码导读地图与顶流博客** | [🧭 `01-iOS安全资源/apple-oss-and-blogs-map.md`](./01-iOS安全资源/apple-oss-and-blogs-map.md) | `xnu`/`dyld`/`objc4`/`Security`/`libmalloc`/`WebKit`/`swift` 核心源码子目录导航与顶流安全博客 |
| **iOS 安全工程师面试高频题库与认证路径** | [💼 `01-iOS安全资源/interview-and-certification-guide.md`](./01-iOS安全资源/interview-and-certification-guide.md) | 28 道大厂高频深度面试题精解（应用/Mach-O/ARM64/PAC/加固/XNU/取证）与 OSMR/GMOB 认证路径 |
| **Apple / iOS 经典重大 CVE 漏洞案例库** | [🧨 `07-iOS病毒分析/notable-cves.md`](./07-iOS病毒分析/notable-cves.md) | 系统复盘 2019–2026 代表性高危 CVE（`checkm8`、`FORCEDENTRY`、CoreTrust、三角测量及 2024–2026 在野洞） |
| **iOS 恶意软件取证与应急响应实战 SOP** | [🔬 `07-iOS病毒分析/forensics-and-incident-response.md`](./07-iOS病毒分析/forensics-and-incident-response.md) | 加密备份、`sysdiagnose`、`MVT` IOC 扫描与 `iLEAPP` 关键数据库 (`Shutdown.log`/`DataUsage.sqlite`) 排查手册 |
| **iOS 本地备份 (`Manifest.db`) 与 SQLite 取证** | [🗄️ `07-iOS病毒分析/ios-backup-forensics-guide.md`](./07-iOS病毒分析/ios-backup-forensics-guide.md) | `Manifest.db` 哈希映射原理及 `DataUsage.sqlite`/`TCC.db`/`History.db`/`sms.db` 实战取证 SQL 速查 |
| **`sysdiagnose` 零依赖应急取证初筛工具** | [🚑 `07-iOS病毒分析/scripts/`](./07-iOS病毒分析/scripts/README.md) | 直接解析 `.tar.gz` / 目录中的 `Shutdown.log` 可疑路径与 `.ips` 高敏解析器崩溃聚类 |
| **开源靶场防御剖析与安全修复对照手册** | [🎯 `07-iOS病毒分析/vulnerable-labs-defense-guide.md`](./07-iOS病毒分析/vulnerable-labs-defense-guide.md) | 面向 DVIA-v2 / iGoat-Swift / OVIA 的 OWASP 七大域漏洞成因与生产级 Swift 修复方案对照 |
| **企业级 iOS 加固选型与验收指南** | [📊 `08-iOS安全产品/hardening-evaluation-guide.md`](./08-iOS安全产品/hardening-evaluation-guide.md) | L1–L3 分级加固策略、包体积/性能红线与上线前 6 项验收测试清单 |
| **LLVM / OLLVM 编译器混淆原理与实践** | [🌀 `08-iOS安全产品/ollvm-and-llvm-pass-guide.md`](./08-iOS安全产品/ollvm-and-llvm-pass-guide.md) | Clang→IR→ARM64 编译管线、FLA/BCF/SUB/SOBF/IBR 五大 Pass 原理与 Xcode 定向注解混淆实践 |
| **iOS 客户端 RASP 架构设计与低误报实践** | [🛡️ `08-iOS安全产品/rasp-architecture-design.md`](./08-iOS安全产品/rasp-architecture-design.md) | 多维异步信号采集、端云风控分级联动及 App Store/TestFlight 零误杀避坑指南 |
| **iOS 安全中英文核心术语表 (100+ 词条)** | [📖 `GLOSSARY.md`](./GLOSSARY.md) | 覆盖 AMFI、audit_token_t、Chained Fixups、EMTE、Exclaves、MIE、PAC、PQ3、SPTM、TCC、TXM、XNU、XPC 等 |
| **仓库质量、统计与外链自动巡检工具** | [🛡️ `scripts/verify_repo.py`](./scripts/verify_repo.py) | 配合 GitHub Actions CI 自动校验全部本地断链、外链存活、YAML/JS/Python 语法并输出 `--stats` 统计仪表盘 |

### 📦 仓库内置离线资源直达
- 🧠 **[iOS 软件安全工程师技能表 (高清脑图 `./01-iOS安全资源/ios.png`)](./01-iOS安全资源/ios.png)**
- 🧠 **[macOS 软件安全工程师技能表 (高清脑图 `./01-iOS安全资源/macos.png`)](./01-iOS安全资源/macos.png)**
- 📘 **[《iOS安全与防护》离线版 PDF (`./01-iOS安全资源/iOS安全与防护/ios_security_protect.pdf`)](./01-iOS安全资源/iOS安全与防护/ios_security_protect.pdf)**（附 [源码包](./01-iOS安全资源/iOS安全与防护/ios_security_protect-master.zip)）
- 📗 **[《OWASP 移动应用测试指南 v1.5》中文离线版 PDF (`./02-iOS安全测试/OWASP移动应用测试指南v1.5.pdf`)](./02-iOS安全测试/OWASP移动应用测试指南v1.5.pdf)**

---

## 01-iOS安全资源

> 💡 **详细分类表格与技能树大图请查阅：[01-iOS安全资源专题手册](./01-iOS安全资源/README.md)**

### 一、iOS / macOS 安全经典书籍

#### 1. 中文书籍与实战教程
- [《iOS安全测试与安全研究》](https://github.com/iOSSecurity/iOSSecurity) @0e0w — 本开源知识库项目
- [《iOS应用安全攻防实战》](https://item.jd.com/10066263849333.html) @肖梓航 译 — 涵盖 iOS 渗透测试、逆向工程与攻防实战
- [《iOS应用逆向工程（第2版）》](https://item.jd.com/11670145.html) @沙梓社、吴航 — 国内 iOS 逆向工程与越狱 Tweak 开发启蒙经典
- [《最强iOS和macOS安全宝典》](https://item.jd.com/13377234.html) @蒸米 译 (Jonathan Levin 著) — *OS Internals 卷三：安全与内核机制深度解析
- [《iOS应用逆向与安全之道》](https://item.jd.com/12800426.html) @罗巍 (AloneMonkey) — MonkeyDev 作者撰写，系统讲解静态、动态分析与防护
- [《iOS黑客攻防秘籍》](https://item.jd.com/12951963.html) @陈德 — iOS 攻防基础与实战
- [《九阴真经：iOS黑客攻防秘籍》](https://item.jd.com/53254858319.html) @陈德 — 进阶攻防与调试技巧
- [《iOS应用安全攻防》](https://item.jd.com/11032986.html) @Jonathan Zdziarski 著 — 早期经典 iOS 应用层攻防著作
- [《iOS应用安全权威指南》](https://item.jd.com/11380080230.html) @程伟 译 (David Thiel 著) — *iOS Application Security* 中文译本
- [《黑客攻防技术宝典：iOS实战篇》](https://book.douban.com/subject/24532824/) @Charlie Miller 等著 — *iOS Hacker's Handbook* 中文版，底层漏洞利用经典
- [《iOS冰与火之歌》系列](https://github.com/zhengmin1989/MyArticles) @蒸米 — 涵盖 ROP 构造、内核漏洞利用、App 加固与脱壳的系列经典长文
- [《iOS安全与防护》](https://github.com/crifan/ios_security_protect) @crifan（[📄 仓库本地 PDF](./01-iOS安全资源/iOS安全与防护/ios_security_protect.pdf)） — 详解越狱检测、反调试、混淆加固与防护策略
- [《iOS测试指南》](https://item.jd.com/10049639956837.html) @芈峮 — iOS 自动化测试、专项测试与质量保障
- [《大话移动APP测试：Android与iOS应用测试指南》](https://item.jd.com/10037168212599.html) @陈晔 — 移动客户端测试实践指南
- [《安全技术大系：iOS取证分析》](https://book.douban.com/subject/25828749/) @Andrew Hoog 等著 — iOS 文件系统、备份恢复与电子取证
- [《iOS取证实战：调查、分析与移动安全》](https://book.douban.com/subject/26897151/) @解道 — iOS 数字取证与分析流程

#### 2. 英文原版与底层核心巨著
- [*Apple Platform Security* (Apple 平台安全保护官方白皮书)](https://support.apple.com/zh-cn/guide/security/welcome/web) — Apple 官方持续更新的硬件安全、SEP、加密、系统安全与沙盒权威文档
- [*Mac OS X and iOS Internals: To the Apple’s Core*](http://newosxbook.com/) @Jonathan Levin — XNU 内核、Mach-O、dyld 与安全子系统三卷本巨著
- [*Hacking and Securing iOS Applications*](https://www.oreilly.com/library/view/hacking-and-securing/9781449325275/) @Jonathan Zdziarski
- [*OS X and iOS Kernel Programming*](https://link.springer.com/book/10.1007/978-1-4302-3537-8) @Ole Henry Halvorsen, Douglas Clarke — I/O Kit 与内核编程经典
- [*OS X ABI Mach-O File Format Reference*](https://github.com/aidansteele/osx-abi-macho-file-format-reference) — Apple 官方 Mach-O 二进制格式规范文档归档
- [*The Mac Hacker’s Handbook*](https://www.wiley.com/en-us/The+Mac+Hacker%27s+Handbook-p-9780470395363) @Charlie Miller, Dino Dai Zovi
- [*Mac OS X Internals: A Systems Approach*](https://www.informit.com/store/mac-os-x-internals-a-systems-approach-9780321278548) @Amit Singh

### 二、iOS 安全视频课程与在线实验室
- [OpenSecurityTraining2 - Architecture 4031: iOS Internals](https://ost2.fyi/) — 深入讲解 XNU、Mach 消息机制与 iOS 系统底层的免费公开课
- [MobileHackingLab - Free iOS Security Course](https://www.mobilehackinglab.com/) — 免费的 iOS 渗透测试、Frida 实战与靶场实验课
- [iOS 逆向安全视频课程索引](https://www.uuid2.com/22640.html) — 中文 iOS 逆向视频资源参考

### 三、iOS 培训演讲与顶会论文 (Conferences & Papers)
- [MTJailed/iOS-Security-Papers](https://github.com/MTJailed/iOS-Security-Papers) — 历年 BlackHat、DEF CON、POC、MOSEC 关于 iOS 越狱、内核漏洞与沙盒逃逸的演讲 PPT 与论文合集
- [Siguza/ios-resources](https://github.com/Siguza/ios-resources) — 顶级 iOS 内核研究员 Siguza 整理的历代 iOS 漏洞 Write-up、演讲幻灯片与源码索引
- [Objective by the Sea (OBTS)](https://objectivebythesea.org/) — Patrick Wardle 创办的全球顶尖 Apple (macOS/iOS) 专属安全会议（历届视频与演讲稿全开源）
- [Google Project Zero - iOS Research](https://googleprojectzero.blogspot.com/search/label/iOS) — 零点击 iMessage、WebKit、XNU 内核漏洞利用深度研究报告

### 四、iOS 学术文献与底层技术档案
- [Apple Open Source Releases (opensource.apple.com)](https://opensource.apple.com/releases/) & [apple-oss-distributions](https://github.com/apple-oss-distributions) — XNU 内核、`objc4`、`dyld`、`Security` 官方开源代码
- [The Apple Wiki (原 The iPhone Wiki)](https://theapplewiki.com/) — 记录历代 iOS 固件、Bootchain、越狱漏洞及硬件安全机制的百科全书

### 五、iOS 国家标准与行业合规规范
- **[OWASP MASVS v2.0](https://mas.owasp.org/MASVS/) & [OWASP MASTG](https://mas.owasp.org/MASTG/)** — 国际公认的移动应用安全验证标准与测试指南
- **GB/T 35273-2020** — 《信息安全技术 个人信息安全规范》（规范 iOS 隐私权限申请与个人信息采集）
- **GB/T 34975-2017** — 《信息安全技术 移动智能终端应用软件安全技术要求和测试评价方法》
- **JR/T 0092-2019** — 《移动金融客户端应用软件安全管理规范》（央行金融类 iOS App 安全检测与备案标准）
- **YD/T 2407-2021** — 《移动智能终端安全能力技术要求》（工信部 App 合规检测参考标准）

### 六、iOS 安全论坛与技术专栏
- [看雪安全论坛 - iOS 安全版块](https://bbs.pediy.com/forum-166.htm) — 国内最活跃的 iOS 逆向、脱壳、混淆与内核漏洞交流社区
- [iOSRE (iOS Reverse Engineering)](https://iosre.com) — 沙梓社创办的 iOS 逆向工程中文社区
- [飘云阁安全论坛](https://www.chinapyg.com) — 资深软件逆向与移动安全技术论坛
- [念茜的博客](http://nianxi.net) — 早期国内 iOS 安全攻防经典博客（CSDN 专栏见下方安全老师板块）
- [跳跳糖 (tttang) - iOS 安全分类](https://tttang.com/sort/ios)（推荐阅读：[《iOS 逆向与安全综述》](https://tttang.com/archive/1381)）
- [Objective-See Blog](https://objective-see.org/) — Apple 平台恶意软件分析与安全机制深度博客

### 七、iOS 安全开源知识库与资源合集

#### 1. Awesome 综合导航列表
- [ashishb/osx-and-ios-security-awesome](https://github.com/ashishb/osx-and-ios-security-awesome) — 维护最悠久的 macOS 与 iOS 安全资源大全
- [satan1a/awesome-ios-security-cn](https://github.com/satan1a/awesome-ios-security-cn) — 中文 iOS 安全资源汇总
- [0xdad0/awesome-iOS-security-tools](https://github.com/0xdad0/awesome-iOS-security-tools) — iOS 逆向与渗透测试工具分类列表
- [Swordfish-Security/awesome-ios-security](https://github.com/Swordfish-Security/awesome-ios-security) — iOS 安全书籍、演讲、工具精选
- [Cy-clon3/awesome-ios-security](https://github.com/Cy-clon3/awesome-ios-security) — iOS 攻防研究资源整理
- [vaib25vicky/awesome-mobile-security](https://github.com/vaib25vicky/awesome-mobile-security) — 跨平台（Android & iOS）移动安全学习路径
- [kai5263499/osx-security-awesome](https://github.com/kai5263499/osx-security-awesome) — macOS / OS X 平台安全防护与审计资源
- [qimiKond/OSX_iOS_HackResourceList](https://github.com/qimiKond/OSX_iOS_HackResourceList) — macOS 与 iOS 黑客攻防资源清单

#### 2. 逆向学习笔记与技术专题
- [AloneMonkey/iOSREBook](https://github.com/AloneMonkey/iOSREBook) — 《iOS应用逆向与安全之道》配套开源书籍笔记
- [silence0201/iOS-Reverse](https://github.com/silence0201/iOS-Reverse) & [silence0201/iOS-Category](https://github.com/silence0201/iOS-Category) — 系统化的 iOS 逆向工程与专题学习笔记
- [RickeyBoy/Rickey-iOS-Notes](https://github.com/RickeyBoy/Rickey-iOS-Notes) — iOS 底层原理、Runtime 与逆向分析笔记
- [wrlu/SecMobile](https://github.com/wrlu/SecMobile) — 移动安全研究笔记（含 iOS 与 Android 逆向分析）
- [sqlsec/MobileSecurity](https://github.com/sqlsec/MobileSecurity) — 国光整理的移动安全学习笔记与环境搭建教程
- [r0ysue/OSG-TranslationTeam](https://github.com/r0ysue/OSG-TranslationTeam) — 肉丝团队对海外优秀移动安全文章的中文翻译合集
- [pandazheng/Mac-IOS-Security](https://github.com/pandazheng/Mac-IOS-Security) & [pandazheng/Mac-IOS-SecurityCodes](https://github.com/pandazheng/Mac-IOS-SecurityCodes) — iOS 逆向学习代码与实验记录
- [wufawei/iossecurity](https://github.com/wufawei/iossecurity) / [krystal1110/iOS-Security](https://github.com/krystal1110/iOS-Security) / [paulveillard/cybersecurity-macOS-iOS-security](https://github.com/paulveillard/cybersecurity-macOS-iOS-security) / [claud42/wiki.secmobi.com](https://github.com/claud42/wiki.secmobi.com) — 社区开源 iOS 安全笔记与代码片段

#### 3. 客户端安全防护 SDK 与攻防对抗代码
- [securing/IOSSecuritySuite](https://github.com/securing/IOSSecuritySuite) — **强烈推荐**：工业级开源 Swift 客户端安全防护库（越狱检测、反调试、反 Frida/Hook、模拟器检测、完整性校验）
- [SmileZXLee/ZXHookDetection](https://github.com/SmileZXLee/ZXHookDetection) — Objective-C 方法 Hook 检测工具（识别 fishhook / Substrate / Swizzling）
- [tianjifou/iOS-security-attack-and-prevent](https://github.com/tianjifou/iOS-security-attack-and-prevent) — iOS 常见攻击手法（注入、重打包、抓包）与客户端防御 Demo
- [shizhilya/GuardApp](https://github.com/shizhilya/GuardApp) — iOS App 反调试 (`ptrace`/`sysctl`) 与越狱检测防护示例
- [kingly09/KYSecurityDefense](https://github.com/kingly09/KYSecurityDefense) — iOS 客户端安全防御组件
- [cyhe/iOSSecurity-Attack](https://github.com/cyhe/iOSSecurity-Attack) — iOS 客户端攻击与防护测试示例
- [luoxuhai/Alock](https://github.com/luoxuhai/Alock) — iOS 应用本地生物识别与密码安全锁组件
- [project-imas](https://github.com/project-imas)（[官网](https://project-imas.github.io)） — MITRE 发起的 iOS 移动应用安全研究项目（含加密 CoreData、安全认证等）
- [iSECPartners](https://github.com/iSECPartners) — NCC Group 旗下团队开源的移动安全工具集（含 `Introspy-iOS`、`ios-ssl-kill-switch`）
- [aquynh/iVM](https://github.com/aquynh/iVM) / [XLsn0w/Cydiapps](https://github.com/XLsn0w/Cydiapps) / [dreamchen/EUExMISP](https://github.com/dreamchen/EUExMISP) — 虚拟化与越狱生态相关归档参考

---

## 02-iOS安全测试

> 💡 **完整 23 项渗透测试 Checklist 与检测命令速查请查阅：[02-iOS安全测试专题手册](./02-iOS安全测试/README.md)**

### 一、测试项目汇总（基于 OWASP MASVS 七大安全域）

1. **数据存储与隐私安全 (`MASVS-STORAGE`)**：沙盒明文存储 (`NSUserDefaults`/Plist)、SQLite/Realm 数据库加密、Keychain 权限 (`kSecAttrAccessible`)、`NSFileProtectionKey` 数据保护等级、`Cache.db` 网络缓存、后台切换截屏快照 (`Snapshots`)、键盘缓存与全局剪切板泄露、系统控制台日志泄露。
2. **密码学与密钥管理 (`MASVS-CRYPTO`)**：硬编码密钥/IV/私钥、脆弱算法（MD5/SHA1/DES/3DES/RC4）、AES-ECB 模式、不安全随机数 (`rand()`)。
3. **身份认证与会话管理 (`MASVS-AUTH`)**：LocalAuthentication (TouchID/FaceID) 布尔回调绕过、本地手势锁绕过、生物识别未绑定 Keychain (`SecAccessControl`)。
4. **网络通信安全 (`MASVS-NETWORK`)**：ATS 配置不当 (`NSAllowsArbitraryLoads`)、空实现证书校验 (`didReceiveChallenge:`)、SSL Pinning 缺失或绕过。
5. **平台交互与组件安全 (`MASVS-PLATFORM`)**：URL Scheme / Universal Links 劫持与未授权路由跳转、`WKWebView` JSBridge 未校验域名白名单、`allowFileAccessFromFileURLs` 跨域文件读取、App Groups 共享容器权限。
6. **代码质量与编译保护 (`MASVS-CODE`)**：PIE (ASLR)、Stack Canary (`___stack_chk_guard`)、ARC 缺失，格式化字符串漏洞 (`NSLog`)，过时第三方 SDK 漏洞。
7. **抗逆向与客户端韧性 (`MASVS-RESILIENCE`)**：Rootful/Rootless 越狱检测与绕过、多点内联 `SVC #0x80` 反调试 (`ptrace`/`sysctl`)、Frida 端口与线程特征检测、重签名校验 (`TeamID`) 与 `__TEXT` 代码段内存 CRC 校验、符号表剥离与代码混淆。

### 二、权威机构与企业测试文档
- **[OWASP MASTG (Mobile Application Security Testing Guide)](https://github.com/OWASP/mastg)**（[📗 仓库内置 v1.5 中文离线版 PDF](./02-iOS安全测试/OWASP移动应用测试指南v1.5.pdf)）
- **绿盟科技《iOS安全测试指南》**
- **奇安信《iOS安全测试指南》**
- **知道创宇《iOS安全测试指南》**
- **平安科技《iOS应用漏洞Wiki》**

### 三、开源测试手册与渗透测试速查表 (Cheatsheets)
- [tanprathan/MobileApp-Pentest-Cheatsheet](https://github.com/tanprathan/MobileApp-Pentest-Cheatsheet) — 极其实用的 Android & iOS 渗透测试命令与漏洞点速查表
- [0xmachos/iOS-Security-Guides](https://github.com/0xmachos/iOS-Security-Guides) — 系统化的 iOS 渗透测试环境搭建与测试步骤指南
- [psychsecurity/iOS-Pentesting](https://github.com/psychsecurity/iOS-Pentesting) — iOS 渗透测试检查清单与工具使用笔记
- [Snifer/Pentesting-Mobile](https://github.com/Snifer/Pentesting-Mobile) — 移动应用渗透测试思维导图与实战技巧
- [allyomalley/pentest_scripts](https://github.com/allyomalley/pentest_scripts) — 针对 iOS/Android 移动安全测试的自动化辅助脚本集
- [xebia/mobilehacktools](https://github.com/xebia/mobilehacktools) — 移动应用安全测试工具箱汇总
- [geeksniper/mobile-app-penetration-testing](https://github.com/geeksniper/mobile-app-penetration-testing) — 移动应用渗透测试学习指南
- [vadim-a-yegorov/iOS-Internals-and-Security-Testing](https://github.com/vadim-a-yegorov/iOS-Internals-and-Security-Testing) — 结合 iOS 底层机制的安全测试研究指南
- [FreeBuf: iOS APP渗透测试漏洞汇总——工具环境和漏洞列表](https://www.freebuf.com/vuls/278913.html)

---

## 03-iOS安全研究

> 💡 **架构图解、PAC/PPL/SPTM 详解与越狱利用链剖析请查阅：[03-iOS安全研究专题手册](./03-iOS安全研究/README.md)**

### 一、越狱研究与 CoreTrust 漏洞利用 (Jailbreak Research)
iOS 安全深入底层第一步：越狱架构与内核利用链研究！
- **[Dopamine](https://github.com/opa334/Dopamine)** — 现代 iOS 15.0 ~ 16.6.1 最主流的开源 **Rootless（无根）** 越狱，集成 `ellekit` 注入框架
- **[TrollStore](https://github.com/opa334/TrollStore)** — 利用 Apple `CoreTrust` 证书链校验漏洞 (iOS 14.0 ~ 17.0)，无需越狱即可**永久签名并赋予任意 Entitlements**
- **[palera1n](https://github.com/palera1n/palera1n)** — 基于 `checkm8` 硬件漏洞的 iOS 15 ~ 18+ 越狱工具
- **[checkra1n](https://checkra.in/)** — 基于 BootROM 硬件级漏洞 `checkm8` (A5 ~ A11) 的经典越狱
- **[Fugu15](https://github.com/pinauten/Fugu15)** & **[Fugu14](https://github.com/LinusHenze/Fugu14)** — Linus Henze 开源的完整越狱链（含 CoreTrust 绕过、内核读写与 PAC/PPL 绕过）
- **[Taurine](https://github.com/Odyssey-Team/Taurine)** — Odyssey 团队开源的 iOS 14.0 ~ 14.8.1 越狱工具
- **[kfd (Kernel File Descriptor)](https://github.com/felix-pb/kfd)** — iOS 16 物理页 UAF (PUAF) 内核任意读写利用框架
- **h3lix / unc0ver / Chimera** — 早期 iOS 10 ~ 14 经典越狱代表

### 二、iOS 核心安全机制 (Security Mechanisms)
1. **安全启动链 (Secure Boot Chain)**：`BootROM (SecureROM)` -> `LLB` -> `iBoot` -> `XNU Kernel` 逐级硬件验签。
2. **SEP (Secure Enclave Processor，安全隔区)**：独立协处理器与 `sepOS`，管理生物识别、Keychain 硬件密钥派生与 Data Protection 文件加密。
3. **强制代码签名与 AMFI**：`CoreTrust` 内核驱动与 `amfid` 守护进程强制验证 Mach-O 页哈希签名与 Entitlements，配合 `W^X` 阻止动态执行未签名代码。
4. **应用沙盒 (App Sandbox)**：基于 TrustedBSD MAC 框架 (`Sandbox.kext`) 隔离应用容器与 IPC 通信。
5. **现代硬件与内核缓解机制**：
   - **ASLR / KASLR**：用户态与内核态地址随机化；
   - **KTRR / CTRR**：MMU 硬件级内核只读内存锁定；
   - **PAC (Pointer Authentication)**：ARMv8.3-A 指针高比特加密签名，强力阻断 ROP/JOP；
   - **PPL (Page Protection Layer) & SPTM (Secure Page Table Monitor) / TXM**：iOS 12~16 的 PPL 与 iOS 17+ (A17 Pro+) 的 SPTM/TXM 独立特权级页表与代码签名监控器；
   - **BlastDoor & Lockdown Mode（锁定模式）**：防御 iMessage 等零点击攻击链的强沙盒隔离机制。

### 三、代码混淆研究 (Code Obfuscation)
- [HikariObfuscator/Hikari](https://github.com/HikariObfuscator/Hikari) — 基于 LLVM 的 iOS 编译器级代码混淆器（控制流平坦化、虚假控制流、字符串加密）
- [netyouli/WHC_ConfuseSoftware](https://github.com/netyouli/WHC_ConfuseSoftware) — iOS 图形化源码混淆工具（类名、方法名、属性混淆与垃圾代码注入）
- [2621532542/iOS_NQConfuseTool](https://github.com/2621532542/iOS_NQConfuseTool) — iOS 项目符号与资源特征混淆工具

### 四、逆向分析与漏洞研究 (Reverse Engineering)
- [yahibo/iOSReverse](https://github.com/yahibo/iOSReverse) — iOS 逆向工程实战专题记录
- [ivRodriguezCA/RE-iOS-Apps](https://github.com/ivRodriguezCA/RE-iOS-Apps) — iOS App 逆向工程与 ARM64 汇编分析教程
- [TinToSer/ios-RCE-Vulnerability](https://github.com/TinToSer/ios-RCE-Vulnerability) — iOS 应用远程代码执行 (RCE) 漏洞研究与复现
- [MTJailed/FWLR](https://github.com/MTJailed/FWLR) — iOS 固件底层分析与安全研究工具
- [NotSoEthical/iOS-Security-Research](https://github.com/NotSoEthical/iOS-Security-Research) — iOS 安全机制与漏洞利用研究笔记
- [Naville/WTFJH](https://github.com/Naville/WTFJH) — Objective-C 全局方法调用黑盒 Trace 框架
- [PigPRS/SafeSwiftDemo](https://github.com/PigPRS/SafeSwiftDemo) — Swift 语言下的客户端安全编码与防逆向演示

---

## 04-iOS安全工具

> 💡 **全部工具的详细功能对比表请查阅：[04-iOS安全工具专题手册](./04-iOS安全工具/README.md)**

### 一、动态插桩与运行时调试 (Dynamic Instrumentation & Hook)
- [frida/frida](https://github.com/frida/frida) — 行业标准动态二进制插桩与运行时 JS Hook 框架
- [sensepost/objection](https://github.com/sensepost/objection) — 基于 Frida 的无代码运行时移动安全探索与绕过神器
- [ChiChou/grapefruit](https://github.com/ChiChou/grapefruit)（原 [chaitin/passionfruit](https://github.com/chaitin/passionfruit)） — 基于 Frida 的图形化 (Web UI) iOS 运行时评估工具
- [m0bilesecurity/RMS-Runtime-Mobile-Security](https://github.com/m0bilesecurity/RMS-Runtime-Mobile-Security) — 基于 Frida 的可视化移动应用运行时分析 Web 控制台
- [yazgx97/frida-ios-hook](https://github.com/yazgx97/frida-ios-hook) — 集成数十个常用 iOS 渗透测试 Frida 脚本的命令行工具
- [tealbathingsuit/ellekit](https://github.com/tealbathingsuit/ellekit) — 现代 Rootless 越狱 (iOS 15+) 标配的 arm64e PAC 兼容 Tweak 注入框架
- [AloneMonkey/MonkeyDev](https://github.com/AloneMonkey/MonkeyDev) — 非越狱 iOS 逆向集成开发环境（自动重签名、注入 dylib 与调试）
- [hughkli/Lookin](https://github.com/hughkli/Lookin) — 腾讯开源的 iOS 3D 视图层级检查与动态修改调试工具
- [Urinx/iOSAppHook](https://github.com/Urinx/iOSAppHook) — 非越狱环境下向 iOS 应用注入动态库进行 Hook 的工具集
- [fengjixuchui/iOSTracer](https://github.com/fengjixuchui/iOSTracer) — 基于 Frida 的 Objective-C 类与方法调用链自动追踪脚本

### 二、IPA 下载与脱壳砸壳 (IPA Download & Decryption)
- [majd/ipatool](https://github.com/majd/ipatool) — 直接从 App Store 官方接口检索并下载正版 `.ipa` 安装包的命令行工具
- [AloneMonkey/frida-ios-dump](https://github.com/AloneMonkey/frida-ios-dump) — 经典的一键远程 Frida 内存脱壳并打包 IPA 工具
- [ChiChou/bagbak](https://github.com/ChiChou/bagbak) — 基于 Frida 的现代高效脱壳工具，支持 App Extensions 完整解密
- [donato-fiore/TrollDecrypt](https://github.com/donato-fiore/TrollDecrypt) — 适用于 TrollStore（无需越狱）环境的设备端直接脱壳应用
- [KJCracks/Clutch](https://github.com/KJCracks/Clutch) `[经典归档]` — 经典的设备端命令行高速脱壳工具（早期 iOS）
- [BishopFox/bfinject](https://github.com/BishopFox/bfinject) `[经典归档]` — 运行进程动态 `.dylib` 注入与脱壳工具（早期 iOS）
- [dengbin9009/DecryptApp](https://github.com/dengbin9009/DecryptApp) — 越狱设备端脱壳辅助项目
- [aadog/fd](https://github.com/aadog/fd) — 轻量级 Frida 内存脱壳脚本

### 三、固件解析、反编译与静态分析 (Static Analysis & Firmware)
- [blacktop/ipsw](https://github.com/blacktop/ipsw) — **现代 iOS 研究瑞士军刀**：IPSW 固件解析、`dyld_shared_cache` 提取、`kernelcache` 分析与 `class-dump`
- [Soulghost/iblessing](https://github.com/Soulghost/iblessing) — Mach-O 静态安全扫描、`objc_msgSend` 调用图模拟执行还原与符号恢复神器
- [nygard/class-dump](https://github.com/nygard/class-dump) — 从 Mach-O 中提取 Objective-C 类声明 `.h` 头文件的经典工具
- [MobSF/Mobile-Security-Framework-MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) — 全自动移动应用（iOS/Android）静态与动态安全分析框架
- [atomicbird/momdec](https://github.com/atomicbird/momdec) — 将编译后的 CoreData 模型 (`.mom`/`.momd`) 反编译还原为 `.xcdatamodeld`

### 四、综合渗透测试套件 (Pentest Suites)
- [dmayer/idb](https://github.com/dmayer/idb) `[经典归档]` — 图形化 iOS 黑盒渗透测试与沙盒/Keychain/URL Scheme 分析工具
- [ReversecLabs/needle](https://github.com/ReversecLabs/needle) `[经典归档]` — MWR Labs 开源的模块化 iOS 安全测试框架
- [S3Jensen/iRET](https://github.com/S3Jensen/iRET) `[经典归档]` — 设备端自动化逆向分析工具集 (iOS Reverse Engineering Toolkit)
- [iSECPartners/Introspy-iOS](https://github.com/iSECPartners/Introspy-iOS) `[经典归档]` — 黑盒追踪并记录 iOS App 敏感系统 API 调用的工具
- [nettitude/scrounger](https://github.com/nettitude/scrounger) `[经典归档]` — Nettitude 开发的移动应用渗透测试命令行模块化工具
- [Inalyzer](https://appsec-labs.com/inalyzer) — AppSec Labs 出品的运行态辅助评估框架
- [sahad-mk/Fireprint](https://github.com/sahad-mk/Fireprint) — 轻量级 iOS 应用安全指纹与配置扫描工具
- [cnmsec/MpaasPentestTool](https://github.com/cnmsec/MpaasPentestTool) — 针对金融 mPaaS 移动开发框架的专项渗透测试工具
- [ansjdnakjdnajkd/iOS](https://github.com/ansjdnakjdnajkd/iOS) — 设备端底层调试辅助工具

### 五、网络抓包与流量分析 (Network Sniffing)
- [Lojii/Knot](https://github.com/Lojii/Knot) — iOS 端基于 MITM 的原生 HTTPS 抓包与流量分析工具
- [c0618/iOSSniffer](https://github.com/c0618/iOSSniffer) — 轻量级 iOS 抓包辅助工具

### 六、IPA 重签名、补丁注入与分发服务 (Re-signing & OTA Distribution)
- [SignTools/SignTools](https://github.com/SignTools/SignTools) — 自托管 iOS 应用在线重签名与 OTA 安装服务
- [bitrise-io/codesigndoc](https://github.com/bitrise-io/codesigndoc) — 一键收集导出 Xcode 代码签名证书与 Provisioning Profile 的工具
- [re-signing/resign](https://github.com/re-signing/resign) — 自动化重签名 IPA 脚本工具
- [enmity-mod/patcher](https://github.com/enmity-mod/patcher) — 向未越狱 IPA 包自动注入动态库补丁并重打包的工具
- [sterrasec/ipautil](https://github.com/sterrasec/ipautil) & [sterrasec/ipa-medit](https://github.com/sterrasec/ipa-medit) — 解码、检查与编辑 IPA 内部元数据及 `Info.plist` 的命令行工具
- [toshi0383/ipanema](https://github.com/toshi0383/ipanema) / [hcninja/ipanema](https://github.com/hcninja/ipanema) / [gotokatsuya/ipare](https://github.com/gotokatsuya/ipare) / [bl-core-vitals/appdiff](https://github.com/bl-core-vitals/appdiff) / [follyxing/appfile-info](https://github.com/follyxing/appfile-info) / [OuterCloud/hello-ipa](https://github.com/OuterCloud/hello-ipa) — IPA 结构对比、证书提取与二进制信息分析工具
- [iineva/ipa-server](https://github.com/iineva/ipa-server) / [Alsan/ipapk-server](https://github.com/Alsan/ipapk-server) / [bzon/gota](https://github.com/bzon/gota) / [guanchaoguo/AppDistribution](https://github.com/guanchaoguo/AppDistribution) / [togettoyou/ipashare](https://github.com/togettoyou/ipashare) — 内网自建 HTTPS OTA 无线分发安装服务
- [autopear/ipainstaller](https://github.com/autopear/ipainstaller) — 越狱设备端命令行直接安装 IPA 工具

### 七、设备桥接、Fuzzing 与终端工具 (Device Bridge & Fuzzing)
- [SonicCloudOrg/sonic-ios-bridge](https://github.com/SonicCloudOrg/sonic-ios-bridge) — 跨平台（Mac/Linux/Win）iOS 设备通信与远控命令行桥接工具
- [seemoo-lab/toothpicker](https://github.com/seemoo-lab/toothpicker) — 基于 Frida 的 iOS 进程内覆盖率引导模糊测试 (Coverage-Guided Fuzzing) 框架
- [blinksh/blink](https://github.com/blinksh/blink) — iOS 端开源专业级 Mosh & SSH 终端客户端
- [steeve/itool](https://github.com/steeve/itool) / [CrackerCat/iOSBox](https://github.com/CrackerCat/iOSBox) / [i-Funbox](https://www.i-funbox.com/zh-cn/index.html) — iOS 设备文件管理与辅助工具

---

## 05-iOS开发基础

> 💡 **Mach-O 结构图解、ARM64 寄存器调试技巧与四大 Hook 原理对比请查阅：[05-iOS开发基础专题手册](./05-iOS开发基础/README.md)**

1. **Objective-C & Swift Runtime 底层**：
   - Objective-C 动态消息派发 (`objc_msgSend`)、类结构 (`objc_class` / `class_rw_t` / `method_list_t`) 以及为何 `__objc_classlist` 元数据使 ObjC 极易被逆向和 Method Swizzling；
   - Swift Name Mangling（符号修饰还原 `xcrun swift-demangle`）、虚函数表 (`V-Table`) 与 `__swift5_types` 反射元数据。
2. **Mach-O 二进制格式与 `dyld` 加载器**：
   - `mach_header_64`、`Load Commands` (`LC_SEGMENT_64`、`LC_LOAD_DYLIB`、`LC_ENCRYPTION_INFO_64`、`LC_DYLD_CHAINED_FIXUPS`)；
   - `__TEXT`（代码与只读常量）、`__DATA_CONST`、`__DATA`（可读可写数据、`__got`、`__la_symbol_ptr`、`__mod_init_func`）、`__LINKEDIT`（符号表与代码签名）；
   - `dyld4` 初始化顺序：环境变量 `DYLD_INSERT_LIBRARIES` -> 依赖库加载 -> `+load` 方法 -> C++ `constructor` -> `main()`。
3. **ARM64 / arm64e 汇编与调用约定**：
   - `X0`~`X7` 参数传递（ObjC 方法中 `X0 = self`，`X1 = _cmd`）、`X29 (FP)`、`X30 (LR)`、`SP`、`PC`；
   - `arm64e` 下 PAC 指针签名指令（`PACIBSP` / `AUTIBSP` / `RETAB` / `BLRAA`）。
4. **四大主流 Hook 技术原理**：
   - **Method Swizzling**（修改 ObjC Runtime `IMP`）；
   - **Symbol Table Hook / PLT-GOT Hook**（以 [meta/fishhook](https://github.com/meta/fishhook) 为代表，重绑定 `__la_symbol_ptr` / `__got`）；
   - **Inline Hook**（以 [jmpews/Dobby](https://github.com/jmpews/Dobby) / `ellekit` / `Substrate` 为代表，覆盖函数序言机器码跳板）；
   - **硬件断点 / Mach 异常无痕 Hook**（通过寄存器断点与 `task_set_exception_ports` 绕过 `__TEXT` 内存 CRC 校验）。

---

## 06-iOS代码审计

> 💡 **白盒审计高危 Sink 点速查表与脆弱/安全代码对比请查阅：[06-iOS代码审计专题手册](./06-iOS代码审计/README.md)**

### 一、自动化 SAST 扫描与代码检查工具
- [semgrep/semgrep](https://github.com/semgrep/semgrep) — 支持 Swift 与 Objective-C 语法树匹配的现代化轻量级 SAST 扫描工具
- [github/codeql](https://github.com/github/codeql) — GitHub 官方语义代码分析与跨函数污点追踪引擎（支持 Swift & ObjC）
- [insidersec/insider](https://github.com/insidersec/insider) — 针对 Swift / Objective-C 的开源 SAST 命令行漏洞扫描器
- [alibaba/iOSSecAudit](https://github.com/alibaba/iOSSecAudit) — 阿里巴巴开源的 iOS 代码与二进制静态风险扫描工具
- [realm/SwiftLint](https://github.com/realm/SwiftLint) — Swift 静态规范检查工具（支持通过自定义规则拦截不安全 API）
- [oclint/oclint](https://github.com/oclint/oclint) — 基于 Clang AST 的 C/C++/Objective-C 静态代码分析工具
- [yevh/iOS-Security-Scanners](https://github.com/yevh/iOS-Security-Scanners) — 适用于 CI/CD 流水线的 iOS 安全扫描集成指南

### 二、iOS 安全编码规范与防御指南
- [felixgr/secure-ios-app-dev](https://github.com/felixgr/secure-ios-app-dev) — 系统化的 iOS 安全应用开发最佳实践清单
- [ender01/iOS-application-security](https://github.com/ender01/iOS-application-security) — iOS 客户端常见安全隐患与安全编码示例
- [harleo/iOSPriSec](https://github.com/harleo/iOSPriSec) — 专注于 iOS 隐私保护与数据安全的开发指南
- [chrizel/iOS-Security-and-Privacy-Guide](https://github.com/chrizel/iOS-Security-and-Privacy-Guide) — iOS 平台安全与隐私配置参考

---

## 07-iOS病毒分析

> 💡 **飞马 (Pegasus) / 三角测量 APT 技术剖析与 MVT 取证指南请查阅：[07-iOS病毒分析与漏洞靶场专题手册](./07-iOS病毒分析/README.md)**

### 一、iOS 恶意软件分析与威胁取证检测 (Malware Analysis & Forensics)
- **[mvt-project/mvt (Mobile Verification Toolkit)](https://github.com/mvt-project/mvt)** — 国际特赦组织开源的行业标准 iOS 间谍软件（如 Pegasus 飞马）取证与 IOC 检测工具
- **[abrignoni/iLEAPP](https://github.com/abrignoni/iLEAPP)** — 开源 iOS 系统日志、事件与 Plist 电子取证解析器
- **[GeoSn0w/iSecureOS](https://github.com/GeoSn0w/iSecureOS)** — 越狱设备端开源恶意软件、后门软件源与弱口令安全扫描应用
- **经典 iOS 恶意样本与 APT 案例**（详见子目录手册）：
  - **XcodeGhost (2015)**：非官方 Xcode 编译器供应链投毒事件；
  - **WireLurker / KeyRaider (2014–2015)**：企业证书滥用与越狱插件窃取 22 万 Apple ID 事件；
  - **NSO Pegasus `FORCEDENTRY` (CVE-2021-30860) & `BLASTPASS` (2023)**：iMessage 零点击 JBIG2 虚拟电路沙盒逃逸与内核提权；
  - **Operation Triangulation（三角测量行动, 2023）**：利用字体解析漏洞与 Apple 芯片未公开硬件 MMIO 寄存器 (`CVE-2023-38606`) 绕过 PPL 的顶级 APT 攻击链。

### 二、iOS 漏洞练习靶场 (Vulnerable iOS Apps)
- [prateek147/DVIA-v2](https://github.com/prateek147/DVIA-v2) — **最推荐**：Swift 编写的 Damn Vulnerable iOS App v2 综合漏洞靶场
- [prateek147/DVIA](https://github.com/prateek147/DVIA) — Objective-C 编写的第一代经典 DVIA 漏洞靶场
- [oversecured/OversecuredVulnerableiOSApp](https://github.com/oversecured/OversecuredVulnerableiOSApp) — 覆盖深层 URL Scheme、WebView 与组件逻辑漏洞的现代化 iOS 靶场 (OVIA)
- [OWASP/igoat](https://github.com/OWASP/igoat) & [OWASP/iGoat-Swift](https://github.com/OWASP/iGoat-Swift) — OWASP 官方出品的闯关式 iOS 安全学习靶场
- [GeoSn0w/Myriam](https://github.com/GeoSn0w/Myriam) — 专为 iOS 逆向初学者设计的 CrackMe 与运行时修改训练应用
- [WaTF-Team/WaTF-Bank](https://github.com/WaTF-Team/WaTF-Bank) — 模拟手机银行客户端与配套后端的全栈移动渗透测试靶场
- [IdanBanani/iOS-Vulnerability-Research](https://github.com/IdanBanani/iOS-Vulnerability-Research) — iOS 漏洞原理研究与概念验证合集

### 三、底层异常与分析演示项目
- [everettjf/Yolo](https://github.com/everettjf/Yolo) — 演示 iOS 各类底层崩溃 (Crash) 与信号异常触发机制的教学项目
- [JxbSir/WeChatHistory](https://github.com/JxbSir/WeChatHistory) — 本地沙盒数据库提取与结构分析演示

---

## 08-iOS安全产品

> 💡 **iOS 编译期混淆、VMP、RASP、白盒加密原理与厂商对比请查阅：[08-iOS安全产品专题手册](./08-iOS安全产品/README.md)**

- **技术讨论**：[V2EX: iOS 安全加固与代码混淆方案讨论](https://www.v2ex.com/t/488679)
- **国内主流 iOS 安全加固厂商**：
  - [网易易盾 - iOS 应用加固](https://dun.163.com/product/ios-reinforce)
  - [顶象技术 - iOS 虚机源码保护与加固](https://www.dingxiang-inc.com/business/ios)
  - [爱加密 - iOS 安全加固平台](https://www.ijiami.cn/iosProtect)
  - [梆梆安全 - 移动应用安全加固](https://www.bangcle.com/pages/cat_id/94.html)
  - [几维安全 - KiwiVM iOS 代码混淆加密](https://www.kiwisec.com/product/ios-encrypt.html)
  - [360 天御 - iOS 移动终端安全加固](https://360.net/product-center/360-mobile-security/ios)
  - [深思数盾 - Virbox Protector iOS 保护](https://docs.aiot.virbox.com/how-to-use/iosprotection)
  - [娜迦信息 - iOS 安全加固](https://www.nagain.com/#/produCtenter/securityReinforce/ios)
- **国际知名 iOS 混淆与 RASP 产品**：
  - [Guardsquare - iXGuard](https://www.guardsquare.com/ixguard)
  - [Promon SHIELD](https://promon.co/)
  - [Appdome](https://www.appdome.com/)

---

## 09-iOS安全老师

此处排名不分先后，向在学习 iOS 安全与逆向工程过程中遇到的每一位优秀老师、研究者与开源贡献者致敬。感谢感谢！

- [iOSSecurity 开源社区](https://github.com/iOSSecurity)
- [念茜](https://blog.csdn.net/yiyaaixuexi)（国内早期 iOS 安全攻防经典博主）
- [蒸米 (敏哥)](https://github.com/zhengmin1989)（《iOS冰与火之歌》作者、《最强iOS和macOS安全宝典》译者）
- [唐巧](https://github.com/tangqiaoboy)（《iOS开发进阶》作者，资深 iOS 技术布道者）
- [罗巍 (AloneMonkey)](https://github.com/AloneMonkey)（`MonkeyDev`、`frida-ios-dump`、《iOS应用逆向与安全之道》作者）
- **沙梓社 (Charley)**（《iOS应用逆向工程》作者、iOSRE 论坛创始人）
- [ChiChou (CodeColorist)](https://github.com/ChiChou)（`Grapefruit/Passionfruit`、`bagbak` 作者，知名 iOS 安全研究员）
- [盘古团队 (Pangu Team)](https://www.pangu.io/) & **太极团队 (TaiG)** & **科恩实验室 (KeenLab)**（中国顶尖 iOS 越狱与内核安全研究团队）
- **Jonathan Levin**（*OS Internals 三卷本作者） & [Patrick Wardle](https://github.com/objective-see) & [Siguza](https://github.com/Siguza) & [opa334](https://github.com/opa334) & [blacktop](https://github.com/blacktop)

---

## 🤝 参与贡献与开源协议

- 欢迎查阅 [贡献指南 (`CONTRIBUTING.md`)](./CONTRIBUTING.md) 提交高质量的 iOS 安全工具、学习资源、审计规则或勘误反馈。
- 本项目采用 [MIT License](./LICENSE) 开源协议；所有安全测试方法与脚本仅限用于合法授权的安全评估、防御研究与学术教学。

## 📈 Star History

[![Stargazers over time](https://starchart.cc/iOSSecurity/iOSSecurity.svg)](https://starchart.cc/iOSSecurity/iOSSecurity)
