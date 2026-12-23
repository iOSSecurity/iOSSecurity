# 全球顶尖 iOS / macOS 安全会议演讲与论文索引 (2020–2026)

> [⬅️ 返回 01-iOS安全资源](./README.md) | [🏠 返回主目录](../README.md)

本索引系统整理了 **BlackHat、DEF CON、Objective by the Sea (OBTS)、MOSEC、USENIX Security、Apple Security Research Blog 与 Google Project Zero** 等顶级平台近年来关于 iOS / macOS / Apple Silicon 安全架构、内存安全、内核隔离、无线协议与隐私防护的代表性研究成果。

---

## 一、官方研究博客与长期技术专栏（必读一级信源）

| 平台 / 团队 | 核心研究领域 | 官方入口 |
| :--- | :--- | :--- |
| **Apple Security Engineering & Architecture (SEAR)** | 官方深度技术博客：详解 `kalloc_type`、`xzone malloc`、SPTM/TXM、Private Cloud Compute (PCC) 与 **Memory Integrity Enforcement (MIE / EMTE)** | [security.apple.com/blog](https://security.apple.com/blog/) |
| **Apple Platform Security 官方指南** | 持续同步最新 iOS / iPadOS / macOS / visionOS 硬件安全、安全启动、加密与系统隔离白皮书 | [support.apple.com/guide/security](https://support.apple.com/zh-cn/guide/security/welcome/web) |
| **Google Project Zero (iOS 标签)** | 零点击攻击链（`FORCEDENTRY` 等）、WebKit/JSC 深度剖析、XNU 内存安全与沙盒边界研究 | [googleprojectzero.blogspot.com](https://googleprojectzero.blogspot.com/search/label/iOS) |
| **Objective by the Sea (OBTS)** | 全球最顶尖的 Apple 专属安全会议（v1–v9），历届演讲视频与 PDF 全部免费开放 | [objectivebythesea.org](https://objectivebythesea.org/) |
| **MTJailed/iOS-Security-Papers** | 历年 BlackHat / DEF CON / POC / MOSEC 关于 iOS 底层安全与越狱的论文及幻灯片全集 | [github.com/MTJailed/iOS-Security-Papers](https://github.com/MTJailed/iOS-Security-Papers) |
| **Siguza/ios-resources** | 历代 iOS 系统机制、源码索引与公开 Write-up 长期归档目录 | [github.com/Siguza/ios-resources](https://github.com/Siguza/ios-resources) |

---

## 二、按核心研究方向精选专题演讲与文献 (2020–2026)

### 1. XNU 内核演进、SPTM / TXM / Exclaves 与内存安全缓解

| 年份 | 会议 / 来源 | 专题 / 论文方向 | 核心技术价值与要点 |
| :---: | :--- | :--- | :--- |
| **2025–2026** | Apple SEAR Blog | *Memory Integrity Enforcement (MIE)* | 详解 Apple Silicon（A19/M5 及后续架构）全天候硬件内存安全体系：同步 **EMTE（增强内存标记扩展）**、Tag Confidentiality 硬件防侧信道泄露以及与 `kalloc_type` / `xzone malloc` 分配器的深度协同 |
| **2024–2026** | OBTS (v7 / v8 / v9) | *XNU Compartmentalization: SPTM, TXM & Exclaves* | 剖析 Apple 如何打破传统宏内核信任模型，利用 **GL2 (Guarded Exception Level)** 将页表管理隔离至 **SPTM**、将代码签名与 Entitlements 校验隔离至 **TXM**，并通过 **Exclaves + Tightbeam IPC** 实现微内核化隔离 |
| **2024–2025** | Apple SEAR Blog | *Private Cloud Compute (PCC) Security Architecture* | 详解 Apple Intelligence 端云协同安全架构：基于 Apple Silicon 定制服务器、Secure Boot、无状态处理与可验证透明日志（Security Research Virtual Research Environment） |
| **2023–2024** | Kaspersky / BlackHat | *Operation Triangulation: The Last Hardware Mystery* | 完整揭秘 iOS 史上最复杂的零点击链：从 TrueType 字体解析 (`CVE-2023-41990`)、JavaScriptCore 到利用芯片未公开硬件 MMIO 寄存器 (`CVE-2023-38606`) 绕过 PPL 的深层技术细节 |
| **2022–2023** | Apple SEAR Blog | *Towards the Next Generation of XNU Memory Safety (`kalloc_type`)* | 详解 XNU 内核如何从通用堆迁移到**按数据类型强隔离且按启动随机化**的 `kalloc_type` 分配器，彻底大幅抬高 UAF 堆喷利用门槛 |
| **2022** | OBTS v5 | *Fugu15 & CoreTrust Bypass* (Linus Henze) | 深入讲解 Apple `CoreTrust` CMS 证书链校验机制设计缺陷（及后续演变为 `TrollStore` 的原理）与 arm64e PAC/PPL 研究 |

### 2. WebKit / JavaScriptCore 与媒体解析引擎安全

| 年份 | 会议 / 来源 | 专题方向 | 核心技术价值与要点 |
| :---: | :--- | :--- | :--- |
| **2024–2026** | BlackHat / MOSEC | *WebKit `libpas` / Gigacage / Lockdown Mode Defense Analysis* | 分析现代 Safari WebContent 进程隔离、`libpas` 隔离分配器、JIT 权限硬化（`APRR`/GXF）以及 Lockdown Mode（锁定模式）关闭 JIT 后对浏览器攻击面的收窄效果 |
| **2023–2025** | Apple Security Updates & 社区分析 | *CoreMedia / CoreAudio / ImageIO Parser Hardening* | 总结历年 `ImageIO` (`CVE-2023-41064`, `CVE-2025-43300`)、`CoreMedia` (`CVE-2025-24085`)、`CoreAudio` (`CVE-2025-31200`) 等零点击/低交互媒体解析边界漏洞的防御演进与沙盒化趋势 |
| **2021** | Google Project Zero | *A Deep Dive into an NSO Zero-Click iMessage Exploit (`FORCEDENTRY`)* | 剖析 `CVE-2021-30860` 如何利用 JBIG2 算术解码器构造图灵完备逻辑门虚拟机突破 BlastDoor 沙盒的经典长文 |

### 3. 学术顶会精选论文 (USENIX Security / ACM CCS / IEEE S&P / PETS, 2023–2025)

| 年份 | 学术会议 | 论文标题与作者机构 | 核心研究成果与安全意义 |
| :---: | :--- | :--- | :--- |
| **2025** | **USENIX Security** | *A Formal Analysis of Apple's iMessage PQ3 Protocol* (ETH Zurich: Felix Linker, Ralf Sasse, David Basin) | 使用 TAMARIN 形式化验证工具，证明 Apple iMessage **PQ3 后量子端到端加密协议** 在抗量子与后泄露安全 (Post-Compromise Security) 上的核心安全属性 |
| **2025** | **USENIX Security** | *FLOP: Breaking the Apple M3 CPU via False Load Output Predictions* (Jason Kim, Jalen Chuang, Daniel Genkin, Yuval Yarom) | 揭示 Apple M3 芯片加载值预测器 (LVP) 的微架构推测执行侧信道，对浏览器与跨进程机密隔离提出微架构级防御挑战 |
| **2024** | **ACM CCS** | *SysBumps: Exploiting Speculative Execution in System Calls for Breaking KASLR in macOS for Apple Silicon* (Hyerean Jang, Taehun Kim, Youngjoo Shin) | 分析 Apple Silicon 系统调用路径中的微架构侧信道对内核地址随机化 (KASLR) 的影响 |
| **2023** | **USENIX Security** | *Lalaine: Measuring and Characterizing Non-Compliance of Apple Privacy Labels* (Yue Xiao 等) | 大规模实证审计 App Store 隐私营养标签与实际客户端数据采集行为的偏差，成为推动 Apple 强制实施 **Privacy Manifests (`PrivacyInfo.xcprivacy`)** 的重要学术背景 |
| **2023** | **USENIX Security** | *Sneaky Spy Devices and Defective Detectors: The Ecosystem of Intimate Partner Surveillance with Covert Devices* | 深入评估 AirTag 与 Apple Find My 众包查找网络在反非法追踪告警中的真实防御效能 |

### 4. 无线协议、近场通信与硬件外设安全（Wi-Fi / 蓝牙 / UWB / Baseband）

| 年份 | 会议 / 来源 | 专题方向 | 核心技术价值与要点 |
| :---: | :--- | :--- | :--- |
| **2021–2025** | SEEMOO Lab (TU Darmstadt) / USENIX Security | *Apple Wireless Ecosystem Security (AWDL, AirDrop, Find My, Bluetooth)* | SEEMOO 实验室长期发表关于 Apple **AWDL（AirDrop 底层协议）**、**Find My 离线查找网络隐私协议**以及基于 `ToothPicker` 的 iOS 蓝牙守护进程覆盖率引导 Fuzzing 顶级学术论文 |
| **2020** | Google Project Zero (Ian Beer) | *An iOS Zero-Click Radio Proximity Exploit Odyssey* | 深度解析 Apple AWDL 无线协议栈与内核内存管理机制，推动 Apple 重构无线内核驱动隔离 |

### 5. 应用沙盒、TCC 隐私框架与供应链安全

| 年份 | 会议 / 来源 | 专题方向 | 核心技术价值与要点 |
| :---: | :--- | :--- | :--- |
| **2024–2025** | OBTS v7 / v8 | *iOS App Security & ARMv8.x Hardware Mitigations* (Laurie Kirk / Jonathan Levin) | 系统拆解 iOS 应用层 CVE 补丁演进、ARMv8.x 硬件机制（TBI / PAN / BTI / PAC / MTE）、IPSW/MACF 结构与 Darwin 微内核化演进 |
| **2023–2025** | OBTS / DEF CON | *TCC (Transparency, Consent, and Control) & Sandbox Internals* | 深入分析 `tccd` 守护进程权限数据库、Entitlements 继承机制、XPC 服务鉴权常见缺陷（PID 竞争 vs `audit_token_t`）以及跨进程隐私边界校验 |
| **2024–2026** | WWDC Security & Privacy Tracks | *Privacy Manifests (`PrivacyInfo.xcprivacy`), SDK Signatures & Swift 6 Memory Safety* | Apple 官方开发者大会安全议题：第三方 SDK 数字签名与隐私清单强制校验、CryptoKit 现代密码原语以及 Swift 6 严格数据竞争安全与内存视图 (`Span`) |

---

## 三、学术论文与顶会追踪建议

1. **订阅一级更新源**：定期跟进 [Apple Security Releases](https://support.apple.com/en-us/100100) 与上文 Apple Security Research Blog，第一时间了解新引入的系统缓解机制与修复组件趋势。
2. **结合开源源码对照阅读**：阅读任何 XNU / `dyld` / WebKit 演讲幻灯片时，建议对照 [apple-oss-distributions](https://github.com/apple-oss-distributions) 对应版本号的真实代码（尤其是 `xnu` 的 `osfmk/kern/kalloc.c`、`bsd/kern/` 与 `dyld` 的 `mach-o/`）。
3. **关注顶级学术会议移动端安全 Track**：重点检索 **USENIX Security**、**IEEE S&P (Oakland)**、**ACM CCS**、**NDSS** 中关键词含 `iOS`、`XNU`、`Apple Silicon`、`Mach-O`、`Swift`、`Privacy Manifest` 的最新论文。
