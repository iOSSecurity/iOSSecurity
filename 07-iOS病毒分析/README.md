# 07 - iOS 病毒木马分析与漏洞靶场 (iOS Malware Analysis & Vulnerable Labs)

> [⬅️ 返回主目录](../README.md) | [🧨 经典 CVE](./notable-cves.md) | [🔬 应急 SOP](./forensics-and-incident-response.md) | [🗄️ 备份与 SQLite 取证](./ios-backup-forensics-guide.md) | [🛠️ `sysdiagnose` 初筛](./scripts/README.md) | [🎯 靶场修复](./vulnerable-labs-defense-guide.md)

本模块分为两大部分：
1. **iOS 经典恶意软件、APT 间谍软件深度分析与检测工具**（如 Pegasus 飞马、三角测量行动、XcodeGhost 等）；
2. **iOS 漏洞练习靶场与演示应用（Vulnerable Apps）**，供安全研究人员在合法授权的本地环境中练习逆向分析与渗透测试。

---

## 一、iOS 经典恶意软件与 APT 攻击案例研究 (iOS Malware & Spyware Cases)

尽管 iOS 拥有严格的 App Store 审核与沙盒隔离，但历史上仍出现过通过供应链污染、企业证书滥用、越狱插件投毒以及国家级 0-click（零点击）漏洞链传播的高危恶意样本：

| 恶意软件 / 攻击行动 | 爆发时间 | 传播途径与核心攻击技术剖析 | 权威分析报告与技术链接 |
| :--- | :--- | :--- | :--- |
| **XcodeGhost（供应链投毒）** | 2015 | 攻击者发布植入恶意 `CoreServices` 库的非官方百度网盘版 Xcode，导致数千款正版上架 App 在编译期被静默注入信息收集与远控后门 | [Palo Alto Networks 分析](https://unit42.paloaltonetworks.com/novel-malware-xcodeghost-modifies-xcode-infects-apple-ios-apps-and-hits-app-store/) |
| **WireLurker / 麦芽地** | 2014 | 通过感染 macOS 电脑，利用 USB 连接自动向未越狱 iOS 设备静默安装滥用企业证书签名的恶意应用，或替换越狱设备系统程序 | [Unit42 WireLurker 报告](https://unit42.paloaltonetworks.com/wirelurker-new-era-os-x-ios-malware/) |
| **KeyRaider** | 2015 | 针对越狱设备的恶意 Cydia 插件，通过 Hook 系统进程窃取超过 22 万个 Apple ID 账号密码、证书及私钥，甚至可远程锁死设备敲诈 | [WeipTech & Palo Alto 报告](https://unit42.paloaltonetworks.com/keyraider-ios-malware-steals-over-225000-apple-accounts-to-create-free-app-utopia/) |
| **Pegasus（飞马间谍软件 / NSO Group）** | 2016–至今 | 国家级商业间谍软件：早期利用 *Trident* 三洞齐发链；2021 年利用 **FORCEDENTRY** (CVE-2021-30860) 在 `CoreGraphics` 解析伪装成 `.gif` 的 JBIG2 比特流中构造虚拟计算机实现 **iMessage 零点击 (0-click)** 沙盒逃逸与内核提权；2023 年利用 **BLASTPASS** PassKit/ImageIO 零点击链 | [Google Project Zero: FORCEDENTRY 深度解析](https://googleprojectzero.blogspot.com/2021/12/a-deep-dive-into-nso-zero-click.html) / [Citizen Lab 报告](https://citizenlab.ca/) |
| **Operation Triangulation（卡巴斯基“三角测量”行动）** | 2023 | 极其精妙的 iMessage 零点击 APT 攻击链：利用 Apple TrueType 字体指令解析漏洞 (`CVE-2023-41990`)、JavaScriptCore 越界读写、以及 Apple A12–A16 芯片中**未公开的硬件 MMIO 寄存器特性 (`CVE-2023-38606`)** 直接绕过 PPL 页保护层向内核物理内存写入代码 | [Securelist: Operation Triangulation 完整技术剖析](https://securelist.com/operation-triangulation-the-last-hardware-mystery/111669/) |
| **Coruna / LightSpy / Predator** | 2020–2024 | 针对特定地区的水坑攻击（Watering Hole），结合 Safari WebKit RCE 漏洞、内核提权与模块化插件窃取微信、Telegram、定位、通讯录与钥匙串 | [ThreatAnalysis / Huntress / Kaspersky 分析](https://securelist.com/) |

---

## 二、iOS 恶意软件取证与威胁检测工具 (Forensics & Spyware Detection)

| 工具名称 | 开发者 | 核心功能与取证原理 | 链接 |
| :--- | :--- | :--- | :--- |
| **MVT (Mobile Verification Toolkit)** | Amnesty International Tech (国际特赦组织技术团队) | **行业标准 iOS 间谍软件取证工具**：支持解密分析 iOS 备份、提取系统诊断日志 (`sysdiagnose`)、`DataUsage.sqlite`、`Shutdown.log`、`WebKit` 缓存与崩溃报告，自动匹配 Pegasus / Predator 等 IOC 指标 | [mvt-project/mvt](https://github.com/mvt-project/mvt) |
| **iVerify / Trail of Bits iOS Forensics** | Trail of Bits / iVerify | 基于系统异常持久化痕迹与崩溃日志的威胁狩猎研究 | [mvt-project/mvt-indicators](https://github.com/mvt-project/mvt-indicators) |
| **iLEAPP (iOS Logs, Events, And Plists Parser)** | Alexis Brignoni | 开源的 iOS 电子取证解析器，可从文件系统转储或 iTunes 备份中快速解析数百种系统数据库与日志 | [abrignoni/iLEAPP](https://github.com/abrignoni/iLEAPP) |
| **Apple `sysdiagnose`** | Apple 官方内置 | iOS 系统级综合诊断归档机制（可结合 `MVT` 与 `iLEAPP` 解析进程、崩溃日志与异常网络连接） | [Apple Profiles & Logs 文档](https://developer.apple.com/bug-reporting/profiles-and-logs/) |
| **iSecureOS** | GeoSn0w | 运行在越狱设备上的开源安全扫描应用，用于检测常见越狱后门插件、被篡改的软件源、SSH 默认弱口令 (`alpine`) 与已知恶意文件特征 | [GeoSn0w/iSecureOS](https://github.com/GeoSn0w/iSecureOS) |
| **Objective-See Tools & Malware Collection** | Patrick Wardle | 收集了历年 macOS / Apple 平台在野真实恶意软件样本集（供学术与安全逆向研究） | [objective-see.org/malware.html](https://objective-see.org/malware.html) |

---

## 三、iOS 漏洞练习靶场 (Vulnerable iOS Apps & Pentest Labs)

为了在合法环境中锻炼 iOS 逆向、Frida Hook、代码审计与漏洞挖掘能力，推荐使用以下开源靶场程序：

| 靶场名称 | 语言 | 涵盖的漏洞与练习场景 | 仓库链接 |
| :--- | :--- | :--- | :--- |
| **DVIA-v2 (Damn Vulnerable iOS App v2)** | Swift | 最著名的 iOS 综合漏洞靶场（DVIA 升级版）：涵盖不安全数据存储 (Plist/Realm/CoreData/Keychain)、越狱检测绕过、运行时篡改、反调试绕过、SSL Pinning、TouchID 绕过、WebView 漏洞、二进制补丁等 | [prateek147/DVIA-v2](https://github.com/prateek147/DVIA-v2) |
| **DVIA (v1)** | Objective-C | 第一代 Objective-C 编写的经典 iOS 漏洞靶场，适合练习传统 ObjC Runtime 逆向与 Method Swizzling | [prateek147/DVIA](https://github.com/prateek147/DVIA) |
| **OVIA (Oversecured Vulnerable iOS App)** | Swift / ObjC | Oversecured 团队开源的现代化 iOS 漏洞靶场，重点覆盖深层组件逻辑漏洞（Universal Links / URL Scheme 劫持、WebView 跨域文件窃取、格式化字符串、内存破坏与第三方 SDK 缺陷） | [oversecured/OversecuredVulnerableiOSApp](https://github.com/oversecured/OversecuredVulnerableiOSApp) |
| **OWASP iGoat / iGoat-Swift** | ObjC / Swift | OWASP 官方出品的 iOS 安全学习靶场，采用“闯关教学”模式，包含详尽的漏洞成因说明与修复方案 | [OWASP/igoat](https://github.com/OWASP/igoat) / [OWASP/iGoat-Swift](https://github.com/OWASP/iGoat-Swift) |
| **Myriam** | Objective-C | GeoSn0w 开发的专为 iOS 逆向初学者设计的 CrackMe 与修饰篡改训练应用（从简单的 UI 弹窗修改到复杂的加密校验绕过） | [GeoSn0w/Myriam](https://github.com/GeoSn0w/Myriam) |
| **WaTF-Bank** | Swift / Python | 模拟真实手机银行客户端与配套后端服务的全栈渗透测试靶场，包含登录认证、转账逻辑篡改、越权访问与双向证书校验绕过练习 | [WaTF-Team/WaTF-Bank](https://github.com/WaTF-Team/WaTF-Bank) |
| **iOS-Vulnerability-Research** | ObjC / C | 针对 iOS 底层漏洞原理与利用技术的概念验证 (PoC) 与研究集合 | [IdanBanani/iOS-Vulnerability-Research](https://github.com/IdanBanani/iOS-Vulnerability-Research) |

---

## 四、逆向分析与崩溃原理演示项目 (Demo Projects)

- **[everettjf/Yolo](https://github.com/everettjf/Yolo)** — 演示在 iOS 中能够触发崩溃（Crash）或异常的各种底层代码写法，非常适合用于学习 `Mach Exception`、信号处理 (`SIGSEGV` / `SIGABRT` / `SIGTRAP`) 及崩溃栈回溯分析。
- **[JxbSir/WeChatHistory](https://github.com/JxbSir/WeChatHistory)** — 早期关于本地聊天数据提取与沙盒数据库结构分析的研究演示。
