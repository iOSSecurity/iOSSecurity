# iOS 安全工程师系统化学习路线图 (L1 → L4 Learning Roadmap)

> [⬅️ 返回 03-iOS安全研究](./README.md) | [🏠 返回主目录](../README.md)

为了帮助初学者与进阶研究者高效利用本知识库的八大模块，本路线图将 iOS 安全能力划分为 **四个递进阶段（L1 入门 → L2 进阶 → L3 高级 → L4 专家）**，每个阶段均配套明确的知识目标、仓库学习模块以及实战验收里程碑。

---

## 🗺️ 全局成长路径图

```
[ L1: 应用层安全测试 ] ──> [ L2: 静态与动态逆向分析 ] ──> [ L3: 客户端代码审计与加固 ] ──> [ L4: XNU 内核与硬件安全研究 ]
   OWASP MASVS 黑盒评估       Mach-O / ARM64 / Frida         SAST / LLVM 混淆 / RASP         SEP / PAC / PPL / SPTM / 0-day
   抓包 / 沙盒 / Keychain     IDA / Ghidra / ipsw / lldb     白盒审计 / 编译器 Pass          XNU 源码 / Fuzzing / 漏洞剖析
```

---

## 阶段一（L1）：iOS 应用安全测试与合规评估（1 ~ 4 周）

**核心目标**：掌握 iOS 客户端常见漏洞原理，能够独立完成一款 iOS App 的黑盒安全评估并输出符合 **OWASP MASVS v2** 标准的专业测试报告。

- **必学知识清单**：
  1. 理解 iOS 应用沙盒目录结构（`Bundle` 容器 vs `Data` 容器）、`Info.plist`、`.mobileprovision` 与 Entitlements；
  2. 掌握 HTTPS 代理抓包配置（Charles / Burp Suite / `rvictl` 虚拟网卡抓取底层流量）；
  3. 掌握 OWASP MASVS 七大安全域测试项（数据存储、Keychain、ATS、URL Scheme、`WKWebView`、二进制编译保护标志）。
- **对应本仓库学习模块**：
  - 📖 [02-iOS安全测试/README.md](../02-iOS安全测试/README.md) & [OWASP移动应用测试指南v1.5.pdf](../02-iOS安全测试/OWASP移动应用测试指南v1.5.pdf)
  - 🛠️ 使用本仓库零依赖体检工具 [ipa_audit.py](../04-iOS安全工具/scripts/ipa_audit.py) 自动扫描测试包
  - 📋 参照 [checklist-template.md](../02-iOS安全测试/checklist-template.md) 撰写完整测试报告
- **实战验收里程碑**：
  - 在合法授权的开源靶场 **[DVIA-v2](https://github.com/prateek147/DVIA-v2)** 或 **[OWASP iGoat-Swift](https://github.com/OWASP/iGoat-Swift)** 中，独立完成全部本地存储、网络通信、URL Scheme 与编译保护类关卡，并输出一份标准评估报告。

---

## 阶段二（L2）：二进制格式、汇编基础与动静结合分析（1 ~ 3 个月）

**核心目标**：从黑盒跨入灰盒/逆向分析领域，能够阅读 ARM64 汇编与伪代码、定位核心业务算法，并掌握运行时调试与 API 审计技术。

- **必学知识清单**：
  1. 深入理解 **Objective-C Runtime** (`objc_msgSend`、`class_rw_t`) 与 **Swift Name Mangling**；
  2. 熟练掌握 **Mach-O 文件格式**（`mach_header_64`、`Load Commands`、`__TEXT`/`__DATA`/`__LINKEDIT`）与 `dyld` 动态加载时序；
  3. 掌握 **ARM64 / arm64e 常用指令与寄存器调用约定**（`X0=self`、`X1=_cmd`、`X29/X30`、`PACIBSP`/`RETAB`）；
  4. 熟练使用 `otool`、`nm`、`class-dump`、`blacktop/ipsw`、`lldb`、`Frida`、Ghidra / IDA Pro / Hopper 进行动静结合分析；
  5. 理解四种主流 Hook 技术的底层差异（Method Swizzling / `fishhook` PLT-GOT / Inline Hook / 硬件异常 Hook）。
- **对应本仓库学习模块**：
  - 📖 [05-iOS开发基础/README.md](../05-iOS开发基础/README.md)
  - 🛠️ [04-iOS安全工具/README.md](../04-iOS安全工具/README.md)
  - 📘 推荐精读仓库资源 [01-iOS安全资源/README.md](../01-iOS安全资源/README.md) 中的《iOS应用逆向与安全之道》与《iOS安全与防护》离线 PDF
- **实战验收里程碑**：
  - 能够使用 `lldb` 调试自编写的 Swift/ObjC Demo 程序，在 `objc_msgSend` 处通过寄存器打印对象与参数；
  - 独立通读 `meta/fishhook` 源码，向他人讲清 Mach-O 懒加载符号指针重绑定的完整寻址过程。

---

## 阶段三（L3）：白盒代码审计、DevSecOps 与客户端纵深加固（3 ~ 6 个月）

**核心目标**：站在“攻防一体 + 工程架构”的视角，具备为企业级 iOS App 设计安全编码规范、搭建自动化 SAST 流水线与构建客户端纵深加固方案的能力。

- **必学知识清单**：
  1. 精通 Swift 与 Objective-C 白盒代码审计（识别 SSL 校验缺陷、生物识别逻辑缺陷、`WKWebView` JSBridge 越权、C/C++ 内存安全问题）；
  2. 掌握 **Semgrep / CodeQL / SwiftLint** 自定义安全规则开发与 CI/CD 安全门禁建设；
  3. 深入理解 **LLVM 编译器架构与 Pass 开发**（控制流平坦化、虚假控制流、字符串加密、反符号还原）；
  4. 掌握现代 iOS **RASP（运行时自保护）** 架构：内联系统调用反调试、Rootless 越狱感知、重签名 `TeamID` 校验、`__TEXT` 内存完整性校验与白盒加密 (WBC) 设计。
- **对应本仓库学习模块**：
  - 📖 [06-iOS代码审计/README.md](../06-iOS代码审计/README.md) & [Semgrep iOS 规则集](../06-iOS代码审计/rules/ios-security.semgrep.yml)
  - 📖 [08-iOS安全产品/README.md](../08-iOS安全产品/README.md)
  - 💻 源码精读：[securing/IOSSecuritySuite](https://github.com/securing/IOSSecuritySuite) 与 [HikariObfuscator/Hikari](https://github.com/HikariObfuscator/Hikari)
- **实战验收里程碑**：
  - 为一个包含 Swift/ObjC 混编的开源 App 编写自定义 Semgrep 审计规则并集成至 GitHub Actions；
  - 自行实现一个简单的 LLVM 字符串加密 Pass 或基于 `IOSSecuritySuite` 构建客户端运行时安全自检模块。

---

## 阶段四（L4）：Apple 底层安全架构、恶意样本取证与系统漏洞研究（长期深耕）

**核心目标**：深入 Darwin / XNU 内核、硬件安全隔区与系统级攻防对抗，追踪全球前沿的 iOS 安全研究进展。

- **必学知识清单**：
  1. 深入研读 Apple 开源代码：**XNU 内核**（Mach IPC / Voucher / BSD / I/O Kit 驱动）、**`dyld4`**、**`Security`** 与 **WebKit**；
  2. 彻底掌握现代 Apple 芯片硬件安全缓解机制：**Secure Boot Chain、SEP (`sepOS`)、KTRR/CTRR、PAC、PPL、SPTM & TXM、BlastDoor**；
  3. 精读经典系统漏洞与高级威胁剖析报告：Google Project Zero 历年 iOS 博客、Pegasus (`FORCEDENTRY`) 与 Operation Triangulation（三角测量行动）技术报告；
  4. 掌握 `ipsw` 提取与分析 `dyld_shared_cache` / `kernelcache`，熟悉 `MVT` 等专业 iOS 间谍软件取证流程与覆盖率引导 Fuzzing 技术。
- **对应本仓库学习模块**：
  - 📖 [03-iOS安全研究/README.md](./README.md)
  - 📖 [07-iOS病毒分析/README.md](../07-iOS病毒分析/README.md)
  - 📚 权威读物：*Apple Platform Security* 官方白皮书、Jonathan Levin *\*OS Internals* 三卷本、[MTJailed/iOS-Security-Papers](https://github.com/MTJailed/iOS-Security-Papers)、[Siguza/ios-resources](https://github.com/Siguza/ios-resources)
- **实战验收里程碑**：
  - 能够独立使用 `ipsw` 解包最新 iOS IPSW 固件并提取分析系统守护进程与 `kernelcache` 符号；
  - 能够复盘并撰写一篇历史公开 CVE（如 `CoreTrust`、`WebKit` 或 `XNU` 经典已修复漏洞）的深度根因技术分析报告。
