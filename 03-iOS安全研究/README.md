# 03 - iOS 安全研究 (iOS Security Research)

> [⬅️ 返回主目录](../README.md) | [🗺️ 学习路线图](./learning-roadmap.md) | [🛡️ 安全缓解](./security-mitigations-deep-dive.md) | [⚙️ XNU/XPC](./xnu-and-ipc-internals.md) | [📡 无线安全](./wireless-and-proximity-security.md) | [🧪 Fuzzing 实践](./fuzzing-ios-guide.md)

本模块聚焦 iOS 底层安全架构、现代硬件与内核缓解机制（PAC / PPL / SPTM）、越狱（Jailbreak）演进、代码混淆（OLLVM）以及二进制逆向分析技术。

---

## 一、iOS 纵深防御安全机制 (iOS Security Architecture)

Apple 构建了软硬件深度协同的纵深防御体系。进行 iOS 漏洞挖掘与逆向研究，必须深刻理解以下核心安全机制：

```
+-----------------------------------------------------------------------+
|                         App Layer (应用层)                             |
|   App Sandbox (沙盒) | Entitlements (权限凭证) | TCC (隐私授权控制)     |
+-----------------------------------------------------------------------+
|                      Runtime & Binary (运行时与二进制)                  |
|   Code Signing (强制代码签名) | AMFI | ASLR/PIE | PAC (指针认证码)      |
+-----------------------------------------------------------------------+
|                       XNU Kernel & Monitor (内核与监控层)              |
|   KTRR / CTRR | PPL (页保护层) | SPTM (安全页表监控器) & TXM (iOS 17+) |
+-----------------------------------------------------------------------+
|                      Hardware & Boot (硬件与安全启动链)                |
|   BootROM -> LLB -> iBoot -> Kernel | SEP (安全隔区) | Secure Boot    |
+-----------------------------------------------------------------------+
```

### 1. 安全启动链 (Secure Boot Chain) 与 SEP
- **Secure Boot Chain**：设备加电后，从固化在芯片只读内存中的 **BootROM (SecureROM)** 开始，逐级利用 RSA/ECDSA 公钥验证下一阶段（**LLB** -> **iBoot** -> **XNU Kernel**）的数字签名。一旦任一环节校验失败（除非存在如 `checkm8` 的 BootROM 硬件漏洞），启动即刻中止。
- **SEP (Secure Enclave Processor，安全隔区)**：独立于主应用处理器 (AP) 的协处理器，运行专用的 **sepOS**（基于 L4 微内核），拥有独立硬件 AES 引擎，负责处理 Touch ID / Face ID 生物特征、Keychain 硬件密钥派生与 Data Protection 文件系统密钥管理。即使 XNU 内核被完全攻破，攻击者也无法直接提取 SEP 内部的根密钥（UID / GID）。

### 2. 强制代码签名 (Mandatory Code Signing) 与 AMFI
- **Code Signing & CoreTrust**：iOS 要求所有可执行代码页在加载进内存执行前必须经过 Apple 信任链签名（`CMS Signature` + `CodeDirectory` 页哈希树）。内核中的 **CoreTrust** 驱动与用户态的 **`amfid` (Apple Mobile File Integrity)** 守护进程共同校验二进制签名与 **Entitlements（权限键值对）**。
- **W^X (Write XOR Execute)**：除了拥有特殊 JIT 权限（如移动端 Safari 的 WebContent 进程）的系统组件外，iOS 严格禁止内存页同时具备可写（Writable）与可执行（Executable）属性。

### 3. 应用沙盒 (App Sandbox / Seatbelt) 与数据保护
- **Sandbox (基于 TrustedBSD MAC 框架)**：第三方 App 运行在统一的 `mobile` (UID 501) 用户下，但每个 App 被分配独立的沙盒容器 `/var/mobile/Containers/Data/Application/<UUID>`，由内核扩展 `Sandbox.kext` 强制拦截越权文件访问、IPC 通信（Mach Ports）及硬件调用。
- **Data Protection（文件级硬件加密）**：结合用户锁屏密码（Passcode）与 SEP 硬件密钥，为沙盒内每个文件分配独立的 AES-256 密钥，分为 `Complete`、`CompleteUnlessOpen`、`CompleteUntilFirstUserAuthentication` 等保护等级。

### 4. 现代漏洞利用缓解机制 (Exploit Mitigations)
| 机制名称 | 引入版本 / 芯片 | 核心原理与防御目标 |
| :--- | :--- | :--- |
| **ASLR / KASLR** | iOS 4.3 / iOS 6 | 用户态与内核态地址空间布局随机化，防止硬编码 ROP 链攻击 |
| **KTRR / CTRR** | A10 (iPhone 7) / A12 | 硬件级内核文本只读区域 (Kernel Text Read-Only Region)，通过 MMU 硬件锁定内核代码段，彻底阻止修改内核代码与页表基址 |
| **PAC (Pointer Authentication)** | A12 (iPhone XS) | 利用 ARMv8.3-A 指针高位的闲置比特存储基于 QARMA 算法的加密签名（PAC），在函数返回 (`RETAB`) 或间接跳转 (`BLRAA`) 前硬件验证签名，强力防御 ROP / JOP |
| **PPL (Page Protection Layer)** | A12 (iOS 12~16) | 基于 APRR 硬件寄存器构建比内核（EL1）权限更高的页表管理层，即使攻击者获得任意内核读写（Kernel R/W），也无法修改用户态代码签名页表以注入未签名代码 |
| **SPTM & TXM** | A17 Pro / M3 (iOS 17+) | **Secure Page Table Monitor** 取代 PPL，运行在独立的极高特权执行环境（GL2），配合 **TXM (Trusted Execution Monitor)** 实施物理内存页表与代码签名的强隔离校验 |
| **BlastDoor & Lockdown Mode** | iOS 14 / iOS 16+ | 针对 iMessage 等零点击攻击入口引入的强沙盒解析服务（BlastDoor），以及关闭 JIT、限制复杂解析器的“锁定模式” |

---

## 二、iOS 越狱研究与演进 (Jailbreak & CoreTrust Research)

> “iOS 安全深入底层第一步：越狱架构与漏洞利用链研究！”

随着 iOS 15 引入 **Sealed System Volume (SSV，只读密封系统卷)**，现代越狱已从早期的 **Rootful**（挂载 `/` 为可读写）全面转向 **Rootless**（无根越狱，所有越狱环境与插件存放在 `/var/jb` 下），注射框架也由 `Cydia Substrate` / `Substitute` 演进为支持 PAC 的 **`ellekit`**。

### 1. 历代代表性开源越狱与持久化项目

| 项目名称 | 适用版本 / 架构 | 核心利用漏洞与技术特点 | 链接 |
| :--- | :--- | :--- | :--- |
| **Dopamine** | iOS 15.0 – 16.6.1 (A8–A16/M1/M2) | 现代最主流的开源 **Rootless** 越狱（opa334 开发），集成 `ellekit`、`Sileo`/`Zebra`，利用 `WeightBufs` / `kfd` 内核漏洞与 PPL 绕过 | [GitHub](https://github.com/opa334/Dopamine) |
| **TrollStore** | iOS 14.0 – 17.0 | 利用 Apple `CoreTrust` 证书链校验漏洞 (CVE-2022-46689 / CVE-2023-41991)，无需越狱即可**永久签名并赋予任意 Entitlements** 安装 IPA | [GitHub](https://github.com/opa334/TrollStore) |
| **palera1n** | iOS 15.0 – 18.x (A8–A11) | 基于 `checkm8` 硬件漏洞的现代半引导 (Semi-tethered) 越狱，支持 Rootless 与虚拟 Rootful | [GitHub](https://github.com/palera1n/palera1n) |
| **checkra1n** | iOS 12.0 – 14.8.1 (A5–A11) | 利用 BootROM 硬件级 UAF 漏洞 `checkm8` (CVE-2019-8900)，硬件不可修复 | [官网](https://checkra.in/) |
| **Fugu15** | iOS 15.0 – 15.4.1 (arm64e) | Linus Henze 在 OBTS 公开的完整开源越狱，包含 CoreTrust 绕过、内核漏洞与 PAC/PPL 绕过 | [GitHub](https://github.com/pinauten/Fugu15) |
| **Fugu14** | iOS 14.3 – 14.5.1 (arm64e) | 含 Untether（持久化完美越狱）利用链的开源越狱项目 | [GitHub](https://github.com/LinusHenze/Fugu14) |
| **Taurine** | iOS 14.0 – 14.8.1 | Odyssey 团队开发的 iOS 14 越狱，采用 `libhooker` 与 `Sileo` | [GitHub](https://github.com/Odyssey-Team/Taurine) |
| **unc0ver** | iOS 11.0 – 14.8 | Pwn20wnd 主导的经典越狱工具 | [GitHub](https://github.com/pwn20wndstuff/Undecimus) |
| **kfd (Kernel File Descriptor)** | iOS 16.0 – 16.6.1 | Felix Poulsen (p0up0u) 开源的物理页 UAF (PUAF) 内核任意读写利用框架 | [GitHub](https://github.com/felix-pb/kfd) |

---

## 三、代码混淆与加固对抗研究 (Code Obfuscation)

为保护核心算法并提高逆向分析成本，iOS 安全研究常涉及编译器级（LLVM Pass）与源码级混淆技术：

### 1. 编译器层混淆 (LLVM / OLLVM)
- **OLLVM (Obfuscator-LLVM)** / **Hikari (光)** / **Pluto-Obfuscator**：
  - **控制流平坦化 (Control Flow Flattening, `-mllvm -fla`)**：打破函数原有的基本块嵌套结构，用单一巨大的 `switch-case` 状态分发器统管所有基本块跳转。
  - **虚假控制流 (Bogus Control Flow, `-mllvm -bcf`)**：插入恒真/恒假的不透明谓词（Opaque Predicates）与垃圾指令块。
  - **指令替换 (Instruction Substitution, `-mllvm -sub`)**：将简单的算术逻辑运算替换为等价的多步复杂位运算。
  - **字符串加密 (String Encryption, `-mllvm -sobf`)**：将编译期静态字符串加密存储在数据段，在函数运行时栈上动态解密。
- **[HikariObfuscator/Hikari](https://github.com/HikariObfuscator/Hikari)** — 适配 Xcode / Swift / Objective-C 的经典开源 LLVM 混淆器。

### 2. 源码与符号层混淆工具
- **[netyouli/WHC_ConfuseSoftware](https://github.com/netyouli/WHC_ConfuseSoftware)** — 针对 iOS 项目的图形化源码混淆工具，支持自动修改类名、方法名、属性名及插入垃圾代码以应对机器审核与静态逆向。
- **[2621532542/iOS_NQConfuseTool](https://github.com/2621532542/iOS_NQConfuseTool)** — iOS 项目符号与资源特征混淆工具。
- **[Polidea/SiriusObfuscator](https://github.com/Polidea/SiriusObfuscator)** — 基于 Clang AST 的 Swift 与 Objective-C 符号重命名混淆工具。

---

## 四、逆向分析与漏洞研究项目 (Reverse Engineering & Exploit Research)

- **[yahibo/iOSReverse](https://github.com/yahibo/iOSReverse)** — iOS 逆向工程实战专题记录（重签名、动态库注入、Frida/Cycript 调试）。
- **[ivRodriguezCA/RE-iOS-Apps](https://github.com/ivRodriguezCA/RE-iOS-Apps)** — 循序渐进的 iOS App 逆向工程与 ARM64 汇编分析英文教程。
- **[TinToSer/ios-RCE-Vulnerability](https://github.com/TinToSer/ios-RCE-Vulnerability)** — 针对 iOS 应用远程代码执行（RCE）漏洞（如热更新、JSBridge、动态下发补丁被劫持）的研究与复现。
- **[MTJailed/FWLR](https://github.com/MTJailed/FWLR)** — iOS 固件底层分析与安全研究工具集。
- **[NotSoEthical/iOS-Security-Research](https://github.com/NotSoEthical/iOS-Security-Research)** — iOS 安全机制与漏洞利用研究笔记。
- **[PigPRS/SafeSwiftDemo](https://github.com/PigPRS/SafeSwiftDemo)** — Swift 语言下的客户端安全编码与防逆向演示项目。
- **[Naville/WTFJH](https://github.com/Naville/WTFJH)** — 全面记录 Objective-C 方法调用的底层黑盒 Trace 框架。
