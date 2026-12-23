# iOS 安全工程师面试高频题库与权威认证路径指南

> [⬅️ 返回 01-iOS安全资源](./README.md) | [🗺️ 学习路线图 (L1 → L4)](../03-iOS安全研究/learning-roadmap.md) | [🏠 返回主目录](../README.md)

本指南面向准备**移动安全工程师、iOS 客户端安全架构师、AppSec / 逆向分析岗位**面试与职业进阶的从业者，精选 **28 道大厂高频深度面试题及核心答点**，并梳理国内外权威移动安全认证路径。

---

## 一、应用层安全测试与隐私合规（基础必考）

**Q1：iOS 沙盒目录中哪些位置最容易发生敏感数据泄露？如何系统排查？**
- **答点**：重点检查 `/var/mobile/Containers/Data/Application/<UUID>/` 下的 `Library/Preferences/*.plist`（`NSUserDefaults`）、`Documents/`（尤其开启 `UIFileSharingEnabled` 时）、`Library/Caches/<BundleID>/Cache.db`（`NSURLCache` 响应落盘）、`Library/SplashBoard/Snapshots/`（退后台截屏）以及 SQLite/Realm 数据库与 Keychain。

**Q2：Keychain 的 `kSecAttrAccessible` 属性有哪些常见安全误用？`ThisDeviceOnly` 的意义是什么？**
- **答点**：严禁使用已废弃且锁屏仍可读取的 `kSecAttrAccessibleAlways*`；应根据业务是否需后台运行选用 `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` 或 `AfterFirstUnlockThisDeviceOnly`；`ThisDeviceOnly` 确保凭据不随加密备份或 iCloud Keychain 迁移到其他设备。

**Q3：为什么仅调用 `LAContext.evaluatePolicy` 判断 `success == true` 存在生物识别认证缺陷？如何正确设计？**
- **答点**：布尔回调与后端凭据脱节，易在运行态被篡改逻辑分支绕过。正确方案是将访问凭据或非对称签名私钥存入 Keychain 并绑定 `SecAccessControlCreateWithFlags(..., .biometryCurrentSet)`，由 **SEP 安全隔区**完成生物验证后才在硬件层释放密钥或执行签名。

**Q4：ATS (`App Transport Security`) 与 SSL Pinning 有什么区别？现代 iOS 推荐如何实现证书绑定？**
- **答点**：ATS 仅保证强制使用符合标准（TLS 1.2+）且由系统信任 CA 签发的 HTTPS，但无法抵御用户主动安装受信任代理根证书的 MITM；SSL Pinning 将服务端证书或 **SPKI 公钥哈希**固定在客户端。iOS 14+ 推荐直接在 `Info.plist` 使用 Apple 原生 **`NSPinnedDomains`** 并配置主备双 SPKI 公钥哈希。

**Q5：`WKWebView` 常见的三类高危安全漏洞及防御方式？**
- **答点**：① 开启 `allowFileAccessFromFileURLs` 导致本地 HTML 跨域窃取沙盒文件（必须关闭）；② JSBridge 未校验 `message.frameInfo.isMainFrame` 与 `securityOrigin.host` 白名单导致恶意页面越权调用原生能力；③ `evaluateJavaScript` 字符串拼接未做 `JSONSerialization` 转义导致 DOM XSS。

**Q6：Apple `PrivacyInfo.xcprivacy` 隐私清单审计的核心要点是什么？**
- **答点**：核查 `NSPrivacyTracking` 与 ATT 授权一致性、`NSPrivacyTrackingDomains` 是否完整、`NSPrivacyCollectedDataTypes` 与隐私营养标签一致、以及 5 大类 **Required Reason API**（文件时间戳、开机时间、磁盘空间、键盘、UserDefaults）是否声明合法原因码且未被用于隐蔽设备指纹。

---

## 二、Mach-O、Runtime、ARM64 与 Hook 底层原理（中高级核心）

**Q7：为什么 Objective-C 二进制即使 Strip 了符号表，依然能用 `class-dump` / `ipsw` 还原全部类名和方法名？**
- **答点**：Objective-C 依赖动态消息派发 (`objc_msgSend`) 与运行时反射，编译器必须在 Mach-O 的 `__DATA,__objc_classlist`、`__TEXT,__objc_methname`、`__TEXT,__objc_classname` 等元数据节中保留完整的类结构、Selector 与方法签名供 `libobjc` 启动加载。

**Q8：简述 `dyld4` 加载可执行文件到 `main()` 之间的关键执行时序，这对安全对抗有什么意义？**
- **答点**：内核 `execve` 验签并应用 ASLR → `dyld` 映射 `dyld_shared_cache` 与 `LC_LOAD_DYLIB` → 执行 `LC_DYLD_CHAINED_FIXUPS` 重定位与 PAC 签名并锁定 `__DATA_CONST` 为只读 → 触发 `libobjc` 注册类 → 依次调用 **`+load` 方法** → 执行 **`__mod_init_func` C++ 静态构造函数** → 进入 `main()`。由于 `+load` 和 `constructor` 早于 `main()`，常成为反调试初始化与动态库注入对抗的第一战场。

**Q9：对比 Method Swizzling、`fishhook` (PLT/GOT Hook)、Inline Hook 与硬件异常 Hook 的原理与优缺点。**
- **答点**：
  - **Method Swizzling**：改 ObjC `IMP` 指针，仅限 ObjC 方法，易被 `dladdr` 检测所属镜像；
  - **`fishhook`**：解析 Mach-O 间接符号表重绑定 `__la_symbol_ptr` / `__got`，仅能 Hook 跨模块导入的外部 C 函数；
  - **Inline Hook**：覆写函数入口 ARM64 机器码为跳板指令，可 Hook 任意内部 C/Swift 函数，但会改变 `__TEXT` 段内存校验和；
  - **硬件断点 / Mach 异常 Hook**：利用硬件断点寄存器与异常端口劫持寄存器，不改 `__TEXT` 一字节可绕过 CRC 校验，但受限于硬件断点数量。

**Q10：在 ARM64 逆向调试 (`lldb`) 中，如何在 Objective-C 方法与 Swift 方法入口快速查看 `self` 和参数？**
- **答点**：ObjC 遵循 AAPCS64，`X0 = self`、`X1 = _cmd (SEL)`、`X2~X7` 为显式参数（`po $x0`、`p (char *)$x1`）；Swift 方法中 `self` 上下文通常位于 **`X20`**，显式参数从 `X0` 开始，`X21` 用于 `swifterror`。

**Q11：`arm64e` 下 `PACIBSP`、`RETAB`、`BLRAA` 指令分别做什么？PAC 如何防御 ROP/JOP？**
- **答点**：`PACIBSP` 在函数入口用 `SP` 和硬件密钥为返回地址 `LR` 生成高位加密签名；`RETAB` 返回前验签，若栈溢出篡改了 `LR` 则验签失败破坏指针高位触发崩溃；`BLRAA` 在间接调用函数指针/虚表前先验签，强力阻断 JOP。

**Q12：PIE、Stack Canary、ARC、FairPlay 加密分别对应 Mach-O 中的什么特征？如何快速检查？**
- **答点**：PIE 对应 `mach_header_64.flags` 中的 `MH_PIE (0x200000)`；Stack Canary 对应 `___stack_chk_guard` 符号；ARC 对应 `_objc_release`/`swift_release` 符号；FairPlay 对应 `LC_ENCRYPTION_INFO_64` 的 `cryptid != 0`（可用 `otool`/`rabin2` 或本仓库 `ipa_audit.py` 一键检查）。

---

## 三、代码加固、反逆向与架构安全（高级/架构师）

**Q13：iOS 应用加固与 Android 加固的本质区别是什么？为什么 iOS 无法像 Android 那样做整体“加密壳运行期解密加载”？**
- **答点**：iOS 强制实行 **Code Signing + W^X（写执行互斥）** 与 App Store FairPlay 二次签名审核，禁止普通 App 动态分配可写可执行内存或热下发未签名原生机器码。因此 iOS 加固主要在**编译期（LLVM Pass 混淆/字符串加密/VMP）**与**运行时自保护 SDK (RASP + 白盒加密)** 完成。

**Q14：为什么在客户端反调试中直接调用 `ptrace(PT_DENY_ATTACH, ...)` 很容易被绕过？蓝队如何增强？**
- **答点**：直接调用导出符号 `ptrace` 极易被 `fishhook` 或符号断点拦截。蓝队可通过内联汇编 **`SVC #0x80`（`X16 = 26`）** 直接陷入内核系统调用，结合 `sysctl(P_TRACED)`、多点异步检测及服务端风控联动（分级限流而非单一弹窗闪退）提升对抗强度。

**Q15：在企业项目中引入 LLVM/OLLVM 混淆时，如何避免包体积暴增、启动变慢和线上崩溃栈无法还原？**
- **答点**：严禁无差别全局混淆，应通过注解或配置**仅对核心加签/加密/风控静态库定向开启**；严格验收包体积增量（< 8%–15%）与冷启动耗时（< 100ms）；保留完整 `.dSYM` 与混淆符号映射表对接崩溃分析平台。

---

## 四、XNU 内核、XPC 与现代 Apple Silicon 缓解机制（专家级）

**Q16：为什么 XPC 服务端绝不能通过 `xpc_connection_get_pid()` 校验客户端身份？正确做法是什么？**
- **答点**：PID 存在 `execve` / 进程退出后的 **PID 复用竞争漏洞 (PID Reuse Race)**；必须使用内核为每条跨进程消息不可伪造附加的 **`audit_token_t`** 结合 `SecCodeCheckValidityWithErrors` 原子校验客户端代码签名 Requirement 与特定 Entitlement。

**Q17：解释 `kalloc_type` / `xzone malloc`、PPL → SPTM/TXM、Exclaves 以及 MIE (EMTE) 分别解决了什么核心威胁？**
- **答点**：
  - **`kalloc_type` / `xzone malloc`**：按数据类型隔离堆内存并分离数据与指针结构体，大幅遏制跨类型 UAF 堆喷；
  - **SPTM (GL2) & TXM (GL0)**：将页表修改仲裁与代码签名校验从 XNU 内核抽离至超越 EL1 的硬件保护特权层，即便内核失陷也无法映射未签名可执行页；
  - **Exclaves**：将核心隐私外设控制迁出宏内核实现微内核飞地隔离；
  - **MIE + 同步 EMTE**：硬件同步内存标记 + 标记防侧信道，直接从硬件层实时捕获越界读写与 UAF。

**Q18：无越狱前提下，怀疑 iPhone 遭遇商业间谍软件入侵，标准的应急取证步骤是什么？**
- **答点**：切勿立刻重启（保留易失态）→ 开启飞行模式 → 采集 `sysdiagnose`（提取 `Shutdown.log`、进程与 `.ips` 崩溃日志）并创建**加密本地备份** → 使用 **`MVT`** 对照 STIX2 IOC 扫描并配合 **`iLEAPP`** 核查 `DataUsage.sqlite`/`sms.db`/`TCC.db` → 确认入侵后进入 DFU 模式重刷官方固件（不恢复旧备份）、轮换全部凭据并开启 **Lockdown Mode**。

---

## 二、主流移动与 iOS 安全权威认证路径

| 认证名称 | 颁发机构 | 含金量与考察重点 | 适用阶段 |
| :--- | :--- | :--- | :---: |
| **OSMR** *(OffSec macOS Researcher)* | OffSec | **高实操含金量**：专注 macOS/Apple 生态二进制分析、代码签名、TCC、XPC、沙盒与底层安全机制 | L3 – L4 |
| **GMOB** *(GIAC Mobile Device Security Analyst)* | SANS / GIAC | 体系化考察 iOS & Android 应用渗透测试、移动网络抓包、逆向分析与企业移动管理 (MDM) | L1 – L2 |
| **eMAPT** *(Mobile Application Penetration Tester)* | INE Security | 实战导向移动应用安全测试认证，要求独立完成移动客户端渗透评估并编写专业报告 | L1 – L2 |
| **CMPen - iOS** *(Certified Mobile Pentester - iOS)* | The SecOps Group | 专注 iOS 客户端应用安全测试（OWASP MASVS 实践）的高性价比专项实战认证 | L1 – L2 |
| **CISP-PTE / CISP-PTS** | 中国信息安全测评中心 | 国内政企、金融、安全服务商广泛认可的渗透测试与安全合规从业资质 | 国内企事业合规 |
