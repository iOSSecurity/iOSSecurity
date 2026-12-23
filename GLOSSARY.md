# iOS 安全核心术语表 (iOS Security Glossary — 100+ 核心词条)

> [⬅️ 返回主目录](./README.md)

本术语表系统收录了 iOS 安全测试、逆向工程、白盒代码审计、隐私合规、客户端加固、法证取证与底层内核硬件研究领域中的 **100+ 个中英文核心专业术语**，按字母分区排列，方便快速检索与跳转关联专题手册。

---

## A – C

| 术语 | 全称 / 中文名 | 核心释义与关联模块 |
| :--- | :--- | :--- |
| **AAPCS64** | ARM 64-bit Procedure Call Standard | ARM64 函数调用约定（`X0`–`X7` 传参、`X29=FP`、`X30=LR`），详见 [ARM64 与 PAC 速查](./05-iOS开发基础/arm64-and-pac-cheatsheet.md) |
| **AMFI** | Apple Mobile File Integrity | iOS/macOS 强制代码签名验证子系统（由内核扩展与用户态 `amfid` 组成），负责校验可执行代码签名与 Entitlements |
| **APFS** | Apple File System | Apple 现代加密文件系统，原生支持文件级独立密钥（Data Protection）与只读快照（SSV） |
| **APRR** | Access Permission Restriction Register | Apple 芯片私有内存权限切换寄存器，用于实现 PPL 与安全高速 JIT 权限切换 |
| **ARC** | Automatic Reference Counting | Objective-C/Swift 编译期自动引用计数内存管理机制，减少 UAF 与内存泄露 |
| **ASLR / KASLR** | (Kernel) Address Space Layout Randomization | 用户态与内核态地址空间布局随机化，通过每次启动随机化加载偏移 (`slide`) 防御硬编码地址攻击 |
| **ATS** | App Transport Security | iOS 9 起默认启用的强制 HTTPS (TLS 1.2+) 网络安全策略，配置位于 `Info.plist` 的 `NSAppTransportSecurity` |
| **ATT** | App Tracking Transparency | iOS 14.5+ 引入的应用追踪透明度框架，访问 IDFA 或跨应用追踪前必须弹窗征得用户同意，详见 [隐私合规指南](./02-iOS安全测试/privacy-compliance-guide.md) |
| **`audit_token_t`** | 内核不可伪造审计令牌 | XNU 内核为每条 Mach/XPC 消息附加的进程身份结构体（含 `pidversion`），用于替代易遭竞争攻击的 PID 校验，详见 [XNU 与 XPC 安全指南](./03-iOS安全研究/xnu-and-ipc-internals.md) |
| **AWDL** | Apple Wireless Direct Link | Apple 私有低延迟点对点 Wi-Fi 协议，支撑 AirDrop、AirPlay 与隔空投送 |
| **Bitcode** | LLVM 中间表示位码 | 早期 Xcode 支持上传 LLVM IR 供 Apple 二次编译优化的机制，**已于 Xcode 14 正式废弃** |
| **BlastDoor** | iMessage 强隔离沙盒解析服务 | iOS 14 引入的独立低权限沙盒进程，用于在消息进入主系统前安全解析不可信媒体与附件 |
| **BLE** | Bluetooth Low Energy（低功耗蓝牙） | 支撑 AirTag / Find My / 连续互通 (Continuity) 广播的近场通信协议栈 |
| **BootROM** | SecureROM (只读安全引导内存) | 固化在 Apple 芯片只读掩膜 ROM 中的第一阶段引导代码，是整个硬件安全启动链的信任根 |
| **BTI** | Branch Target Identification | ARMv8.5-A 硬件控制流保护指令，限制间接跳转只能落入带有 `BTI` 标记的合法指令目标，防御 JOP |
| **CFF / BCF** | Control Flow Flattening / Bogus Control Flow | LLVM (OLLVM) 两大核心代码混淆技术：控制流平坦化与虚假控制流，用于对抗 IDA/Ghidra 静态反编译 |
| **Chained Fixups** | `LC_DYLD_CHAINED_FIXUPS` | iOS 15+ 引入的现代 Mach-O 重定位与符号绑定链表格式，集成 `arm64e` PAC 指针签名信息，详见 [Mach-O 与 dyld4 解析](./05-iOS开发基础/macho-and-dyld4-internals.md) |
| **CoreData** | Apple 对象图持久化框架 | iOS 常用本地数据管理框架（底层多为 SQLite），默认不加密，存储敏感数据需结合加密或文件保护级别 |
| **CoreTrust** | Apple 核心信任代码签名引擎 | 内核及 TXM 中用于校验二进制 CMS 证书链与 Apple 根信任锚的组件 |
| **CryptoKit** | Apple 现代密码学框架 | iOS 13+ 官方 Swift 密码学库，原生提供 `AES.GCM`、`ChaChaPoly`、`SHA256`、`Curve25519` 与 `SecureEnclave` 封装 |

---

## D – I

| 术语 | 全称 / 中文名 | 核心释义与关联模块 |
| :--- | :--- | :--- |
| **Data Protection** | 文件级硬件数据保护 | 结合用户锁屏密码与 SEP 硬件密钥对沙盒内每个文件实施 AES-256 加密的分级保护机制 (`NSFileProtectionKey`) |
| **DFU Mode** | Device Firmware Update 模式 | 直接由芯片 BootROM 接管、不加载 iBoot 与操作系统的底层硬件刷机模式，常用于彻底重置受感染设备 |
| **dSYM** | Debug Symbols File | Xcode 编译生成的调试符号包，包含机器码地址到源码文件名/行号的映射（通过 `LC_UUID` 匹配） |
| **dyld / dyld4** | The Dynamic Link Editor | Apple 平台动态链接器，负责在 `main()` 前映射共享缓存、加载动态库、执行重定位并触发 `+load` 与静态构造函数 |
| **dyld_shared_cache** | 动态库共享缓存 | iOS 将几乎全部系统动态库预链接合并的巨型镜像缓存，可使用 `blacktop/ipsw` 提取分析 |
| **EMTE** | Enhanced Memory Tagging Extension | Apple Silicon 同步增强型硬件内存标记扩展，与 **MIE** 结合实时阻断越界读写与 UAF |
| **Entitlements** | 权限声明凭证 | 嵌入在代码签名超块中的受信任 XML 键值对，决定应用拥有的系统级特权（如 `get-task-allow`、`keychain-access-groups`） |
| **Exclaves** | 微内核级硬件隔离飞地 | 现代 Apple Silicon 将摄像头/麦克风隐私控制与核心组件剥离出 XNU 宏内核的隔离架构 |
| **FairPlay DRM** | Apple App Store 加密壳 | App Store 分发时自动对主二进制代码页施加的加密保护（对应 Mach-O `LC_ENCRYPTION_INFO_64` 的 `cryptid = 1`） |
| **Fat Binary** | Universal Binary（通用多架构二进制） | 通过 `FAT_MAGIC` 头封装多个 CPU 架构切片（如 `x86_64` + `arm64`）的 Mach-O 容器 |
| **Find My Network** | Apple 离线众包查找网络 | 基于滚动 BLE 公钥与端到端加密的全球众包定位网络，支持 AirTag 与离线 Apple 设备找回 |
| **fishhook** | PLT/GOT 符号表重绑定 Hook | Meta 开源的经典 C 函数 Hook 库，通过修改 Mach-O `__la_symbol_ptr`/`__got` 指针表劫持外部动态库函数调用 |
| **Frida** | 动态二进制插桩框架 | 业界主流运行时分析工具，支持通过 JavaScript 实时观测 ObjC/Swift/C 函数行为，详见 [Frida 合规观测集](./02-iOS安全测试/frida-audit/README.md) |
| **Gigacage** | WebKit 大地址隔离笼 | JavaScriptCore 将不可信 JS 数组缓冲区限制在独立巨型虚拟地址区间内的隔离机制，防止越界破坏敏感元数据 |
| **GXF** | Guarded Execution Framework | Apple Silicon 私有硬件特权扩展框架，提供超越内核（EL1）的 **GL2** 等受保护执行级别以运行 SPTM/TXM |
| **HTTPCookie (`Secure`/`HttpOnly`)** | 安全会话 Cookie 属性 | 控制 Cookie 仅在 HTTPS 通道传输且禁止前端 JS 读取的必备会话安全属性 |
| **iBoot** | Apple 第二阶段安全引导程序 | 紧随 BootROM/LLB 之后运行的引导程序，负责验证并加载 XNU `kernelcache` 与安全监控器 |
| **IDFA / IDFV** | Identifier for Advertisers / Vendors | 广告标识符（受 ATT 严格管控）与开发商标识符（同一开发者旗下应用共享） |
| **iLEAPP** | iOS Logs, Events, And Plists Parser | 开源 iOS 电子取证解析框架，可自动化解析备份与文件系统中的数百种数据库与日志，详见 [取证应急指南](./07-iOS病毒分析/forensics-and-incident-response.md) |
| **Inline Hook** | 内联指令补丁 Hook | 直接覆写目标函数入口数条 ARM64 指令为跳转跳板的底层 Hook 技术（如 `ellekit`/`Dobby`/`Substrate`） |
| **IOUserClient** | I/O Kit 内核驱动用户态接口 | 暴露给用户态进程通过 `IOConnectCallMethod` 访问内核硬件驱动的 C++ 类，历史上是内核提权高发审计面 |
| **IPA** | iOS App Store Package | iOS 应用安装包格式，本质为包含 `Payload/<AppName>.app/` 目录的 ZIP 压缩归档 |
| **IPSW** | iPhone Software Firmware | Apple 官方固件升级镜像包，内含加密/解密后的系统根文件系统、引导程序与 `kernelcache` |
| **ITSAppUsesNonExemptEncryption** | App Store 出口加密合规声明键 | `Info.plist` 键值，用于向 Apple 申报 App 是否使用超出标准 HTTPS/系统 API 豁免范围的自定义加密算法 |

---

## J – O

| 术语 | 全称 / 中文名 | 核心释义与关联模块 |
| :--- | :--- | :--- |
| **JBIG2** | 无损/有损二值图像压缩标准 | 历史上因复杂解码逻辑引发经典零点击漏洞 `FORCEDENTRY` (`CVE-2021-30860`) 的图像格式 |
| **JSBridge** | JavaScript 与原生交互桥 | `WKWebView` 通过 `WKScriptMessageHandler` 向 H5 暴露原生能力的通信机制，未校验域名白名单时极易引发高危越权 |
| **`kalloc_type` / `kalloc_data`** | XNU 类型隔离内核堆分配器 | iOS 15 引入的按数据类型强隔离且将纯数据与含指针结构体彻底分离的内核分配器，大幅抬高内核 UAF 利用门槛 |
| **Kernelcache** | 预链接内核镜像 | 包含 XNU 内核本体及所有预链接系统内核扩展 (`kext`) 的压缩/加密内核启动镜像 |
| **Keychain** | 钥匙串服务 | iOS 系统级加密数据库，依托 SEP 硬件密钥安全存储密码、Token、证书与加密私钥 |
| **KTRR / CTRR** | Kernel / Configurable Text Read-Only Region | Apple 芯片硬件级 MMU 锁定机制，确保内核代码段与关键只读数据在硬件层不可被修改 |
| **LAContext** | LocalAuthentication 认证上下文 | 负责调用 Face ID / Touch ID / 锁屏密码的系统类，高敏场景需配合 `SecAccessControl` 绑定 Keychain 密钥 |
| **`libpas`** | WebKit 现代内存安全分配器 | 替代传统 bmalloc 的类型感知隔离堆分配器，提升 Safari / WebContent 渲染进程内存安全性 |
| **LLB** | Low-Level Bootloader | 早期 Apple 设备引导链中位于 BootROM 与 iBoot 之间的底层引导阶段（现代芯片已合并至 iBoot1） |
| **Lockdown Mode** | 锁定模式 | iOS 16+ 面向高风险用户的一键极致减面防护模式（关闭 Safari JIT、屏蔽未知附件与锁屏 USB） |
| **Mach-O** | Mach Object | macOS / iOS 平台可执行文件、动态库、内核与目标文件的标准二进制格式，详见 [Mach-O 深度解析](./05-iOS开发基础/macho-and-dyld4-internals.md) |
| **Mach Port** | Mach 进程间通信端口 | XNU 底层单向受保护消息队列，进程通过 Send / Receive / Send-Once 权限句柄实现系统级 IPC |
| **MASVS / MASTG** | Mobile Application Security Verification Standard / Testing Guide | OWASP 制定的全球权威移动应用安全验证标准与测试指南，详见 [02-iOS安全测试](./02-iOS安全测试/README.md) |
| **Method Swizzling** | Objective-C 方法交换 | 利用 ObjC Runtime 动态交换两个 `SEL` 对应的 `IMP` 函数指针的技术 |
| **MIE** | Memory Integrity Enforcement | Apple 最新一代软硬件协同全天候内存完整性强制防御体系（同步 EMTE + 安全分配器 + 标记防侧信道），详见 [安全缓解演进](./03-iOS安全研究/security-mitigations-deep-dive.md) |
| **MIG** | Mach Interface Generator | 根据 `.defs` 定义自动生成 Mach IPC 序列化/反序列化 C 代码的工具，其内存与端口引用计数规则极其复杂 |
| **MobileProvision** | Provisioning Profile (`embedded.mobileprovision`) | 由 Apple 签名的 CMS 描述文件，绑定证书、App ID、设备列表与 Entitlements |
| **mTLS** | Mutual TLS（双向证书认证） | 除客户端校验服务端证书外，服务端也校验客户端 `.p12` 证书的高安全通信模式 |
| **MVT** | Mobile Verification Toolkit | 国际特赦组织开源的 iOS/Android 商业间谍软件（如 Pegasus）取证与 IOC 检测工具 |
| **Name Mangling** | 名称修饰 | Swift/C++ 编译器将模块名、类型、参数和泛型信息编码进底层符号名的机制（可用 `swift-demangle` 还原） |
| **NSKeyedUnarchiver** | Foundation 对象反序列化类 | 若未启用 `requiresSecureCoding = true` 反序列化不可信数据，可能导致恶意对象构造与逻辑破坏 |
| **NSPinnedDomains** | Apple 官方证书公钥固定配置 | iOS 14+ 支持在 `Info.plist` 中声明 SPKI SHA-256 公钥哈希白名单的原生 SSL Pinning 机制 |
| **NSPredicate** | 内存过滤与 CoreData 查询条件类 | 若直接通过字符串插值拼接外部输入构造 `format:`，可能引发谓词逻辑注入 |
| **NSSecureCoding** | 安全归档序列化协议 | 要求反序列化调用方显式声明预期类白名单以防御对象替换攻击的 Foundation 协议 |
| **OLLVM** | Obfuscator-LLVM | 基于 LLVM 编译中间表示 (IR) 实施控制流平坦化、虚假控制流与指令替换的开源代码混淆框架 |

---

## P – S

| 术语 | 全称 / 中文名 | 核心释义与关联模块 |
| :--- | :--- | :--- |
| **PAC** | Pointer Authentication Code（指针认证码） | ARMv8.3-A (`arm64e`) 硬件安全特性，在指针高位嵌入加密签名并在返回/跳转前验证，强力阻断 ROP/JOP |
| **PAN** | Privileged Access Never | ARMv8.1-A 硬件安全特性，禁止特权内核态代码意外直接解引用用户态内存地址 |
| **PCC** | Private Cloud Compute（私有云计算） | Apple Intelligence 的端云协同加密计算平台，基于定制 Apple Silicon、无状态处理与公开可验证镜像 |
| **PIE** | Position Independent Executable | 位置无关可执行文件编译标志 (`MH_PIE`)，是操作系统对主程序启用 ASLR 随机化的必要前提 |
| **PPL** | Page Protection Layer（页保护层） | iOS 12–16 (A12+) 基于 `APRR` 寄存器保护内核与用户态代码签名页表的安全层（后由 SPTM 取代） |
| **PQ3** | iMessage 后量子端到端加密协议 | Apple 于 2024 年推出的 Level 3 后量子加密协议（经 USENIX Security 2025 形式化验证），提供抗量子初始密钥交换与持续重协商 |
| **PrivacyInfo.xcprivacy** | Apple Privacy Manifest（隐私清单） | 2024 年起强制要求 App 与三方 SDK 声明数据采集、追踪域名及 Required Reason API 合法用途的 Plist 文件 |
| **QUIC (HTTP/3)** | 基于 UDP 的现代传输层协议 | 绕过传统 TCP HTTP 代理的常见协议，在 iOS 流量审计中需借助 `rvictl` 或阻断 UDP 443 回退验证 |
| **RASP** | Runtime Application Self-Protection | 应用运行时自我保护技术，在客户端集成环境感知、完整性校验与风控上报能力，详见 [08-iOS安全产品](./08-iOS安全产品/README.md) |
| **Required Reason API** | Apple 受限原因隐私 API | 5 大类易被滥用于设备指纹追踪的系统 API（文件时间戳、开机时间、磁盘空间、键盘、UserDefaults），必须声明合法用途码 |
| **Rootless Jailbreak** | 无根越狱 | 适配 iOS 15+ 只读密封系统卷 (SSV) 的现代越狱模式，不修改根目录 `/`，所有越狱文件存放于 `/var/jb` |
| **RPAC** | Return / Pointer Authentication 子系统 | 负责控制流与关键数据指针硬件认证的核心安全逻辑模块 |
| **RTKit** | Apple 实时协处理器操作系统 | 运行在显示、音频、基带等外设协处理器上的嵌入式固件内核 |
| **`rvictl`** | Remote Virtual Interface Control | Xcode 内置命令行工具，通过 USB 将 iOS 设备底层网络接口映射为 Mac 上的 `rvi0` 供 Wireshark 抓包 |
| **Sandbox (Seatbelt)** | 应用沙盒隔离 | 基于 TrustedBSD MAC 框架 (`Sandbox.kext`) 的强制访问控制，将每个 App 限制在独立 UUID 数据容器与授权能力内 |
| **SARIF** | Static Analysis Results Interchange Format | OASIS 标准的静态代码分析结果 JSON 格式（v2.1.0），可直接上传 GitHub Code Scanning 展示告警 |
| **SAST** | Static Application Security Testing | 静态应用安全测试（白盒源码审计），代表工具如 Semgrep、CodeQL、本仓库 [`ios_sast_scan.py`](./06-iOS代码审计/scripts/ios_sast_scan.py) |
| **SBOM** | Software Bill of Materials（软件物料清单） | 记录应用引入的全部第三方组件与版本号（来自 `Podfile.lock` / `Package.resolved`），支撑供应链漏洞应急响应 |
| **SDL** | Security Development Lifecycle | 软件安全开发生命周期，将安全评审、SAST、二进制体检与动态验收前置嵌入研发全流程 |
| **SEP** | Secure Enclave Processor（安全隔区） | 独立于主 CPU 的安全协处理器，运行 `sepOS`，负责生物特征比对、Passcode 防爆破与硬件根密钥管理 |
| **SPKI** | Subject Public Key Info | X.509 证书中封装公钥算法与公钥字节的结构，用于比整个证书更稳健的公钥固定 (Public Key Pinning) |
| **SPTM** | Secure Page Table Monitor（安全页表监控器） | 运行于硬件 GL2 特权级（高于 XNU 内核）的现代页表与内存重类型仲裁器，取代旧版 PPL |
| **SQLCipher** | SQLite 透明全库加密扩展 | 为 iOS 本地 SQLite 数据库提供 AES-256 页级加密的主流开源方案 |
| **SSV** | Sealed System Volume（密封系统卷） | iOS 15+ 引入的加密哈希树只读系统分区，系统文件一旦被篡改将无法通过启动校验 |
| **Stack Canary** | 栈溢出保护金丝雀 (`___stack_chk_guard`) | 在函数栈帧返回地址前插入随机校验值并在函数返回前比对，防止经典栈缓冲区溢出覆盖 `LR` |
| **SwiftPM** | Swift Package Manager | Apple 官方 Swift 依赖管理工具，通过 `Package.resolved` 锁定依赖版本与校验哈希 |
| **`sysdiagnose`** | iOS 系统级综合诊断归档 | 包含进程快照、`Shutdown.log`、崩溃报告 (`.ips`) 与网络状态的官方诊断包，是无越狱应急取证核心数据源 |

---

## T – Z

| 术语 | 全称 / 中文名 | 核心释义与关联模块 |
| :--- | :--- | :--- |
| **TBI** | Top Byte Ignore（高字节忽略） | ARM64 硬件特性：MMU 地址翻译时忽略 64 位虚拟地址的最高 8 比特，为软件标签与 **EMTE 内存标记**提供存储位 |
| **TCC** | Transparency, Consent, and Control | Apple 隐私授权框架（`tccd` 守护进程），统一管理应用对相册、相机、麦克风、通讯录、定位等隐私资源的访问许可 |
| **Tightbeam** | Apple Exclaves 隔离通信 IPC | 现代 Apple Silicon 上 XNU 与 Exclaves 隔离飞地之间使用的最小化强类型通信框架 |
| **TXM** | Trusted Execution Monitor（可信执行监控器） | 与 SPTM 协同工作的隔离监控层，接管代码签名验证（CoreTrust）、Entitlements 与信任缓存校验 |
| **Universal Links** | 通用链接 | 基于 HTTPS 域名双向验证（`apple-app-site-association`）的安全深度链接机制，防止传统自定义 URL Scheme 劫持 |
| **URLCache** | Foundation HTTP 响应缓存 | 默认会将部分 HTTPS 响应报文落盘至 `Library/Caches/<BundleID>/Cache.db`，敏感接口须禁用缓存 |
| **VMP** | Virtual Machine Protection（代码虚拟化保护） | 将核心原生机器码编译为私有自定义字节码并在运行时由内嵌解释器执行的高强度商业加固技术 |
| **W^X** | Write XOR Execute | 内存安全基本原则：任何内存页严禁同时具备可写 (`W`) 与可执行 (`X`) 权限 |
| **WBC** | White-Box Cryptography（白盒密码） | 将对称加密密钥融入大型混淆查找表中的密码工程技术，防止攻击者从内存 Dump 中直接提取原始密钥 |
| **XCFramework** | Apple 官方多架构二进制分发包 | 支持将真机与模拟器架构、数字签名及 `PrivacyInfo.xcprivacy` 统一打包的现代 SDK 分发格式 |
| **XNU** | X is Not Unix | Apple 操作系统的混合内核，结合了 Mach 微内核（IPC/调度/虚拟内存）、BSD 子系统（POSIX/网络/文件系统）与 I/O Kit 驱动框架 |
| **XPC** | Cross-Process Communication | 构建在 Mach IPC 之上的 Apple 现代化跨进程服务通信框架（`libxpc` / `NSXPCConnection`），详见 [XNU 与 XPC 安全指南](./03-iOS安全研究/xnu-and-ipc-internals.md) |
| **`xzone malloc`** | 现代用户态类型隔离堆分配器 | iOS 17+ 引入的用户态安全堆分配器，与内核 `kalloc_type` 理念一脉相承，防御跨类型 UAF 利用 |
