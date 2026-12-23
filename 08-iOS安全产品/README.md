# 08 - iOS 安全加固与商业防护产品 (iOS Security Products & Hardening)

> [⬅️ 返回主目录](../README.md) | [📊 加固选型与验收指南](./hardening-evaluation-guide.md) | [🌀 LLVM / OLLVM 编译器混淆](./ollvm-and-llvm-pass-guide.md) | [🛡️ RASP 架构与低误报实践](./rasp-architecture-design.md)

由于 iOS 独特的 **App Store FairPlay DRM 加密分发机制**、**禁止动态下发可执行机器码 (W^X)** 以及 **Bitcode（已于 Xcode 14 废弃）** 等生态特性，iOS 应用加固与 Android 加固存在本质差异。本模块梳理了 iOS 商业安全加固的核心技术架构、主流厂商产品及开源替代方案。

---

## 一、iOS 应用安全加固核心技术体系

与 Android 常见的整体 DEX 加壳不同，iOS App 上架 App Store 时必须由 Apple 服务器重签名并附加 FairPlay 壳，因此 **iOS 加固主要在编译期（LLVM 层 / 链接期）与运行时安全 SDK 层** 完成：

| 防护层级 | 核心技术手段 | 防御目标 |
| :--- | :--- | :--- |
| **1. 编译期代码混淆 (LLVM Pass)** | • **控制流平坦化 (CFF)**：打碎函数控制流图 (CFG)，对抗 IDA/Ghidra F5 反编译<br>• **虚假控制流 (BCF) 与不透明谓词**：插入大量不可达分支与复杂条件跳转<br>• **指令膨胀与算术替换 (MBA)**：用混合布尔算术表达式替换简单运算<br>• **源码/符号重命名**：将敏感类名、方法名替换为无意义字符或相似系统符号 | 防止静态逆向分析还原核心业务逻辑、`class-dump` 提取头文件 |
| **2. 字符串与资源加密** | • 编译期自动扫描并加密 `__TEXT,__cstring`、`__cfstring` 中的 URL、密钥、类名字符串，运行时按需栈上解密<br>• 对包内圖片、模型文件、前端 H5/JS 资源、配置文件加密存储 | 防止通过 `strings` 命令或静态解压 IPA 直接获取后端接口、密钥与业务算法 |
| **3. 导入表隐藏与函数调用保护** | • 隐藏外部动态库 C 函数符号引用，将直接 `BL` 调用转化为经过加密索引表的间接调用 | 对抗 `fishhook` (PLT/GOT Hook) 与静态交叉引用 (`Xrefs`) 定位 |
| **4. 虚拟化保护 (VMP / Code Virtualization)** | • 将极核心的签名、白盒密钥算法编译为自定义字节码（Bytecode），在运行时由内嵌的私有虚拟机解释器执行 | 最高强度的白盒代码逻辑保护，极大提升逆向还原成本 |
| **5. 运行时自保护 (RASP) 与环境感知** | • **多点内联反调试**：不使用易被 Hook 的 `ptrace` 导出符号，而是通过内联汇编 `SVC #0x80` 直接发起系统调用 (`SYS_ptrace` / `SYS_sysctl` / `SYS_syscall`)<br>• **越狱与注入检测**：检测 `/var/jb` (Rootless)、`Cydia`、`Sileo`、`ellekit`、`Frida` 线程与端口、环境变量及异常 `dyld` 镜像<br>• **重签名与内存完整性校验**：在汇编层直接解析 `embedded.mobileprovision` 校验 `TeamID`，并实时计算 `__TEXT` 段内存 SHA256 防止 Inline Hook 与二进制补丁 | 阻止 `lldb` / `Frida` 动态调试、防止在越狱或重打包环境下运行 |
| **6. 通信协议加固与白盒加密 (WBC)** | • **白盒密码 (White-Box Cryptography)**：将 AES/SM4 密钥与加密查找表深度融合，即使内存被完整 Dump 也无法逆推出原始密钥<br>• **自定义安全通信通道**：结合设备指纹、时间戳、请求体签名与证书锁定防止重放与抓包改包 | 保护客户端密钥安全，对抗中间人抓包、接口重放与机器黑产刷量 |

---

## 二、国内外主流 iOS 商业安全产品与厂商

> 社区关于 iOS 混淆与加固方案的早期讨论参考：[V2EX: iOS 安全加固与代码混淆讨论](https://www.v2ex.com/t/488679)

### 1. 国内主流移动安全加固厂商

| 厂商 / 产品名称 | 核心 iOS 安全产品线 | 官方网站 / 产品页 |
| :--- | :--- | :--- |
| **网易易盾 (NetEase Yidun)** | iOS 应用加固（LLVM 编译器混淆、字符串加密、反调试、防重签名）、移动安全态势感知 | [网易易盾 iOS 应用加固](https://dun.163.com/product/ios-reinforce) |
| **顶象技术 (DingXiang)** | iOS 虚机源码保护（编译器级 OLLVM/VMP 混淆）、设备指纹、端侧风控 | [顶象 iOS 应用加固](https://www.dingxiang-inc.com/business/ios) |
| **爱加密 (ijiami)** | iOS 应用加固平台、iOS 源码/Bitcode/二进制混淆、安全软键盘、白盒密钥 SDK | [爱加密 iOS 安全防护](https://www.ijiami.cn/iosProtect) |
| **梆梆安全 (Bangcle)** | iOS 应用安全加固、移动威胁感知 (RASP)、金融级安全通信与安全键盘 | [梆梆安全产品中心](https://www.bangcle.com/pages/cat_id/94.html) |
| **几维安全 (KiwiSec)** | KiwiVM 编译器虚拟机保护、iOS C/C++/ObjC/Swift 代码混淆加密平台 | [几维安全 iOS 加固](https://www.kiwisec.com/product/ios-encrypt.html) |
| **360 天御 (360 Mobile Security)** | 360 移动终端安全加固、iOS SDK 保护、崩溃与威胁监测 | [360 移动安全 iOS](https://360.net/product-center/360-mobile-security/ios) |
| **深思数盾 (Virbox Protector)** | Virbox iOS 应用与静态库/动态库虚拟化与代码混淆保护 | [Virbox iOS Protection 文档](https://docs.aiot.virbox.com/how-to-use/iosprotection) |
| **娜迦信息 (Nagain)** | iOS 编译器级代码加固、金融客户端合规检测 | [娜迦 iOS 安全加固](https://www.nagain.com/#/produCtenter/securityReinforce/ios) |

### 2. 国际知名 iOS 应用防护与 RASP 厂商

| 厂商 / 产品名称 | 核心技术特点 | 官方网站 |
| :--- | :--- | :--- |
| **Guardsquare (iXGuard)** | 全球顶尖商业 iOS 混淆与 RASP 产品（ProGuard / DexGuard 同厂），深度集成 Xcode 工具链，提供极高强度的 Swift/ObjC 代码混淆、算术混淆与运行时环境检测 | [guardsquare.com/ixguard](https://www.guardsquare.com/ixguard) |
| **Promon SHIELD** | 专注于金融与医疗行业的国际领先移动 RASP（运行时应用自我保护）方案 | [promon.co](https://promon.co/) |
| **Appdome** | 无代码自动化移动安全集成平台，支持一键为 IPA 注入反 Frida、反越狱、SSL Pinning 与防篡改能力 | [appdome.com](https://www.appdome.com/) |
| **Digital.ai (原 Arxan)** | 企业级移动应用完整性保护、白盒加密与反逆向工程解决方案 | [digital.ai/application-security](https://digital.ai/products/application-security/) |

---

## 三、开源自研防护组件推荐（低成本接入）

对于中小型团队或希望自主掌控防护逻辑的开发者，可组合以下开源方案构建客户端基础纵深防线：

1. **运行时环境检测 (RASP)**：**[securing/IOSSecuritySuite](https://github.com/securing/IOSSecuritySuite)**（Swift 编写，开箱即用支持越狱、调试器、Frida、模拟器、代理与重签名检测）。
2. **编译器层代码混淆**：**[HikariObfuscator/Hikari](https://github.com/HikariObfuscator/Hikari)** 或基于最新 LLVM 15+ 移植的 **OLLVM Pass**，仅针对核心加签与加密模块开启 `-mllvm -fla -mllvm -sobf`（避免全局开启导致包体积暴增与性能下降）。
3. **Hook 检测**：**[SmileZXLee/ZXHookDetection](https://github.com/SmileZXLee/ZXHookDetection)** 配合内联汇编 `SVC #0x80` 系统调用。
