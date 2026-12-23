# 04 - iOS 安全工具全景图 (iOS Security Tools)

> [⬅️ 返回主目录](../README.md) | [🛠️ IPA 体检 v3 & Mach-O 检视工具 (`scripts/`)](./scripts/README.md) | [⌨️ LLDB / Mach-O / IPSW 高频命令行速查](./lldb-and-cli-cheatsheet.md)

本模块对 iOS 逆向工程、动态插桩、脱壳砸壳、静态分析、网络抓包、IPA 重签名及设备调试工具进行了系统去重、分类梳理与功能注解。

---

## 一、动态插桩与运行时调试 (Dynamic Instrumentation & Runtime Hook)

| 工具名称 | 核心功能与适用场景 | 仓库 / 链接 |
| :--- | :--- | :--- |
| **Frida** | 行业标准动态二进制插桩框架，支持在越狱或非越狱（嵌入 `FridaGadget.dylib`）环境下使用 JS 实时 Hook ObjC/Swift/C 函数、修改内存与绕过校验 | [frida/frida](https://github.com/frida/frida) |
| **Objection** | 基于 Frida 的无代码运行时移动安全探索工具，内置 Keychain 导出、SSL Pinning 绕过、越狱检测绕过、类方法监控与沙盒浏览命令 | [sensepost/objection](https://github.com/sensepost/objection) |
| **Grapefruit (原 Passionfruit)** | 由 ChiChou (CodeColorist) 开发的基于 Frida 的现代图形化 (Web UI) iOS 运行时全面评估工具 | [ChiChou/grapefruit](https://github.com/ChiChou/grapefruit) / [chaitin/passionfruit](https://github.com/chaitin/passionfruit) |
| **RMS (Runtime Mobile Security)** | 基于 Frida 的 Web 控制台，方便可视化监控 API 调用、加载自定义 Frida 脚本与转储内存 | [m0bilesecurity/RMS-Runtime-Mobile-Security](https://github.com/m0bilesecurity/RMS-Runtime-Mobile-Security) |
| **frida-ios-hook** | 集成了数十个常用 iOS 渗透测试 Frida 脚本的命令行工具（快速 Hook URL、加密函数、生物识别等） | [yazgx97/frida-ios-hook](https://github.com/yazgx97/frida-ios-hook) |
| **ellekit** | 现代 iOS 15/16/17+ (Dopamine 等 Rootless 越狱) 标配的 Swift/C 编写的底层 Tweak 注入与 Hook 框架，完美支持 arm64e PAC | [tealbathingsuit/ellekit](https://github.com/tealbathingsuit/ellekit) |
| **MonkeyDev** | AloneMonkey 开发的非越狱 iOS 逆向集成开发环境（Xcode 插件），一键完成脱壳 IPA 重签名、注入 `CaptainHook`/`Cycript`/`Frida` 动态库并断点调试 | [AloneMonkey/MonkeyDev](https://github.com/AloneMonkey/MonkeyDev) |
| **Theos** | 越狱插件（Tweak / Logos 语法）与命令行工具的标准跨平台编译构建框架 | [theos/theos](https://github.com/theos/theos) |
| **Lookin** | 腾讯开源的 iOS 视图层级（UI Hierarchy）3D 检查与动态修改调试工具（类似 Reveal，常用于逆向定位关键 ViewController） | [hughkli/Lookin](https://github.com/hughkli/Lookin) |
| **iOSAppHook** | 专注于非越狱环境下向 iOS 应用注入动态库进行 Hook 的实战工具集 | [Urinx/iOSAppHook](https://github.com/Urinx/iOSAppHook) |
| **iOSTracer** | 基于 Frida 的 Objective-C 类与方法调用链自动追踪脚本 | [fengjixuchui/iOSTracer](https://github.com/fengjixuchui/iOSTracer) |

---

## 二、IPA 下载、脱壳与砸壳工具 (IPA Download & Decryption)

App Store 分发的 IPA 二进制受 Apple FairPlay DRM (`LC_ENCRYPTION_INFO_64` 的 `cryptid = 1`) 加密保护，静态反编译前需在真机运行态下将解密后的内存段转储（脱壳/砸壳）：

| 工具名称 | 核心功能与适用场景 | 仓库 / 链接 |
| :--- | :--- | :--- |
| **ipatool** | 命令行工具，支持直接使用 Apple ID 检索并从 App Store 官方接口下载正版 `.ipa` 安装包 | [majd/ipatool](https://github.com/majd/ipatool) |
| **frida-ios-dump** | AloneMonkey 开发的经典一键远程脱壳脚本，通过 USB/SSH 连接越狱设备，利用 Frida 将内存中解密后的模块转储并打包为脱壳 IPA | [AloneMonkey/frida-ios-dump](https://github.com/AloneMonkey/frida-ios-dump) |
| **bagbak** | ChiChou 开发的基于 Frida 的现代高效脱壳工具，原生支持 App Extensions 与动态库完整解密 | [ChiChou/bagbak](https://github.com/ChiChou/bagbak) |
| **TrollDecrypt / fouldecrypt** | 适用于 iOS 15–17.0 **TrollStore（无需越狱）** 环境的设备端直接脱壳应用，直接在手机上生成脱壳 IPA | [donato-fiore/TrollDecrypt](https://github.com/donato-fiore/TrollDecrypt) |
| **Clutch** `[经典归档]` | 经典的设备端命令行高速脱壳工具（适用于早期 iOS 版本，现代环境推荐 `bagbak` / `TrollDecrypt`） | [KJCracks/Clutch](https://github.com/KJCracks/Clutch) |
| **bfinject** `[经典归档]` | BishopFox 开发的在运行进程中动态注入任意 `.dylib` 并自带 `decrypt` 脱壳模块的工具（适用于 iOS 11 时期） | [BishopFox/bfinject](https://github.com/BishopFox/bfinject) |
| **CrackerXI+ / DumpDecrypter** | 越狱设备端常用的图形化/命令行一键砸壳插件 | [dengbin9009/DecryptApp](https://github.com/dengbin9009/DecryptApp) |
| **fd (Frida Dump)** | 轻量级 Frida 内存脱壳辅助脚本 | [aadog/fd](https://github.com/aadog/fd) |

---

## 三、固件解析、反编译与静态分析 (Static Analysis & Firmware Research)

| 工具名称 | 核心功能与适用场景 | 仓库 / 链接 |
| :--- | :--- | :--- |
| **ipsw** | **现代 iOS 安全研究瑞士军刀**（blacktop 开发）：支持下载解析 IPSW 固件、提取并反编译 `dyld_shared_cache`、解析 `kernelcache`、提取 Mach-O 头文件 (`ipsw class-dump`) 与符号恢复 | [blacktop/ipsw](https://github.com/blacktop/ipsw) |
| **iblessing** | Soulghost 开发的针对 Mach-O 的静态安全扫描、ObjC 方法调用图还原（`objc_msgSend` 交叉引用模拟执行）与符号恢复神器 | [Soulghost/iblessing](https://github.com/Soulghost/iblessing) |
| **class-dump** | 经典的从 Mach-O (`__DATA,__objc_*` 段) 中还原 Objective-C 类声明 `.h` 头文件的命令行工具 | [nygard/class-dump](https://github.com/nygard/class-dump) |
| **MobSF** | 开源全自动移动应用（iOS/Android）静态分析（IPA/源码扫描）与动态分析框架，自动生成合规与漏洞报告 | [MobSF/Mobile-Security-Framework-MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) |
| **iOSSecAudit** | 阿里巴巴开源的 iOS 客户端安全静态代码与二进制自动化审计插件/工具 | [alibaba/iOSSecAudit](https://github.com/alibaba/iOSSecAudit) |
| **momdec** | 将编译后的 CoreData 模型文件 (`.mom` / `.momd` / `.omo`) 反编译还原为可读的 `.xcdatamodeld` 数据结构文件 | [atomicbird/momdec](https://github.com/atomicbird/momdec) |
| **Ghidra / IDA Pro / Hopper** | 三大主流二进制反汇编与伪代码反编译平台（均深度支持 ARM64 / arm64e 与 Objective-C / Swift 运行时结构解析） | [NationalSecurityAgency/ghidra](https://github.com/NationalSecurityAgency/ghidra) |
| **Radare2 / Rizin / Iaito** | 开源跨平台逆向工程框架，内置强大的 Mach-O 解析器 (`rabin2`)、ARM64 反汇编与重签名模块 | [radareorg/radare2](https://github.com/radareorg/radare2) |

---

## 四、综合渗透测试评估框架 (Comprehensive Assessment Suites)

| 工具名称 | 核心功能与适用场景 | 仓库 / 链接 |
| :--- | :--- | :--- |
| **idb** `[经典归档]` | 基于 Ruby/Qt 的图形化 iOS 黑盒渗透测试工具，一键查看沙盒文件、分析 URL Scheme、导出 Keychain 与截图缓存 | [dmayer/idb](https://github.com/dmayer/idb) |
| **Needle** `[经典归档]` | MWR Labs (ReversecLabs) 开源的模块化 iOS 安全测试框架（现多由 Objection / Grapefruit 替代，模块设计极具参考价值） | [ReversecLabs/needle](https://github.com/ReversecLabs/needle) |
| **iRET (iOS Reverse Engineering Toolkit)** `[经典归档]` | 设备端自动化逆向分析工具集，整合了 `otool`、`class-dump`、`keychain_dumper` 与 `theos` | [S3Jensen/iRET](https://github.com/S3Jensen/iRET) |
| **Introspy-iOS** `[经典归档]` | iSEC Partners 开发的黑盒追踪工具，钩住并记录 iOS App 调用的所有敏感系统 API（加密、存储、网络、钥匙串） | [iSECPartners/Introspy-iOS](https://github.com/iSECPartners/Introspy-iOS) |
| **Scrounger** | Nettitude 开发的移动应用渗透测试命令行模块化工具（对齐 OWASP 检查项） | [nettitude/scrounger](https://github.com/nettitude/scrounger) |
| **Inalyzer** | AppSec Labs 出品的运行态辅助评估与自动化插桩分析框架 | [appsec-labs.com/inalyzer](https://appsec-labs.com/inalyzer) |
| **Fireprint** | 轻量级 iOS 应用安全指纹与配置扫描工具 | [sahad-mk/Fireprint](https://github.com/sahad-mk/Fireprint) |
| **MpaasPentestTool** | 针对金融级移动开发平台 (mPaaS) RPC 加密协议与小程序包的专项渗透测试工具 | [cnmsec/MpaasPentestTool](https://github.com/cnmsec/MpaasPentestTool) |

---

## 五、网络抓包与流量分析 (Network Sniffing & MITM)

| 工具名称 | 核心功能与适用场景 | 仓库 / 链接 |
| :--- | :--- | :--- |
| **Knot** | 一款运行在 iOS 设备端的基于 MITM 的原生 HTTPS 抓包与流量分析工具 | [Lojii/Knot](https://github.com/Lojii/Knot) |
| **iOSSniffer (c0618)** | 轻量级 iOS 抓包辅助工具 | [c0618/iOSSniffer](https://github.com/c0618/iOSSniffer) |
| **rvi_capture / `rvictl`** | Apple 官方 Xcode 自带的虚拟网卡工具 (`rvictl -s <UDID>`)，可在 Mac 上用 Wireshark 直接抓取 iOS 设备的底层 TCP/UDP 原始网卡流量（绕过代理检测） | Xcode Built-in (`rvictl`) |

---

## 六、IPA 重签名、修补与分发工具 (IPA Re-signing, Patching & Distribution)

| 工具名称 | 核心功能与适用场景 | 仓库 / 链接 |
| :--- | :--- | :--- |
| **SignTools** | 开源的自托管 iOS 应用在线重签名与 OTA 安装服务 | [SignTools/SignTools](https://github.com/SignTools/SignTools) |
| **codesigndoc** | Bitrise 开源的一键收集导出 Xcode 代码签名证书与 Provisioning Profile 的命令行工具 | [bitrise-io/codesigndoc](https://github.com/bitrise-io/codesigndoc) |
| **resign** | 自动化替换 `embedded.mobileprovision` 并重签名 IPA 的脚本工具 | [re-signing/resign](https://github.com/re-signing/resign) |
| **patcher (enmity-mod)** | 向未越狱 IPA 包中自动注入动态库补丁并重打包的工具 | [enmity-mod/patcher](https://github.com/enmity-mod/patcher) |
| **ipautil / ipa-medit** | 用于解码、检查、编辑 IPA 内部 `Info.plist`、权限及二进制元数据的命令行实用工具 | [sterrasec/ipautil](https://github.com/sterrasec/ipautil) / [sterrasec/ipa-medit](https://github.com/sterrasec/ipa-medit) |
| **ipanema / ipare / appdiff / appfile-info / HelloIPA** | IPA 包结构对比、证书信息提取与包体积/架构快速分析工具集 | [toshi0383/ipanema](https://github.com/toshi0383/ipanema) / [hcninja/ipanema](https://github.com/hcninja/ipanema) / [gotokatsuya/ipare](https://github.com/gotokatsuya/ipare) / [bl-core-vitals/appdiff](https://github.com/bl-core-vitals/appdiff) / [follyxing/appfile-info](https://github.com/follyxing/appfile-info) / [OuterCloud/hello-ipa](https://github.com/OuterCloud/hello-ipa) |
| **ipa-server / ipapk-server / gota / AppDistribution / ipashare** | 局域网或内网自建 HTTPS OTA (`itms-services://`) 无线安装测试 IPA 分发服务器 | [iineva/ipa-server](https://github.com/iineva/ipa-server) / [Alsan/ipapk-server](https://github.com/Alsan/ipapk-server) / [bzon/gota](https://github.com/bzon/gota) / [guanchaoguo/AppDistribution](https://github.com/guanchaoguo/AppDistribution) / [togettoyou/ipashare](https://github.com/togettoyou/ipashare) |
| **ipainstaller** | 越狱设备端跳过签名校验直接从命令行安装/卸载 IPA 的工具 | [autopear/ipainstaller](https://github.com/autopear/ipainstaller) |

---

## 七、设备连接、Fuzzing 与底层辅助工具 (Device Bridge & Fuzzing)

| 工具名称 | 核心功能与适用场景 | 仓库 / 链接 |
| :--- | :--- | :--- |
| **sonic-ios-bridge (sib)** | SonicCloud 开源的跨平台（支持 Mac/Linux/Windows）iOS 设备通信与远控命令行桥接工具（类 `adb` 体验） | [SonicCloudOrg/sonic-ios-bridge](https://github.com/SonicCloudOrg/sonic-ios-bridge) |
| **ToothPicker** | SEEMOO Lab 开源的基于 Frida 的 iOS 进程内覆盖率引导模糊测试 (In-Process Coverage-Guided Fuzzing) 框架，曾用于发现蓝牙与守护进程漏洞 | [seemoo-lab/toothpicker](https://github.com/seemoo-lab/toothpicker) |
| **Blink Shell** | iOS 端开源专业级 Mosh & SSH 终端客户端 | [blinksh/blink](https://github.com/blinksh/blink) |
| **itool / iOSBox / iFunbox** | iOS 设备文件管理、端口转发与备份提取工具集 | [steeve/itool](https://github.com/steeve/itool) / [CrackerCat/iOSBox](https://github.com/CrackerCat/iOSBox) / [i-Funbox](https://www.i-funbox.com/zh-cn/index.html) |
