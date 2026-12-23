# 01 - iOS 安全资源汇总 (iOS Security Resources)

> [⬅️ 返回主目录](../README.md) | [🎤 顶会演讲与论文](./conferences-and-papers.md) | [🗺️ Apple 开源源码地图](./apple-oss-and-blogs-map.md) | [💼 面试高频题与认证路径](./interview-and-certification-guide.md) | [📖 术语表](../GLOSSARY.md)

本模块汇总了 iOS / macOS 安全领域的经典书籍、技能图谱、顶尖安全会议演讲、国家与行业安全标准、权威论坛社区以及开源知识库。

---

## 一、iOS / macOS 安全工程师技能图谱

仓库内置高清技能树脑图（作者：非虫）：

| iOS 软件安全工程师技能表 | macOS 软件安全工程师技能表 |
| :---: | :---: |
| ![iOS软件安全工程师技能表](./ios.png) | ![macOS软件安全工程师技能表](./macos.png) |
| [📄 查看原图 (`ios.png`)](./ios.png) | [📄 查看原图 (`macos.png`)](./macos.png) |

---

## 二、仓库内置离线资料

- 📘 **[《iOS安全与防护》离线版 PDF](./iOS安全与防护/ios_security_protect.pdf)**（作者：crifan）
- 📦 **[《iOS安全与防护》源码压缩包](./iOS安全与防护/ios_security_protect-master.zip)**
- 📗 **[《OWASP 移动应用测试指南 v1.5》离线版 PDF](../02-iOS安全测试/OWASP移动应用测试指南v1.5.pdf)**

---

## 三、iOS / macOS 安全经典书籍

### 1. 中文书籍与译著

| 书名 | 作者 / 译者 | 核心方向 | 链接 / 备注 |
| :--- | :--- | :--- | :--- |
| 《iOS安全测试与安全研究》 | 0e0w | 综合安全测试与逆向研究 | [GitHub 仓库](https://github.com/iOSSecurity/iOSSecurity) |
| 《iOS应用逆向与安全之道》 | 罗巍 | 逆向工程、静态/动态分析、安全防护 | [京东图书](https://item.jd.com/12800426.html) |
| 《iOS应用逆向工程（第2版）》 | 沙梓社、吴航 | 越狱开发、Theos、LLDB、Mach-O 逆向 | [京东图书](https://item.jd.com/11670145.html) |
| 《iOS应用安全攻防实战》 | 肖梓航 译 | 渗透测试、逆向分析、漏洞利用 | [京东图书](https://item.jd.com/10066263849333.html) |
| 《最强iOS和macOS安全宝典》 | 蒸米 译 (Jonathan Levin 著) | *OS Internals 卷三：安全与内核机制 | [京东图书](https://item.jd.com/13377234.html) |
| 《iOS黑客攻防秘籍》 | 陈德 | iOS 攻防基础与实战 | [京东图书](https://item.jd.com/12951963.html) |
| 《九阴真经：iOS黑客攻防秘籍》 | 陈德 | 进阶攻防与调试技巧 | [京东图书](https://item.jd.com/53254858319.html) |
| 《iOS应用安全攻防》 | Jonathan Zdziarski 著 | 早期经典 iOS 应用层攻防 | [京东图书](https://item.jd.com/11032986.html) |
| 《iOS应用安全权威指南》 | 程伟 译 (David Thiel 著) | *iOS Application Security* 中文版 | [京东图书](https://item.jd.com/11380080230.html) |
| 《黑客攻防技术宝典：iOS实战篇》 | Charlie Miller 等著 | *iOS Hacker's Handbook* 中文版，底层漏洞利用经典 | [豆瓣读书](https://book.douban.com/subject/24532824/) |
| 《iOS冰与火之歌》系列 | 蒸米 (敏哥) | ROP、内核漏洞利用、App 加固与脱壳系列长文 | [GitHub 仓库](https://github.com/zhengmin1989/MyArticles) |
| 《iOS安全与防护》 | crifan | 越狱检测、反调试、混淆加固与逆向防护 | [GitHub 在线阅读](https://github.com/crifan/ios_security_protect) / [本地 PDF](./iOS安全与防护/ios_security_protect.pdf) |
| 《iOS测试指南》 | 芈峮 | iOS 自动化测试、专项测试与质量保障 | [京东图书](https://item.jd.com/10049639956837.html) |
| 《大话移动APP测试：Android与iOS应用测试指南》 | 陈晔 | 移动客户端功能、性能与安全测试 | [京东图书](https://item.jd.com/10037168212599.html) |
| 《安全技术大系：iOS取证分析》 | Andrew Hoog 等著 | iOS 文件系统、备份提取与电子取证 | [豆瓣读书](https://book.douban.com/subject/25828749/) |
| 《iOS取证实战：调查、分析与移动安全》 | 解道 | iOS 数字取证与分析流程 | [豆瓣读书](https://book.douban.com/subject/26897151/) |

### 2. 英文原版与底层权威著作

| 书名 | 作者 | 核心方向 | 链接 |
| :--- | :--- | :--- | :--- |
| *Apple Platform Security* (官方白皮书) | Apple Inc. | 苹果官方硬件安全、SEP、系统安全、加密与沙盒架构文档 | [Apple 官方文档](https://support.apple.com/zh-cn/guide/security/welcome/web) |
| *Mac OS X and iOS Internals: To the Apple's Core* (*OS Internals Trilogy) | Jonathan Levin | XNU 内核、Mach-O、dyld、安全子系统权威巨著（三卷本） | [NewOSXBook 官网](http://newosxbook.com/) |
| *Hacking and Securing iOS Applications* | Jonathan Zdziarski | iOS 逆向篡改、数据窃取与防御设计 | [O'Reilly](https://www.oreilly.com/library/view/hacking-and-securing/9781449325275/) |
| *OS X and iOS Kernel Programming* | Ole Henry Halvorsen, Douglas Clarke | I/O Kit 驱动架构、内核扩展与内核调试 | [Apress](https://link.springer.com/book/10.1007/978-1-4302-3537-8) |
| *The Mac Hacker's Handbook* | Charlie Miller, Dino Dai Zovi | macOS / XNU 漏洞挖掘、沙盒逃逸与利用技术 | [Wiley](https://www.wiley.com/en-us/The+Mac+Hacker%27s+Handbook-p-9780470395363) |
| *Mac OS X Internals: A Systems Approach* | Amit Singh | Darwin / XNU 早期架构设计圣经 | [InformIT](https://www.informit.com/store/mac-os-x-internals-a-systems-approach-9780321278548) |
| *OS X ABI Mach-O File Format Reference* | Apple / Aidan Steele | Mach-O 二进制格式规范详解 | [GitHub 镜像](https://github.com/aidansteele/osx-abi-macho-file-format-reference) |

---

## 四、iOS 安全培训、课程与顶尖会议演讲

### 1. 在线课程与实验室
- **[OpenSecurityTraining2 - Architecture 4031: iOS Internals](https://ost2.fyi/)** — 深入讲解 XNU、Mach 消息机制与 iOS 系统底层的免费公开课。
- **[MobileHackingLab - Free iOS Security Course](https://www.mobilehackinglab.com/)** — 提供免费的 iOS 渗透测试、Frida 实战与漏洞靶场实验。
- **[SANS SEC575: iOS & Android Application Security Analysis and Penetration Testing](https://www.sans.org/cyber-security-courses/mobile-device-security-ethical-hacking/)** — 国际知名移动应用安全培训体系。
- **[iOS 逆向安全视频课程索引](https://www.uuid2.com/22640.html)** — 中文 iOS 逆向视频资源参考。

### 2. 顶级安全会议 (BlackHat / DEF CON / Zer0Con / Pangu / Google Project Zero)
- **[MTJailed/iOS-Security-Papers](https://github.com/MTJailed/iOS-Security-Papers)** — 历年 BlackHat、DEF CON、POC、MOSEC 等会议关于 iOS 越狱、内核漏洞与沙盒逃逸的 PPT 与论文合集。
- **[Siguza/ios-resources](https://github.com/Siguza/ios-resources)** — 著名 iOS 内核安全研究员 Siguza 整理的历代 iOS 漏洞 Write-up、演讲幻灯片与底层源码索引。
- **[Google Project Zero - iOS Research](https://googleprojectzero.blogspot.com/search/label/iOS)** — Ian Beer、Brandon Azad、Samuel Groß 等顶级研究员发布的零点击 (0-click) iMessage、WebKit、XNU 内核利用深度技术博客。
- **[Objective by the Sea (OBTS)](https://objectivebythesea.org/)** — Patrick Wardle 创办的全球顶尖 Apple (macOS/iOS) 专属安全会议，所有历届演讲视频与 PDF 均免费开放。

---

## 五、iOS 相关标准与合规规范

在企业级 iOS 安全评估、金融合规及隐私检测中，常参考以下国内外标准：

| 标准编号 / 名称 | 发布机构 | 适用范围与核心内容 |
| :--- | :--- | :--- |
| **[OWASP MASVS v2.0](https://mas.owasp.org/MASVS/)** | OWASP | 移动应用安全验证标准（涵盖存储、加密、认证、网络、平台交互、代码质量、反逆向 7 大域） |
| **[OWASP MASTG](https://mas.owasp.org/MASTG/)** | OWASP | 移动应用安全测试指南（原 MSTG，提供详尽的 iOS 测试用例与操作手册） |
| **GB/T 35273-2020** | 国家市场监督管理总局 | 《信息安全技术 个人信息安全规范》，规范 iOS App 权限申请（IDFA、定位、相册等）与隐私合规 |
| **GB/T 34975-2017** | 国家标准化管理委员会 | 《信息安全技术 移动智能终端应用软件安全技术要求和测试评价方法》 |
| **JR/T 0092-2019** | 中国人民银行 | 《移动金融客户端应用软件安全管理规范》，金融类 iOS App 安全检测与备案核心依据 |
| **YD/T 2407-2021** | 工信部 (MIIT) | 《移动智能终端安全能力技术要求》，工信部 App 侵害用户权益专项整治检测参考 |
| **[NIST SP 800-163 Rev. 1](https://csrc.nist.gov/publications/detail/sp/800-163/rev-1/final)** | 美国国家标准与技术研究院 | *Vetting the Security of Mobile Applications*（移动应用安全审查指南） |

---

## 六、iOS 安全社区与博客专栏

| 名称 | 网址 | 简介 |
| :--- | :--- | :--- |
| **看雪安全论坛 - iOS安全版块** | https://bbs.pediy.com/forum-166.htm | 国内最活跃的 iOS 逆向、脱壳、混淆与内核漏洞交流社区 |
| **iOSRE (iOS Reverse Engineering)** | https://iosre.com | 沙梓社创办的 iOS 逆向工程中文论坛 |
| **飘云阁安全论坛** | https://www.chinapyg.com | 资深软件逆向与移动安全技术社区 |
| **念茜的博客** | http://nianxi.net / [CSDN](https://blog.csdn.net/yiyaaixuexi) | 早期国内 iOS 安全攻防启蒙经典博客 |
| **跳跳糖 (tttang) - iOS 专栏** | https://tttang.com/sort/ios | 高质量 iOS 逆向实战、Frida 脚本与混淆对抗技术文章（如 [iOS 逆向综述](https://tttang.com/archive/1381)） |
| **Objective-See** | https://objective-see.org/ | Patrick Wardle 的 Apple 安全研究博客与开源安全工具站 |
| **The Eclectic Light Company** | https://eclecticlight.co/ | Howard Oakley 对 Apple 安全架构、签名、XProtect 的深度剖析 |

---

## 七、开源知识库与 Awesome 汇总项目

### 1. 综合 Awesome 列表
- **[ashishb/osx-and-ios-security-awesome](https://github.com/ashishb/osx-and-ios-security-awesome)** — 维护时间最长的 macOS 与 iOS 安全资源大全。
- **[satan1a/awesome-ios-security-cn](https://github.com/satan1a/awesome-ios-security-cn)** — 中文 iOS 安全资源汇总。
- **[0xdad0/awesome-iOS-security-tools](https://github.com/0xdad0/awesome-iOS-security-tools)** — 专注于 iOS 逆向与渗透测试工具的分类列表。
- **[Swordfish-Security/awesome-ios-security](https://github.com/Swordfish-Security/awesome-ios-security)** — 涵盖 iOS 安全书籍、演讲、工具的精简列表。
- **[Cy-clon3/awesome-ios-security](https://github.com/Cy-clon3/awesome-ios-security)** — iOS 攻防研究资源整理。
- **[vaib25vicky/awesome-mobile-security](https://github.com/vaib25vicky/awesome-mobile-security)** — 跨平台（Android & iOS）移动安全学习路径与资源。
- **[kai5263499/osx-security-awesome](https://github.com/kai5263499/osx-security-awesome)** — macOS / OS X 平台安全防护与审计资源。

### 2. 中文学习笔记与逆向教程
- **[AloneMonkey/iOSREBook](https://github.com/AloneMonkey/iOSREBook)** — MonkeyDev 作者编写的《iOS应用逆向与安全》配套笔记与源码。
- **[silence0201/iOS-Reverse](https://github.com/silence0201/iOS-Reverse)** — 系统化的 iOS 逆向学习笔记（汇编、Mach-O、Hook、重签名、脱壳）。
- **[RickeyBoy/Rickey-iOS-Notes](https://github.com/RickeyBoy/Rickey-iOS-Notes)** — iOS 底层原理、Runtime、性能优化与逆向笔记。
- **[wrlu/SecMobile](https://github.com/wrlu/SecMobile)** — 移动安全研究笔记（含 iOS 与 Android 逆向分析）。
- **[sqlsec/MobileSecurity](https://github.com/sqlsec/MobileSecurity)** — 国光整理的移动安全学习笔记与环境配置指南。
- **[r0ysue/OSG-TranslationTeam](https://github.com/r0ysue/OSG-TranslationTeam)** — 肉丝团队对海外优秀移动安全文章的中文翻译合集。

### 3. 防护 SDK 与攻防专题代码库
- **[securing/IOSSecuritySuite](https://github.com/securing/IOSSecuritySuite)** — 工业级 Swift 开源 iOS 安全防护库（集成越狱检测、调试器检测、模拟器检测、反 Hook、完整性校验）。
- **[SmileZXLee/ZXHookDetection](https://github.com/SmileZXLee/ZXHookDetection)** — 轻量级 Objective-C 方法 Hook 检测工具（识别 fishhook / Cydia Substrate / Method Swizzling）。
- **[tianjifou/iOS-security-attack-and-prevent](https://github.com/tianjifou/iOS-security-attack-and-prevent)** — iOS 常见攻击手法（注入、重打包、抓包）与客户端防御 Demo。
- **[shizhilya/GuardApp](https://github.com/shizhilya/GuardApp)** — iOS App 基础安全防护（ptrace 反调试、sysctl 检测、越狱路径检查）。
- **[kingly09/KYSecurityDefense](https://github.com/kingly09/KYSecurityDefense)** — iOS 客户端安全防御组件示例。
- **[project-imas](https://github.com/project-imas)** ([官网](https://project-imas.github.io)) — MITRE 发起的 iOS 移动应用安全研究项目（含安全存储 `encrypted-core-data`、密码验证等）。
