# Apple / iOS 经典重大安全漏洞案例库 (Notable CVEs, 2019–2026)

> [⬅️ 返回 07-iOS病毒分析](./README.md) | [🏠 返回主目录](../README.md)

本索引系统梳理了 **2019 年至 2026 年** 间对 iOS 安全架构演进产生深远影响的代表性公开 CVE（全部已由 Apple 官方发布安全更新修复），重点提炼其**受影响组件、漏洞根因类型、历史影响以及推动的防御体系升级**，供蓝队防护与底层安全研究者学习复盘。

---

## 一、经典高危 CVE 全景索引表 (2019–2026)

| CVE 编号 | 披露/修复年份 | 影响组件 | 漏洞类型与根因概述 | 安全架构意义与推动的缓解演进 |
| :--- | :---: | :--- | :--- | :--- |
| **`CVE-2019-8900`** (`checkm8`) | 2019 | BootROM (SecureROM, A5–A11) | USB DFU 模式堆释放后重用 (UAF) | 硬件掩膜 ROM 不可软件修复，催生 `checkra1n` / `palera1n`；推动 A12+ 芯片重构 BootROM USB 栈 |
| **`CVE-2021-30860`** (`FORCEDENTRY`) | 2021 | CoreGraphics / JBIG2 解析器 | 整数溢出引发堆越界写，利用 JBIG2 算术解码器构造虚拟逻辑门电路 | 里程碑式 iMessage 零点击 (0-click) 攻击链，推动 Apple 全面强化 **BlastDoor** 沙盒与推出 **Lockdown Mode（锁定模式）** |
| **`CVE-2022-26766`** / **`CVE-2023-41991`** (`CoreTrust`) | 2022 / 2023 | CoreTrust (代码签名校验) | CMS 多重签名证书链校验逻辑缺陷，允许保留有效根签名同时篡改内嵌可执行代码与 Entitlements | 引发 `TrollStore` 非越狱永久任意权限签名工具生态，促使 Apple 在 iOS 17+ 将签名策略迁入 **TXM** 强隔离监控 |
| **`CVE-2023-32434`** / **`CVE-2023-38606`** (`Operation Triangulation`) | 2023 | XNU 内核 & Apple 芯片未公开 MMIO 寄存器 | 整数溢出获取内核读写 + 利用硬件 MMIO 寄存器直接写入受 PPL 保护的物理内存 | 史上最精妙的硬件级 PPL 绕过 APT 链（配 `CVE-2023-41990` TrueType 字体指令解析洞），加速 Apple 淘汰 PPL 并全面切换至 **SPTM (GL2)** |
| **`CVE-2023-41064`** (`BLASTPASS`) | 2023 | ImageIO / PassKit | 恶意 WebP 图像解析触发缓冲区溢出 | Citizen Lab 披露的 iMessage 零点击在野漏洞链，凸显媒体/图像解析器沙盒隔离的重要性 |
| **`CVE-2024-23222`** | 2024 | WebKit | 类型混淆 (Type Confusion)，处理恶意构造网页内容可导致内存破坏与代码执行 | 2024 年初首批在野修复的浏览器引擎零日，印证 WebKit 持续作为远程入口首要攻击面 |
| **`CVE-2024-23225`** & **`CVE-2024-23296`** | 2024 | XNU Kernel & RTKit 协处理器固件 | 内核内存破坏叠加 RTKit 越界写，具备内核读写的攻击者借此绕过内核内存保护 | 揭示 Apple 协处理器固件 (`RTKit`) 与主处理器共享信任边界的防御挑战 |
| **`CVE-2024-44308`** & **`CVE-2024-44309`** | 2024 | JavaScriptCore & WebKit (Cookie 管理) | Google TAG 披露的组合零日：JSC 恶意网页内容触发代码执行 + WebKit Cookie 状态处理触发跨站脚本 (XSS)（修复于 iOS 18.1.1 / 17.7.2） | 表明浏览器引擎状态机逻辑漏洞与内存破坏组合利用仍是针对移动端的常青攻击面 |
| **`CVE-2025-24085`** | 2025 | CoreMedia | 媒体播放处理中的释放后重用 (Use-After-Free) 漏洞，可被恶意应用用于本地提权 | 促使 Apple 进一步收紧媒体框架内存生命周期管理与进程权限边界 |
| **`CVE-2025-24200`** | 2025 | USB Restricted Mode（物理锁屏状态管理） | 状态管理与授权绕过，物理接触设备时可在锁屏状态下绕过 USB 限制模式 | 修复于 iOS 18.3.1，凸显物理近距取证与设备锁屏状态机防御的关键性 |
| **`CVE-2025-24201`** | 2025 | WebKit (Web Content 沙盒) | 越界写导致突破 WebContent 渲染进程沙盒（针对早期修复链的补充加固） | 修复于 iOS 18.3.2，印证复杂沙盒逃逸链需要纵深补丁与多层级防御 |
| **`CVE-2025-31200`** & **`CVE-2025-31201`** | 2025 | CoreAudio (`AudioConverterService`) & RPAC (指针认证) | 音频流解析内存破坏零点击入口 (`31200`) + 具备任意读写能力的攻击者绕过硬件指针认证 PAC (`31201`)（修复于 iOS 18.4.1） | 典型双洞协同链：凸显音频等复杂媒体解析器沙盒化与硬件内存完整性强制的紧迫性 |
| **`CVE-2025-43300`** | 2025 | ImageIO | 恶意构造图像文件触发越界写内存破坏（修复于 iOS 18.6.2） | 再次证明零交互图像解析器仍是高级商业间谍软件的重点目标，推动 **MIE / EMTE** 全天候硬件内存标记落地 |
| **`CVE-2026-20700`** | 2026 | `dyld` (Dynamic Link Editor) | 动态链接器内存破坏漏洞，在特定攻击链中影响进程加载与执行完整性 | 提醒研究者除 XNU 与 WebKit 外，`dyld` 等高信任系统组件同样是关键防线 |

---

## 二、从历年 CVE 演进看 iOS 防御趋势总结

1. **攻击入口高度集中于复杂解析器**：WebKit / JavaScriptCore、ImageIO、CoreGraphics、CoreMedia、CoreAudio 占据了绝大多数远程与零点击入口。
2. **漏洞链由“单点突破”变为“多跳协同”**：现代高价值攻击链通常需要串接 3~4 个独立漏洞（远程入口解析洞 → 沙盒逃逸洞 → 内核/协处理器提权洞 → PAC/PPL/SPTM 缓解绕过）。
3. **防御架构从软件修补迈向硬件根治**：随着 `kalloc_type`、`xzone malloc`、SPTM/TXM、Exclaves 以及 **MIE（同步 EMTE 硬件内存标记）** 的全面普及，传统空间/时间型内存破坏漏洞的武器化成本正被呈指数级抬高。

---

## 三、官方安全公告查询入口

- **[Apple Security Releases 官方总索引](https://support.apple.com/en-us/100100)** — 查询每一版 iOS / iPadOS / macOS / visionOS 修复的全部 CVE 详情与致谢名单。
- **[NVD (National Vulnerability Database)](https://nvd.nist.gov/)** — 检索具体 CVE 的 CVSS 评分、CWE 分类与公开参考链接。
