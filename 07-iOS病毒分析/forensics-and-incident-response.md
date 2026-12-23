# iOS 恶意软件取证与应急响应实战手册 (Forensics & IR SOP)

> [⬅️ 返回 07-iOS病毒分析](./README.md) | [🧨 Apple / iOS 经典 CVE 案例库](./notable-cves.md) | [🏠 返回主目录](../README.md)

由于现代 iOS 具备强沙盒隔离与只读密封系统卷 (SSV)，传统桌面端“安装杀毒软件扫描全盘”的思路在非越狱 iPhone 上不可行。当怀疑设备遭受商业间谍软件（如 Pegasus / Predator / Triangulation）或恶意配置描述文件入侵时，必须依托**离线备份提取、系统诊断日志 (`sysdiagnose`) 与专业法证工具 (`MVT` / `iLEAPP`)** 执行标准化的应急响应流程。

---

## 一、iOS 威胁应急响应标准操作流程 (IR SOP)

```
[1. 现场保护与隔离] ──> [2. 证据采集] ──> [3. IOC 自动扫描] ──> [4. 深度日志与库剖析] ──> [5. 处置与加固]
 勿立刻重启(保留内存态)   加密备份 + sysdiagnose   MVT + STIX2 指标库   iLEAPP + 异常时间线关联   DFU重刷 + 开启锁定模式
 开启飞行模式阻断外联     记录配置描述文件列表     检出可疑域名/进程    分析 Shutdown.log/.ips   全量轮换 Apple ID/密钥
```

### 阶段 1：现场隔离与易失性保护
1. **切勿立即重启设备**：绝大多数现代非越狱 iOS 商业间谍软件不具备持久化能力（驻留内存），重启虽会清除当前运行载荷，但同时会丢失 `sysdiagnose` 中的活跃恶意进程列表与网络连接状态；
2. **开启飞行模式（断开 Wi-Fi / 蜂窝 / 蓝牙）**：防止远控端下发自毁指令擦除日志；
3. **初步人工快检**：
   - 检查 `设置 → 通用 → VPN 与设备管理`：是否存在不明企业级开发者证书、MDM 远程管理描述文件或陌生 VPN 配置；
   - 检查 `设置 → 隐私与安全性 → 安全性检查`（iOS 16+）：排查异常共享权限与陌生设备登录记录。

### 阶段 2：核心法证数据采集（无需越狱）
1. **采集 `sysdiagnose` 综合诊断归档包**：
   - 同时按住 **`音量+` + `音量-` + `侧边电源键`** 约 1–1.5 秒感受到震动后松开；等待 3–5 分钟，在 `设置 → 隐私与安全性 → 分析与改进 → 分析数据` 中找到 `sysdiagnose_YYYY.MM.DD_*.tar.gz`，通过 AirDrop 或 USB 导出到取证工作站。
   - **核心价值**：包含 `Shutdown.log`（历史关机异常进程痕迹，曾是检出 Pegasus 的关键证据）、`ps` 进程快照、`netstat`、`CrashReporter` (`.ips` 崩溃日志) 与系统守护进程状态。
2. **创建本地完整加密 iTunes / Finder 备份**：
   - 使用 `idevicebackup2` 或 macOS Finder 创建**勾选“加密本地备份”**的全量备份（加密备份才会包含 `Keychain` 摘要、Safari 历史记录、短信数据库 `sms.db` 与更完整的系统日志数据库）。

---

## 二、使用 `MVT` (Mobile Verification Toolkit) 执行自动化 IOC 扫描

**MVT** 是国际特赦组织安全实验室开源的行业标准 iOS 取证框架，支持自动解密 iOS 备份并对照公开的 STIX2 间谍软件指标库扫描恶意域名、邮箱、进程名与异常文件痕迹：

```bash
# 1. 安装 MVT 与下载最新公开 STIX2 威胁指标库
pip3 install mvt
mvt-ios download-iocs

# 2. 解密本地加密备份到隔离工作目录
mvt-ios decrypt-backup -d /path/to/decrypted_backup /path/to/encrypted_backup

# 3. 对解密后的备份执行全面指标扫描与时间线生成
mvt-ios check-backup \
  --iocs ~/.local/share/mvt/iocs/ \
  --output /path/to/mvt_report/ \
  /path/to/decrypted_backup

# 4. 对 sysdiagnose 归档包执行专项分析（重点解析 Shutdown.log 与崩溃日志）
mvt-ios check-sysdiagnose \
  --iocs ~/.local/share/mvt/iocs/ \
  --output /path/to/sysdiag_report/ \
  sysdiagnose_*.tar.gz
```

---

## 三、iOS 关键系统数据库与异常取证锚点清单

在 `MVT` 自动化扫描之外，资深分析员常借助 **[iLEAPP](https://github.com/abrignoni/iLEAPP)** 与 `sqlite3` 手动核查以下高价值取证锚点，构建完整攻击时间线：

| 法证数据源 / 文件 | 位置来源 | 关键异常研判特征 |
| :--- | :--- | :--- |
| **`Shutdown.log`** | `sysdiagnose` (`logs/Shutdown/`) | 记录每次关机前正在终止的进程路径；**若出现位于 `/private/var/tmp/`、`/private/var/db/` 或随机命名路径的可执行进程名，属于极高危入侵特征** |
| **`DataUsage.sqlite` & `netusage.sqlite`** | 备份 (`WirelessDomain`) | 按进程名 (`ZPROCNAME`) 记录移动网络与 Wi-Fi 流量消耗；可发现系统正常进程之外的异常二进制名发起过外联流量 |
| **`sms.db` (iMessage 数据库)** | 备份 (`HomeDomain/Library/SMS/`) | 关联疑似零点击触发时间点前后来自陌生账号的异常消息、已撤回/空消息或可疑附件记录（结合 `timeline.csv` 交叉比对） |
| **Safari / WebKit 历史与缓存 (`History.db`, `Favicon.db`)** | 备份 (`HomeDomain/Library/Safari/`) | 排查诱导点击的短链接、水坑攻击域名与重定向上下游跳转链 |
| **崩溃报告 (`.ips` / `CrashReporter`)** | `sysdiagnose` / 备份 | 频繁出现 `IMTranscoderAgent`、`BlastDoor`、`WebContent`、`ImageIO`、`CoreAudio` 或系统守护进程的非正常 `EXC_BAD_ACCESS` / `PAC Failure` 崩溃，往往是零点击漏洞利用失败或探测的副产物 |
| **TCC 隐私授权库 (`TCC.db`)** | 备份 / 文件系统提取 | 检查是否存在未知 Bundle ID 被异常授予麦克风、摄像头、通讯录或完全磁盘访问权限 |
| **配置描述文件 (`ConfigurationProfiles`)** | 备份 (`ConfigProfileDomain`) | 核查是否被植入恶意根证书 CA（用于长期 HTTPS MITM 劫持）或未授权 MDM 策略 |

---

## 四、确认高风险入侵后的彻底处置与加固建议

1. **硬件级彻底重置（DFU 固件重刷）**：切勿仅在手机上点击“抹掉所有内容和设置”，应连接可信电脑进入 **DFU 模式** 使用官方最新签名 IPSW 完整恢复系统，**且不要恢复可疑旧备份**（避免带回恶意描述文件或受污染数据）。
2. **凭据全量轮换**：在另一台绝对可信的设备上修改 Apple ID 密码、开启硬件安全密钥（Security Keys）双重认证、撤销所有陌生受信任设备并轮换核心邮箱/银行/工作账号密码。
3. **针对高危目标开启 Lockdown Mode（锁定模式）**：前往 `设置 → 隐私与安全性 → 锁定模式` 开启系统级极限减面防护，并保持 iOS 自动安全更新常开。
