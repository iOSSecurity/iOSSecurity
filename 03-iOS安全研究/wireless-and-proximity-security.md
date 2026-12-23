# Apple 无线协议与近场通信安全研究指南 (AWDL / AirDrop / BLE / Find My / UWB)

> [⬅️ 返回 03-iOS安全研究](./README.md) | [⚙️ XNU 与 XPC 安全指南](./xnu-and-ipc-internals.md) | [🏠 返回主目录](../README.md)

除了互联网远程入口（Safari / iMessage）与应用沙盒外，Apple 生态拥有全球最庞大的**近场无线协同协议栈**（Continuity 连续互通、AirDrop、AirPlay、Handoff、Find My、UWB 精确查找）。这些协议常年在后台常驻监听且无需用户交互，一直是顶级安全会议（USENIX Security / BlackHat / Project Zero）的研究重镇。

---

## 一、Apple 无线近场生态攻击面与协议架构总览

| 协议 / 功能 | 底层传输媒介 | 核心运行组件 | 典型安全与隐私研究方向 |
| :--- | :--- | :--- | :--- |
| **AWDL** *(Apple Wireless Direct Link)* | 私有低延迟点对点 Wi-Fi (802.11 扩展) | 内核驱动 (`IO80211Family`) & 用户态守护进程 | 无线近距无交互内核内存安全（如 2020 年 Ian Beer 经典 AWDL 研究推动 Apple 大幅重构无线内核隔离）、帧解析与信道同步 |
| **AirDrop** | BLE 唤醒发现 + AWDL 高速传输 + TLS 双向认证 | `sharingd` | 联系人哈希比对隐私泄露（SEEMOO Lab *PrivateDrop* 研究指出早期 SHA-256 短截断哈希可被离线查表还原手机号/邮箱）、接收权限默认收紧为“仅限联系人 / 10 分钟限制” |
| **Continuity / Handoff** | BLE 广播帧 (Manufacturer Specific Data `0x004C`) | `sharingd` / `bluetoothd` | BLE 广播载荷中的设备状态、Wi-Fi 状态、电池/操作系统版本指纹泄露分析与随机 MAC 地址防追踪机制验证 |
| **Find My Network (AirTag)** | 滚动 BLE 公钥广播 + 端到端加密中继上传 | `searchpartyd` / `locationd` | 基于 P-224 椭圆曲线密钥派生实现的匿名离线定位密码模型、第三方蓝牙设备接入研究（*OpenHaystack*）、以及防恶意追踪告警机制评估 |
| **Bluetooth (Classic / BLE)** | 蓝牙基带芯片与宿主协议栈 | `bluetoothd` / `BlueTool` | 守护进程协议解析 Fuzzing（如 SEEMOO Lab 开源的 `ToothPicker` 进程内覆盖率引导模糊测试） |
| **UWB (Ultra Wideband, U1/U2 芯片)** | 超宽带脉冲飞行时间 (ToF) 测距 | 独立 UWB 协处理器固件 | 精准空间测距安全边界、中继攻击 (Relay Attack) 防护与数字车钥匙 (CarKey) 协议安全性 |

---

## 二、Find My 离线查找网络隐私密码学设计亮点

Apple Find My 网络是现代密码工程中兼顾“全球数十亿设备匿名众包定位”与“Apple 自身无法解密位置”的经典范本：
1. **滚动公钥机制**：离线设备（或 AirTag）与配对主设备共享一对静态种子密钥，每 15 分钟通过单向密钥派生函数滚动生成新的椭圆曲线公钥 `P_i` 并通过 BLE 广播（防止路人通过固定 MAC 地址或静态公钥追踪物理轨迹）。
2. **端到端位置加密**：路过的陌生 iPhone 收到广播公钥 `P_i` 后，使用 `P_i` 将当前 GPS 坐标执行 **ECIES 加密**，并以 `SHA-256(P_i)` 作为索引匿名上传至 Apple 服务器——Apple 服务器既不知道谁上传了报告，也无法解密密文坐标。
3. **所有者按索引解密**：设备失主在离线查找 App 中本地推算出对应时间窗口内的 `SHA-256(P_i)` 索引列表向服务器拉取密文，并用本地私钥解密还原精确位置。

---

## 三、合法学术研究与开源协议分析工具推荐

- **[seemoo-lab/owl](https://github.com/seemoo-lab/owl)** — SEEMOO Lab 开源的 Linux 平台 AWDL 协议兼容实现，适合在实验室环境中抓包学习 AWDL 同步与帧结构。
- **[seemoo-lab/opendrop](https://github.com/seemoo-lab/opendrop)** — 开源 AirDrop 协议实现，便于分析 AirDrop 的 mDNS 服务发现、HTTPS/TLS 认证及联系人哈希交互流程。
- **[seemoo-lab/openhaystack](https://github.com/seemoo-lab/openhaystack)** — 用于研究 Apple Find My 网络广播协议与离线追踪防御机制的学术开源框架。
- **[seemoo-lab/toothpicker](https://github.com/seemoo-lab/toothpicker)** — 面向 iOS 蓝牙守护进程的覆盖率引导 Fuzzing 研究框架。
