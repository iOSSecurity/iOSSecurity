# 现代 iOS 网络抓包、证书信任链与底层流量分析实战指南

> [⬅️ 返回 02-iOS安全测试](./README.md) | [🏠 返回主目录](../README.md)

在现代 iOS（iOS 15–18+）应用安全测试与合规审计中，仅仅配置 HTTP 代理往往会遇到 **SSL 握手失败、证书不受信任、应用忽略系统代理、HTTP/3 (QUIC) 逃逸抓包或双向认证 (mTLS)** 等问题。本指南系统梳理从基础代理到内核虚拟网卡抓包的完整实战排障方案。

---

## 一、主流抓包与流量分析工具选型对比

| 工具名称 | 核心优势 | 适用场景 | 平台支持 |
| :--- | :--- | :--- | :--- |
| **Burp Suite** | 行业标准安全测试代理：支持 Repeater 重放、Intruder、自定义插件与精准流量拦截篡改 | Web API 渗透测试、鉴权越权验证、请求签名分析 | macOS / Win / Linux |
| **Proxyman** | 原生 macOS 极致性能，内置 **iOS 证书一键引导安装**、GraphQL/Protobuf/gRPC 可视化解析与脚本断点 | iOS 研发自测、快速隐私合规抓包、现代协议调试 | macOS / iOS / Win |
| **Charles Proxy** | 老牌稳定，Map Local/Remote、Throttle 弱网模拟与 SSL Proxying 配置直观 | 常规 HTTPS 业务接口与隐私合规（同意前采集）核查 | macOS / Win / Linux |
| **mitmproxy (`mitmweb`)** | 开源可编程 Python 代理，支持编写 Python Addon 自动化检测明文 PII 泄露或弱加密字段 | 自动化 CI 隐私合规监测、自定义二进制协议解码 | 全平台 |
| **Wireshark + `rvictl`** | 捕获设备底层原始网卡数据帧（TCP/UDP/DNS/QUIC/TLS 握手），**完全不受 App 是否走系统代理限制** | 审计非 HTTP 私有长连接协议、检查 TLS 版本/密码套件与 SNI | macOS (配合 Xcode) |

---

## 二、现代 iOS HTTPS 代理抓包标准配置流程（最易遗漏的第 4 步）

在授权测试机上配置 HTTPS 代理时，必须完整执行以下 4 步，缺少第 4 步将导致所有 HTTPS 请求报错（`-1202` 证书不受信任）：

1. **配置电脑端代理监听**：开启 Burp / Charles / Proxyman 监听端口（如 `8080` / `8888`），勾选允许局域网接入，并确认 macOS 防火墙未拦截该端口。
2. **iOS Wi-Fi 代理指向电脑 IP**：`设置 → Wi-Fi → 点击当前网络 (i) → 配置代理 → 手动`，填入电脑局域网 IP 与端口。
3. **下载并安装根证书描述文件**：
   - 使用 **Safari**（不要用微信/第三方浏览器）访问代理证书下载地址（如 `http://chls.pro/ssl`、`http://burp` 或 `http://proxy.man/ssl`）；
   - 前往 `设置 → 通用 → VPN 与设备管理` 找到已下载的描述文件点击**安装**。
4. **开启系统级根证书完全信任（关键！）**：
   - 前往 **`设置 → 通用 → 关于本机 → 证书信任设置`**；
   - 打开刚刚安装的代理根证书对应的开关（**针对根证书启用完全信任**）。

> ⚠️ **iOS 13+ Apple 证书有效期硬性要求**：Apple 强制要求所有用户安装的 TLS 服务端叶子证书有效期不得超过 **398 天**（旧版代理生成的多年期证书会被直接拒绝，需升级抓包工具版本），且必须包含 `Subject Alternative Name (SAN)` 与 `ExtendedKeyUsage: serverAuth` 字段。

---

## 三、绕开代理盲区：底层流量与非 HTTP 协议捕获方案

许多金融类、IM 聊天类或自研网络栈（如 Cronet / Mars / 裸 Socket / QUIC）的 iOS App 会显式配置 `connectionProxyDictionary = [:]` 忽略系统 HTTP 代理，或使用 UDP 承载 **HTTP/3 (QUIC)**。此时应采用以下两种标准方案：

### 方案 A：Apple 官方 `rvictl` 远程虚拟网卡抓包（无需越狱）
通过 USB 数据线将 iOS 设备连接至 Mac，利用 Xcode 自带的 `rvictl` 在 Mac 上映射出设备的原始网络接口 `rvi0`：

```bash
# 1. 获取已连接 iOS 设备的 UDID
idevice_id -l
# 或使用 Xcode 工具：xcrun xctrace list devices

# 2. 为设备创建远程虚拟网卡接口 rvi0
rvictl -s <DEVICE_UDID>
rvictl -l   # 确认 rvi0 已就绪

# 3. 使用 tcpdump 或 Wireshark 直接抓取全量底层流量（含 DNS、TLS ClientHello、QUIC、TCP 私有协议）
sudo tcpdump -i rvi0 -n -s 0 -w ios_raw_traffic.pcap

# 4. 快速过滤统计设备所有明文 HTTP (80) 与非加密连接
tshark -r ios_raw_traffic.pcap -Y "http.request" -T fields -e ip.dst -e http.host -e http.request.uri

# 5. 检查应用是否使用弱 TLS 版本（TLS 1.0 / 1.1）
tshark -r ios_raw_traffic.pcap -Y "tls.handshake.type == 1" -T fields -e tls.handshake.extensions_server_name -e tls.handshake.version

# 6. 测试完成后务必关闭虚拟网卡释放资源
rvictl -x <DEVICE_UDID>
```

### 方案 B：VPN 透明代理（TUN/TAP 层截获）
当需要解码忽略系统 HTTP 代理的 TCP/HTTPS 流量时，可在测试机端使用支持透明代理规则的工具（如 Shadowrocket / Surge / Quantumult / Knot 等合规网络调试工具），在 TUN 虚拟网卡层将目标 App 的 443/80 流量透明转发至电脑端的 Burp Suite / Proxyman 代理端口。

---

## 四、抓包高频故障排障速查表

| 故障现象 | 常见根因 | 排查与解决方式 |
| :--- | :--- | :--- |
| 抓包工具看到大量 `CONNECT` 后立刻报 `TLS Handshake Failed` / `Certificate Unknown` | 1. 未开启“证书信任设置”完全信任；<br>2. App 启用了 **SSL Pinning**（`NSPinnedDomains` 或自定义证书校验）；<br>3. 服务端启用了双向认证 (**mTLS**) | 1. 核实 `关于本机 → 证书信任设置`；<br>2. 在合规自测阶段应使用测试构建包（禁用 Pinning 或替换为测试证书），或结合 `02-iOS安全测试/frida-audit/network-audit.js` 确认是否触发了自定义 `didReceiveChallenge:`；<br>3. 若为 mTLS，需在抓包工具中导入测试客户端 `.p12` 证书 |
| Safari 能正常抓包，但目标 App 抓不到任何流量 | App 使用了 `URLSessionConfiguration` 禁用了系统代理、使用了第三方网络库（Cronet/Flutter `HttpClient`）或走了 UDP QUIC | 改用 **`rvictl` + Wireshark** 确认目标 IP/端口/协议类型；若为 QUIC (UDP 443)，可在测试路由/代理中阻断 UDP 443 促使其自动回退至 TCP HTTP/2 |
| 仅部分接口抓不到，且控制台无报错 | 代理工具未将对应域名或非标准端口（如 `8443`）加入 SSL Proxying 列表 | 在 Charles/Proxyman 的 SSL Proxying 规则中配置 `*:*` 或显式添加目标域名与端口 |
| 抓包后返回内容为乱码或不可读二进制 | 响应使用了 `gzip`/`br` (Brotli) 压缩、Protobuf、FlatBuffers 或应用层自定义二次加密 | 确认抓包工具开启自动解压缩；若为 Protobuf，导入 `.proto` 或使用 `protoc --decode_raw` 查看字段结构 |
