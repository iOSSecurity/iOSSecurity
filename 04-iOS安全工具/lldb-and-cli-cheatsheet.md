# iOS 安全分析高频命令行速查手册 (LLDB / Mach-O / IPSW / Network CLI)

> [⬅️ 返回 04-iOS安全工具](./README.md) | [🏠 返回主目录](../README.md)

本手册汇总了 iOS 静态二进制分析、固件研究、代码签名检查、`lldb` 动态调试、真机设备通信与底层抓包中最常用的命令行组合，方便实战时即查即用。

---

## 一、Mach-O 静态分析与安全编译选项检查 (`otool` / `nm` / `rabin2` / `file`)

```bash
# 1. 查看二进制包含的 CPU 架构切片 (Fat Universal vs Thin arm64/arm64e)
file Payload/App.app/App
lipo -info Payload/App.app/App

# 2. 检查 Mach-O Header Flags（重点确认包含 PIE 标志）
otool -hv Payload/App.app/App

# 3. 检查 FairPlay DRM 加密状态（cryptid 0 = 未加密/已脱壳，1 = 已加密）
otool -l Payload/App.app/App | grep -A 5 LC_ENCRYPTION_INFO

# 4. 查看二进制链接的所有动态库依赖（排查是否被注入异常 .dylib 或第三方 SDK）
otool -L Payload/App.app/App

# 5. 检查 Stack Canary（栈溢出保护）与 ARC（自动引用计数）符号
nm -u Payload/App.app/App | grep -E "stack_chk_guard|stack_chk_fail|objc_release|swift_release"

# 6. 使用 radare2 旗下的 rabin2 一键查看全部安全保护摘要
rabin2 -I Payload/App.app/App

# 7. 查看二进制是否剥离调试符号表，并提取可读字符串
nm Payload/App.app/App | head -n 50
strings -n 6 Payload/App.app/App | grep -Ei "http://|https://|BEGIN .*PRIVATE KEY|AKIA|LTAI"

# 8. 还原 Swift 修饰符号名称 (Name Demangling)
xcrun swift-demangle '_$s4MyApp14ViewControllerC11viewDidLoadyyF'
```

---

## 二、代码签名、描述文件与 Entitlements 审计 (`codesign` / `security` / `plutil`)

```bash
# 1. 验证 .app 包签名完整性与证书链信息
codesign -dv --verbose=4 Payload/App.app
codesign --verify --deep --strict --verbose=2 Payload/App.app

# 2. 导出嵌入式 Entitlements（重点关注 get-task-allow、keychain-access-groups、application-groups）
codesign -d --entitlements :- Payload/App.app

# 3. 解密并查看 embedded.mobileprovision 中的完整 XML 内容
security cms -D -i Payload/App.app/embedded.mobileprovision

# 4. 将二进制格式的 Info.plist / PrivacyInfo.xcprivacy 转为可读 XML 或直接打印
plutil -p Payload/App.app/Info.plist
plutil -convert xml1 Payload/App.app/Info.plist -o Info.xml
```

---

## 三、现代固件与 `dyld_shared_cache` 瑞士军刀 (`blacktop/ipsw`)

```bash
# 1. 安装 ipsw (macOS)
brew install blacktop/tap/ipsw

# 2. 查看并下载指定设备与版本的官方 IPSW 固件信息
ipsw download ipsw --device iPhone16,1 --latest --urls

# 3. 提取 Mach-O 的 Objective-C 头文件（兼容现代 Chained Fixups 与 Swift 元数据）
ipsw class-dump Payload/App.app/App --headers -o ./Headers/

# 4. 从 IPSW 中提取并解析 kernelcache 与系统动态库共享缓存
ipsw extract --kernel iPhone_xxx_Restore.ipsw
ipsw kernel dec kernelcache.release.iphone*
ipsw dyld info dyld_shared_cache_arm64e
ipsw dyld extract dyld_shared_cache_arm64e Security
```

---

## 四、`lldb` ARM64 / Objective-C 动态调试高频命令

在合法授权的开发调试或靶场逆向环境中，以下 `lldb` 命令可显著提升定位效率：

```lldb
# 1. 查看当前进程加载的所有镜像及其 ASLR 随机偏移 (slide)
image list -o -f

# 2. 按符号名或内存地址下断点（基址 + ASLR slide）
breakpoint set -n "-[LoginViewController verifyPassword:]"
br s -a 0x0000000104000000+0x12340

# 3. 在 Objective-C 方法断点处快速查看 self、_cmd 及参数（AAPCS64 约定）
register read x0 x1 x2 x3
po $x0                      # 打印 self 对象
p (char *)$x1               # 打印当前方法选择器 SEL (_cmd)
po $x2                      # 打印第一个显式对象参数

# 4. 内存读写与反汇编查看
memory read -fx -s8 -c8 $sp # 以 8 字节十六进制格式读取栈顶 8 个槽位
disassemble -f              # 反汇编当前所在函数
disassemble -s $pc -c 20    # 从当前 PC 起反汇编 20 条 ARM64 指令

# 5. 观察调用栈与监控内存地址写入（硬件 Watchpoint）
bt                          # 打印当前线程完整调用栈
watchpoint set expression -w write -- 0x16fd01234

# 6. 单步调试与强制返回（测试验证逻辑分支）
ni                          # 汇编级单步步过 (Next Instruction)
si                          # 汇编级单步步入 (Step Instruction)
c                           # 继续执行 (Continue)
```

---

## 五、真机设备连接、日志监测与底层流量抓取 (`libimobiledevice` / `rvictl`)

```bash
# 1. 安装 libimobiledevice 工具集 (macOS)
brew install libimobiledevice

# 2. 列出已连接 iOS 设备 UDID 与基本信息
idevice_id -l
ideviceinfo

# 3. 实时监测设备系统控制台日志（排查敏感信息明文日志泄露）
idevicesyslog | grep -Ei "MyApp|token|password|secret|Authorization"

# 4. 列出设备已安装应用（含 Bundle ID）
ideviceinstaller -l

# 5. 建立 USB 端口映射（将设备本地端口映射到 Mac，替代 SSH/Frida 无线依赖）
iproxy 2222 22

# 6. 使用 Apple 官方 rvictl 创建远程虚拟网卡接口，配合 Wireshark/tcpdump 抓取底层原始流量
#    （可绕过代理设置限制，观测非 HTTP 协议与全量 TCP/UDP/TLS 握手包）
rvictl -s <DEVICE_UDID>
tcpdump -i rvi0 -w ios_capture.pcap
# 抓包结束后销毁虚拟网卡接口：
rvictl -x <DEVICE_UDID>
```
