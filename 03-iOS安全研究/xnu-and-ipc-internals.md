# XNU 内核架构、Mach IPC 与 XPC 服务安全审计指南

> [⬅️ 返回 03-iOS安全研究](./README.md) | [🛡️ 安全缓解机制演进全景](./security-mitigations-deep-dive.md) | [🏠 返回主目录](../README.md)

在现代 iOS 安全架构中，系统将特权功能拆分为数百个低权限与高权限系统守护进程（Daemons / LaunchDaemons），它们之间通过 **Mach IPC** 与封装其上的 **XPC (Cross-Process Communication)** 通信。理解 XNU 内核分层、Mach 端口权限模型以及 XPC 服务端鉴权逻辑，是深入系统级安全研究与沙盒边界审计的关键。

---

## 一、XNU 混合内核三层架构概览

```
+-------------------------------------------------------------------------+
|                        User Space (用户态进程)                           |
|   App Sandbox (mobile)  <==== XPC / Mach Messages ====>  System Daemons |
+=========================================================================+
|                    XNU Kernel (Darwin Hybrid Kernel)                    |
|  +---------------------------+  +------------------------------------+  |
|  |       BSD Subsystem       |  |           Mach Microkernel         |  |
|  |  POSIX / VFS / Sockets /  |  |  Tasks / Threads / Virtual Memory  |  |
|  |  Signals / Process Creds  |  |  Mach Ports / IPC / Scheduling     |  |
|  +---------------------------+  +------------------------------------+  |
|  +---------------------------+  +------------------------------------+  |
|  |   TrustedBSD MAC Layer    |  |         I/O Kit Framework          |  |
|  |  Sandbox.kext / AMFI.kext |  |  C++ UserClient Drivers & Hardware |  |
|  +---------------------------+  +------------------------------------+  |
+=========================================================================+
|              Hardware-Backed Monitors (Apple Silicon GXF)               |
|         SPTM (GL2 页表仲裁)  |  TXM (GL0 签名/权限)  |  SEP / Exclaves   |
+-------------------------------------------------------------------------+
```

---

## 二、Mach IPC 核心机制：Port、Right 与 MIG

Mach IPC 是整个 iOS 进程间通信和系统内核交互的底层基石（绝大多数系统能力并非通过传统 BSD `syscall`，而是通过向特定 Mach Port 发送消息 `mach_msg()` 实现）：

1. **Mach Port（端口）**：由内核维护的单向受保护消息队列，进程本身不直接拥有端口内存，而是通过**端口名称（`mach_port_name_t`）**引用其当前 IPC 命名空间（`ipc_space_t`）中的句柄。
2. **Mach Port Rights（端口能力权限）**：
   - **`Receive Right`（接收权）**：任意时刻全系统只能有**唯一一个任务（Task）**持有某端口的接收权（即服务端）。
   - **`Send Right`（发送权）**：可由多个客户端持有，允许向该端口投递消息。
   - **`Send-Once Right`（一次性发送权）**：常用于 RPC 响应回调，发送一条回复消息后由内核自动销毁。
3. **OOB（Out-of-Line）描述符与 Port 传递**：Mach 消息不仅可以携带内联字节，还能通过复杂消息描述符（`MACH_MSGH_BITS_COMPLEX`）在进程间**跨沙盒传递大块只读/写时复制内存页或转移其他 Mach Port 权限**。
4. **MIG (Mach Interface Generator)**：根据 `.defs` 接口定义文件自动生成 C 语言客户端序列化与服务端反序列化代码；历史上由于 MIG 对引用计数（Port Reference Counting）和 OOB 内存生命周期所有权语义极其微妙，一直是 XNU 内核漏洞审计的重点区域。

---

## 三、XPC 服务安全审计要点（高发提权漏洞模式剖析）

**XPC (`libxpc.dylib` / `NSXPCConnection`)** 是 Apple 在 Mach IPC 之上构建的现代化进程间通信框架（支持强类型字典、数组、文件描述符传递与按需拉起守护进程）。对系统级或跨进程 XPC 服务进行安全审计时，应重点核查以下四大经典缺陷模式：

### 1. 经典反模式：使用 `PID` 校验客户端身份（存在 PID 复用竞争漏洞）
- **错误写法**：服务端收到 XPC 请求后，调用 `xpc_connection_get_pid(conn)` 或 `[connection processIdentifier]` 获取客户端进程号，再拿这个 PID 去向系统查询签名或 Entitlements。
- **安全隐患（PID Reuse / `execve` Race）**：在服务端根据 PID 查询签名信息的瞬间，恶意客户端可以触发 `execve` 或退出令高权限系统进程复用同一 PID，导致服务端把高权限进程的身份误判给攻击者连接。
- **正确安全做法（使用不可伪造的 `audit_token_t`）**：
  - XNU 内核会为每一条跨进程 Mach/XPC 消息自动附加不可篡改的 **`audit_token_t`**（包含进程唯一版本号 `pidversion`、UID、GID 与内核绑定的签名状态）；
  - 服务端必须通过私有/系统接口 `SecTaskCreateWithAuditToken(NULL, auditToken)` 或现代 Apple 提供的 `SecCodeCopyGuestWithAttributes` + `kSecGuestAttributeAudit` 结合 **`SecCodeCheckValidityWithErrors`** 对客户端代码签名要求（Requirement）与特定 Entitlement 进行原子性校验。

### 2. 缺失或过宽的 Entitlement / 代码签名 Requirement 校验
- 审计 `NSXPCListenerDelegate` 的 `- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection`：
  - 若直接无条件 `return YES;` 且服务端拥有比客户端更高的权限（例如 root 或拥有特权 Entitlement），任何沙盒内应用只要能通过 `mach-lookup` 连上该服务，即可越权调用特权接口；
  - 若代码签名校验字符串未严格限定 `anchor apple` 或特定 `TeamIdentifier`（例如仅校验了 `Bundle Identifier`），攻击者即可自签一个同名 `BundleID` 应用绕过身份核验。

### 3. `NSXPCInterface` 反序列化类型白名单不严 (`NSSecureCoding`)
- `NSXPCConnection` 允许传递遵循 `NSSecureCoding` 的 Objective-C 对象；
- 若服务端在 `setClasses:forSelector:argumentIndex:ofReply:` 中放行了过于宽泛的父类（如 `NSObject` 或危险的自定义归档类），或错误使用未开启 `requiresSecureCoding = YES` 的 `NSKeyedUnarchiver`，可能引发对象类型混淆或逻辑越权。

### 4. 文件路径校验与符号链接遍历 (TOCTOU / Symlink Traversal)
- 若特权 XPC 服务端接收客户端传入的**文件路径字符串**并执行读/写/删除/修改权限操作，低权限客户端可通过构造符号链接（Symlink）诱导特权进程覆盖受保护文件；
- **安全原则**：跨进程传递文件应通过 **XPC 文件描述符 (`xpc_fd_create` / `NSFileHandle`)** 由低权限客户端先自行 `open()` 验证自身权限后再传递已打开的 FD 给服务端，彻底消除路径竞争。

---

## 四、Seatbelt 沙盒规则 (`.sb`) 与 I/O Kit 攻击面简介

1. **Seatbelt 沙盒配置**：
   - iOS 应用沙盒策略以编译后的 Scheme 风格规则（SBPL）存储在系统镜像中，可通过检查内核沙盒配置文件理解某进程究竟被允许执行哪些 `mach-lookup`（可连接哪些 XPC 服务）和 `iokit-open`（可打开哪些内核驱动 `IOUserClient`）。
   - 参考开源 WebKit 沙盒配置：[WebKit/Source/WebKit/Resources/SandboxProfiles/ios/](https://github.com/WebKit/WebKit/tree/main/Source/WebKit/Resources/SandboxProfiles/ios)
2. **I/O Kit `IOUserClient` 审计要点**：
   - `IOConnectCallMethod` / `externalMethod` 是用户态进入内核 C++ 驱动的主要入口；
   - 审计重点包括：标量/结构体输入边界检查 (`structureInputSize`)、整数溢出、并发调用下的锁机制缺失（Race Condition 引发的 UAF）以及内核指针未脱敏泄露（打破 KASLR）。
