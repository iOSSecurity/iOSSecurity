# 05 - iOS 开发与逆向底层基础 (iOS Development & Internals Foundation)

> [⬅️ 返回主目录](../README.md) | [🧬 Mach-O](./macho-and-dyld4-internals.md) | [⚡ ARM64/PAC](./arm64-and-pac-cheatsheet.md) | [🦅 Swift ABI](./swift-abi-and-memory-safety.md) | [🔩 ObjC Runtime & Hook](./objc-runtime-and-hook-internals.md) | [🔐 密码学/SEP](./ios-cryptography-internals.md)

扎实的正向开发与底层编译运行时基础，是深入 iOS 逆向工程、漏洞挖掘与客户端加固的前提。本模块梳理了 iOS 安全工程师必备的五大核心底层基础。

---

## 一、语言运行时机制 (Objective-C & Swift Runtime)

### 1. Objective-C Runtime (`libobjc.A.dylib`)
Objective-C 是一门高度动态的面向对象语言，所有方法调用在编译后都会转化为 C 函数 **`objc_msgSend(receiver, selector, ...)`** 的消息派发过程：
- **核心原因（为什么 ObjC 极易被逆向和 Hook？）**：
  1. 为了支持动态消息派发与反射，即使开启了 Strip Symbols，编译器也必须在 Mach-O 的 `__DATA,__objc_classlist`、`__TEXT,__objc_methname` 等节中完整保留所有类名、方法名（Selector）、属性与协议元数据。
  2. 类的方法列表（`method_list_t`）存储着方法选择器 `SEL` 到具体实现函数指针 `IMP` 的映射。通过调用 `method_exchangeImplementations` 或 `class_replaceMethod`（即 **Method Swizzling**），即可在运行时任意劫持方法实现。
- **必读官方开源代码**：[apple-oss-distributions/objc4](https://github.com/apple-oss-distributions/objc4)

### 2. Swift Runtime 与逆向特点
Swift 采用静态派发（直接地址调用）、虚函数表派发（**V-Table** / Witness Table）以及可选的 `@objc dynamic` 消息派发相结合的机制：
- **Name Mangling（名称修饰）**：Swift 会将模块名、类名、函数名、参数类型及返回值编码为如 `_$s4MyApp14ViewControllerC11viewDidLoadyyF` 的修饰符号（可使用 `xcrun swift-demangle` 还原）。
- **Swift Metadata**：虽然静态函数符号可被剥离，但 Mach-O 中的 `__TEXT,__swift5_types`、`__swift5_proto`、`__swift5_fieldmd` 节仍保留了大量类型反射元数据（可使用 `ipsw` 或 `dsdump` 解析）。

---

## 二、Mach-O 二进制文件格式与 `dyld` 动态加载

### 1. Mach-O 文件三维结构
iOS 可执行文件、动态库（`.dylib` / `.framework`）以及内核扩展均采用 **Mach-O (Mach Object)** 格式：

```
+-------------------------------------------------------------------+
| 1. Mach-O Header (mach_header_64)                                 |
|    - Magic (0xFEEDFACF), CPU Type (ARM64), CPU Subtype (arm64e)   |
|    - Filetype (MH_EXECUTE / MH_DYLIB), Flags (MH_PIE, etc.)       |
+-------------------------------------------------------------------+
| 2. Load Commands (加载命令区，指导内核与 dyld 如何映射并初始化二进制)    |
|    - LC_SEGMENT_64 (__PAGEZERO, __TEXT, __DATA_CONST, __DATA)     |
|    - LC_LOAD_DYLIB (依赖的动态库路径，也是静态注入 dylib 的挂载点)      |
|    - LC_ENCRYPTION_INFO_64 (cryptoff, cryptsize, cryptid 脱壳标志) |
|    - LC_MAIN (程序入口偏移) / LC_CODE_SIGNATURE (代码签名块偏移)      |
+-------------------------------------------------------------------+
| 3. Segments & Sections (实际代码与数据段)                           |
|    - __TEXT: __text (机器码), __stubs, __cstring, __objc_methname  |
|    - __DATA: __got, __la_symbol_ptr (fishhook 目标), __objc_data  |
|    - __LINKEDIT: 符号表、字符串表、Chained Fixups、代码签名数据       |
+-------------------------------------------------------------------+
```

### 2. `dyld` (The Dynamic Link Editor) 加载流程
- 从 iOS 15+ 开始全面采用 **dyld4**，引入了预构建的 `PrebuiltLoader` 与 **`LC_DYLD_CHAINED_FIXUPS`**（链式重定位指针，同时集成 PAC 指针签名信息）。
- **安全对抗关键点**：
  - `dyld` 在加载主程序前会先加载所有 `LC_LOAD_DYLIB` 以及环境变量 `DYLD_INSERT_LIBRARIES` 指定的动态库。
  - **C++ 静态构造函数 (`__DATA,__mod_init_func` / `__attribute__((constructor))`)** 与 Objective-C 的 **`+load`** 方法均在 `main()` 函数执行前由 `dyld` 触发——这也是绝大多数越狱插件、反调试逻辑与脱壳代码交锋的第一战场。
- **必读官方开源代码**：
  - [apple-oss-distributions/dyld](https://github.com/apple-oss-distributions/dyld)
  - [apple-oss-distributions/xnu](https://github.com/apple-oss-distributions/xnu)

---

## 三、ARM64 / arm64e 汇编与调用约定 (Calling Convention)

逆向分析无源码的 iOS 二进制或编写 Inline Hook 时，必须熟练掌握 **AAPCS64 (ARM 64-bit Procedure Call Standard)**：

| 寄存器 | 用途说明 | 逆向调试实战技巧 (`lldb`) |
| :--- | :--- | :--- |
| **`X0` – `X7`** | 函数前 8 个整型/指针参数传递；**`X0`** 同时存放函数返回值 | 在 Objective-C 方法入口处：<br>• **`X0`** = `self`（当前对象实例指针）<br>• **`X1`** = `_cmd`（当前方法选择器 `SEL`，即 C 字符串指针）<br>• **`X2` ~ `X7`** = 方法显式传入的第 1~6 个参数<br>在 `lldb` 中可执行：`po $x0`、`p (char *)$x1`、`po $x2` |
| **`X8`** | 间接结果位置寄存器（当返回大型结构体时存放返回缓冲区地址） | 观察大结构体返回 |
| **`X9` – `X15`** | 调用者保存（Caller-saved）的临时寄存器 | 函数调用后值可能被覆盖 |
| **`X16`, `X17`** | 过程内调用临时寄存器（`IP0`, `IP1`），常用于 PLT/Stub 跳转与 PAC 签名计算 | 动态链接桩函数跳板常用 |
| **`X18`** | 平台保留寄存器（Apple 平台禁止用户代码随意修改） | 切勿在手写汇编中覆盖 |
| **`X19` – `X28`** | 被调用者保存（Callee-saved）寄存器 | 函数序言 (Prologue) 会将其压栈，尾声 (Epilogue) 恢复 |
| **`X29` (`FP`)** | 栈帧指针 (Frame Pointer)，指向当前函数栈帧底部 | 用于栈回溯 (`bt`) |
| **`X30` (`LR`)** | 链接寄存器 (Link Register)，保存函数调用 (`BL`) 后的返回地址 | 在 `arm64e` 下入栈前会执行 **`PACIBSP`** 签名，出栈返回前执行 **`AUTIBSP` / `RETAB`** 验签 |
| **`SP` / `PC`** | 栈顶指针（必须 16 字节对齐） / 当前程序计数器 | `register read pc sp` |

---

## 四、四大主流 Hook 技术的底层原理对比

| Hook 技术类型 | 代表框架 | 底层实现原理 | 适用目标与局限性 |
| :--- | :--- | :--- | :--- |
| **1. Method Swizzling** | `Objective-C Runtime` / `CaptainHook` / `Logos` | 修改类结构体 `class_rw_t` 方法列表中 `SEL` 对应的 `IMP` 函数指针 | 仅适用于 Objective-C 方法；极易被遍历 `IMP` 所属镜像 (`dladdr`) 检测 |
| **2. Symbol Table Hook (PLT/GOT Hook)** | `meta/fishhook` | 遍历 Mach-O 的 `__DATA,__got` 与 `__DATA,__la_symbol_ptr`（懒加载符号指针表），结合 `__LINKEDIT` 中的间接符号表定位外部 C 函数名并篡改表项指针 | 仅能 Hook **跨模块导入的动态库 C 函数**（如系统的 `open`、`sysctl`），无法 Hook 模块内部自定义 C 函数或静态内联调用；在现代 Chained Fixups 下需特殊适配 |
| **3. Inline Hook (指令补丁)** | `Cydia Substrate (MSHookFunction)` / `Dobby` / `ellekit` / `Frida Interceptor` | 直接修改目标函数入口前几条 ARM64 机器码指令为绝对跳转跳板（Trampoline，如 `LDR X16, #8; BR X16`），并将原指令备份修复到跳板区 | 可 Hook 任意有地址的 C/C++/Swift 内部函数；但会破坏 `__TEXT` 代码段内存哈希，容易触发内存完整性校验（CRCCheck） |
| **4. 硬件断点 / 异常 Hook** | 无痕 Hook (Exception Hook) | 利用 `task_set_exception_ports` 注册异常端口，并设置 ARM 硬件断点寄存器 (`MDSCR_EL1` / `DBGBVR`) 或内存页权限 (`mprotect`) 触发异常并在异常处理回调中劫持寄存器 | **不修改 `__TEXT` 段任何一字节机器码**，可完美绕过代码段 CRC 完整性检测，但硬件断点数量受限（通常 4~6 个） |

---

## 五、iOS 安全开发与底层学习资源

- **[Apple Open Source Releases](https://opensource.apple.com/releases/)** — Apple 历代 macOS / iOS 开源组件官方归档。
- **[apple-oss-distributions](https://github.com/apple-oss-distributions)** — Apple 官方 GitHub 开源组织（包含 `xnu`、`objc4`、`dyld`、`Security`、`WebKit` 等核心源码）。
- **[meta/fishhook](https://github.com/meta/fishhook)** — 阅读其不到 300 行的 C 代码是理解 Mach-O 动态链接与符号表的最佳教材。
- **[jmpews/Dobby](https://github.com/jmpews/Dobby)** — 轻量级、跨平台的全架构 Inline Hook 框架源码。
- **[LLVM Language Reference & Writing an LLVM Pass](https://llvm.org/docs/WritingAnLLVMPass.html)** — 学习编写自定义 Clang/LLVM 编译插件与 OLLVM 代码混淆的官方文档。
