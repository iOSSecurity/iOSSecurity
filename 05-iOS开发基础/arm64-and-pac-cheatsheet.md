# ARM64 / arm64e 逆向汇编与 PAC 指针认证速查手册

> [⬅️ 返回 05-iOS开发基础](./README.md) | [🧬 Mach-O 与 `dyld4` 深度解析](./macho-and-dyld4-internals.md) | [🏠 返回主目录](../README.md)

iPhone 5s 及以后所有现代 iOS 设备均运行在 **64 位 ARM64 (AArch64)** 架构上，A12 及更新芯片默认采用带硬件指针认证（PAC）的 **`arm64e`** ABI。本手册浓缩了静态反汇编（IDA Pro / Ghidra / Hopper）与动态调试（`lldb`）中最常用的指令、调用特征与 PAC 识别模式。

---

## 一、寄存器速查表 (AAPCS64 on Apple Platforms)

| 寄存器 | 位宽 / 别名 | 作用与调用约定 |
| :--- | :--- | :--- |
| **`X0` – `X7`** | 64-bit (`W0`–`W7` 低 32-bit) | 整型/指针参数传递（前 8 个参数）；**`X0`** 同时作为返回值寄存器 |
| **`X8`** | 64-bit (`XR`) | 间接结果地址寄存器（返回大型结构体时，由调用者传入目标缓冲区指针） |
| **`X9` – `X15`** | 64-bit | 调用者保存临时寄存器 (Caller-saved) |
| **`X16`, `X17`** | 64-bit (`IP0`, `IP1`) | 过程内调用临时寄存器，常用于 `__stubs` 跳转桩与 PAC 跳板 |
| **`X18`** | 64-bit | **Apple 平台保留寄存器**（严禁用户代码篡改） |
| **`X19` – `X28`** | 64-bit | 被调用者保存寄存器 (Callee-saved)，函数内若使用须先压栈保存 |
| **`X20` (Swift)** | 64-bit | Swift 方法调用中常作为 **`self` 上下文寄存器**（Swift Calling Convention） |
| **`X21` (Swift)** | 64-bit | Swift 抛出异常函数 (`throws`) 中的 **`swifterror` 错误指针寄存器** |
| **`X29` (`FP`)** | 64-bit | 栈帧指针 (Frame Pointer)，指向栈帧链表基址 |
| **`X30` (`LR`)** | 64-bit | 链接寄存器 (Link Register)，存放函数返回地址 |
| **`SP` / `PC`** | 64-bit | 栈顶指针（强制 16 字节对齐）/ 程序计数器 |
| **`XZR` / `WZR`** | 64/32-bit | 零寄存器（读取恒为 0，写入丢弃结果） |
| **`V0` – `V31`** | 128-bit (`Q`/`D`/`S`) | 浮点与 NEON SIMD 向量寄存器（`D0`–`D7` 用于浮点参数传递与返回） |

---

## 二、高频逆向汇编指令速查

### 1. 数据传输与 PC 相对寻址（定位字符串与全局变量的核心！）
```asm
MOV   X0, X1             ; 寄存器赋值: X0 = X1
MOV   X0, #0x1           ; 立即数赋值（返回 YES / true 常见写法）
LDR   X0, [X1, #0x10]    ; 从地址 (X1 + 0x10) 读取 8 字节加载到 X0
STR   X0, [SP, #0x20]    ; 将 X0 存入栈地址 (SP + 0x20)
LDP   X29, X30, [SP], #0x10 ; 一次出栈恢复 FP 和 LR（函数尾声常见）
STP   X29, X30, [SP, #-0x10]! ; 先 SP-=0x10，再压栈保存 FP 和 LR（函数序言常见）

; Apple ARM64 定位 __cstring 字符串 / __objc_selrefs / 全局变量的黄金组合：
ADRP  X8, #0x100024000@PAGE      ; 计算目标地址所在的 4KB 页基址
ADD   X8, X8, #0x120@PAGEOFF     ; 加上页内偏移 -> 得到精确字符串/变量地址
LDR   X0, [X8, #0x18@PAGEOFF]    ; 直接加载全局变量或 Selector 指针
```

### 2. 分支跳转与条件判断（定位校验逻辑的关键！）
```asm
BL    _objc_msgSend      ; 带返回地址的函数调用（将下一条指令地址写入 LR/X30）
B     0x1000084a0        ; 无条件跳转（或尾调用优化 Tail Call）
BLR   X8                 ; 间接函数指针调用（常见于 C++ 虚表、Swift V-Table、Block 调用）

CMP   W0, #0x0           ; 比较 W0 与 0，更新状态标志位 NZCV
B.EQ  loc_equal          ; 相等跳转 (Equal, Z==1)
B.NE  loc_not_equal      ; 不等跳转 (Not Equal, Z==0)
B.GT / B.LT / B.GE / B.LE ; 有符号大于/小于/大于等于/小于等于
B.HI / B.LO              ; 无符号大于/小于

CBZ   X0, loc_is_nil     ; Compare and Branch on Zero (若 X0 == 0 跳转，常见判空/判 false)
CBNZ  X0, loc_valid      ; Compare and Branch on Non-Zero (若 X0 != 0 跳转)
TBZ   W0, #0, loc_even   ; Test Bit and Branch if Zero (检测最低位是否为 0，常用于 BOOL 判断)
TBNZ  W0, #0, loc_true   ; Test Bit and Branch if Non-Zero
CSEL  X0, X1, X2, EQ     ; 条件选择：若 EQ 成立则 X0=X1，否则 X0=X2（无分支优化）
```

### 3. 系统调用 (Direct Syscall)
```asm
; 在内联反调试或底层 libsystem 中，常直接通过 SVC 指令陷入 XNU 内核：
MOV   X16, #0x1a         ; X16 存放 BSD 系统调用号（如 26 = SYS_ptrace, 202 = SYS_sysctl）
SVC   #0x80              ; 触发 Supervisor Call 陷入内核态执行系统调用
```

---

## 三、Objective-C 与 Swift 调用特征汇编识别

### 1. 识别 Objective-C 方法调用
```asm
; Objective-C: BOOL ok = [validator verifyToken:token];
ADRP  X8, #selRef_verifyToken_@PAGE
LDR   X1, [X8, #selRef_verifyToken_@PAGEOFF] ; X1 = _cmd (@selector(verifyToken:))
MOV   X0, X19                                ; X0 = self (validator 实例)
MOV   X2, X20                                ; X2 = 第一个显式参数 (token)
BL    _objc_msgSend                          ; 派发消息，返回值存放在 W0/X0
```
> 💡 **iOS 15+ Xcode Stub 优化**：现代编译器常将高频 `objc_msgSend` 生成为专用桩函数 **`_objc_msgSend$verifyToken:`**，此时调用点无需手动填充 `X1`，极大减小二进制体积且更易于静态反编译直接读出方法名。

### 2. 识别 Swift 方法调用特征
- **静态直接调用**：`BL _$s4MyApp11AuthManagerC6verifyySbSSF`（直接调用 Mangled 符号，无需 `objc_msgSend`）；
- **寄存器约定差异**：Swift 类实例的 `self` 通常存放在 **`X20`**（而非 `X0`），第一个显式参数从 **`X0`** 开始传递，且 `swift_retain` / `swift_release` 频繁出现于引用计数边界。

---

## 四、`arm64e` PAC (Pointer Authentication Code) 指令速查

在 `arm64e` 二进制（系统动态库、内核、`dyld` 及高安全二进制）中，你会频繁看到带 PAC 签名与验签后缀的指令：

| 指令 | 类型 | 语义说明 |
| :--- | :--- | :--- |
| **`PACIBSP`** | 入口签名 | 函数序言首条指令：使用 `IB` 密钥和当前 `SP` 作为上下文，为返回地址 `LR (X30)` 签上 PAC 认证码 |
| **`AUTIBSP`** | 验签 | 函数尾声：使用 `IB` 密钥和 `SP` 校验 `LR` 上的 PAC 签名，若被篡改则破坏高位指针使其解引用崩溃 |
| **`RETAB`** | 验签并返回 | 原子化执行 `AUTIBSP + RET`，是 `arm64e` 函数标准返回指令（取代普通 `RET`） |
| **`BLRAA Xn, Xm`** / **`BLRAB`** | 验签并间接调用 | 先用 `IA`/`IB` 密钥 + 上下文 `Xm` 验证函数指针 `Xn` 的 PAC 签名，再跳转执行（保护虚表与回调指针） |
| **`BRAA` / `BRAB`** | 验签并尾跳转 | 校验指针签名后无返回跳转（常用于 `__auth_stubs` 外部动态库调用桩） |
| **`PACDA` / `AUTDA`** | 数据指针签/验 | 保护关键数据指针（如 ObjC `isa` 指针、C++ `vtable` 指针）防止伪造对象攻击 |
| **`XPACI` / `XPACD`** | 剥离 PAC | 清除指令/数据指针高位的 PAC 签名比特，还原原始虚拟地址（仅用于日志打印或地址比对） |
