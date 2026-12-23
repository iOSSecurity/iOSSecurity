# Objective-C Runtime 内存布局与四大 Hook 技术底层剖析

> [⬅️ 返回 05-iOS开发基础](./README.md) | [🧬 Mach-O 与 `dyld4` 解析](./macho-and-dyld4-internals.md) | [🦅 Swift ABI 与内存安全](./swift-abi-and-memory-safety.md) | [🏠 返回主目录](../README.md)

理解 `libobjc.A.dylib` 的类结构体内存布局、消息派发极速路径以及四大 Hook 技术的底层原理与蓝队反检测机制，是打通 iOS 逆向分析与客户端运行时防篡改（RASP）的最后一公里。

---

## 一、Objective-C 对象与类的底层内存布局

在 64 位 ARM64 iOS 上，每个 Objective-C 对象本质上是一个首字段为 **`isa` (Non-Pointer ISA)** 的 C 结构体：

```
+-------------------------------------------------------------+
| Instance (对象实例)                                          |
|   [0x00] isa_t (64-bit 位域：shiftcls 类指针 + 引用计数 + 标志)|
|   [0x08] ivar_1, ivar_2, ...                                |
+---------------------------┬---------------------------------+
                            │ (shiftcls & ISA_MASK; arm64e 需 PAC 验签)
                            ▼
+-------------------------------------------------------------+
| objc_class (类对象结构体)                                    |
|   [0x00] isa -> MetaClass (元类，保存类方法 `+method`)        |
|   [0x08] superclass -> 父类指针                              |
|   [0x10] cache_t (高频方法散列表缓存 SEL -> IMP，加速派发)     |
|   [0x20] bits -> class_rw_t (运行期可读写的类扩展结构)        |
|            ├── ro -> class_ro_t (编译期只读：类名/ivar布局)   |
|            ├── methods (method_list_t: SEL + types + IMP)   |
|            ├── properties / protocols                       |
+-------------------------------------------------------------+
```

### `objc_msgSend` ARM64 汇编极速派发路径
1. 检查接收者 `X0` (`self`) 是否为 `nil` 或 Tagged Pointer（小整数/短字符串直接编码在指针位内）；
2. 读取 `[X0]` 取出 `isa` 并掩码解出 `objc_class *`；
3. 在 `cache_t` 哈希桶中用 `X1` (`_cmd` Selector) 极速比对：
   - **命中（Fast Path，占 >95% 调用）**：直接 `BRAA` / `BR` 跳转至缓存中的 `IMP` 函数地址；
   - **未命中（Slow Path）**：跳转 C 函数 `lookUpImpOrForward`，依次查找本类 `method_list_t` → 父类链 → 动态方法解析 (`resolveInstanceMethod:`) → 消息转发 (`forwardingTargetForSelector:` / `forwardInvocation:`)。

---

## 二、`fishhook` (PLT / GOT 符号表重绑定) 完整寻址链

Meta 开源的 `fishhook` 是理解 Mach-O 动态链接符号解析的最佳教材，其核心步骤如下：

```
1. 遍历所有加载镜像 (_dyld_register_func_for_add_image)
2. 定位 Mach-O 中的关键加载命令与段：
   - LC_SYMTAB       -> 符号表 (nlist_64 数组) + 字符串表 (strtab)
   - LC_DYSYMTAB     -> 间接符号表 (indirect_symtab，存储指向 symtab 的索引数组)
   - __DATA / __DATA_CONST 中的 __nl_symbol_ptr / __la_symbol_ptr / __got 节
3. 对指针表中的第 i 个槽位：
   - 查表 indirect_symtab[section.reserved1 + i] -> 得到 symtab_index
   - 查表 symtab[symtab_index].n_un.n_strx -> 在 strtab 中读出函数名（如 "_open"）
   - 若函数名匹配目标，则将该指针表槽位指向新的自定义函数指针（现代 __DATA_CONST 需先处理只读页权限）
```

> ⚠️ **技术局限性**：`fishhook` 只能 Hook **通过动态链接导入的外部 C 函数**（如 `libSystem` 提供的 `open`/`sysctl`/`CCCrypt`），无法拦截二进制内部自定义静态函数或内联汇编 `SVC #0x80` 系统调用。

---

## 三、Inline Hook 与蓝队 Hook 检测防御原理

### 1. Inline Hook 底层跳板机制
对于无法通过 Method Swizzling 或符号表劫持的内部 C/Swift 函数，Inline Hook（如 `ellekit` / `Dobby` / `Substrate`）会将目标函数入口的 16 字节 ARM64 指令覆写为绝对跳转跳板：
```asm
LDR  X16, #8        ; 加载紧随其后的 64 位目标替换函数地址到 X16
BR   X16            ; 无条件跳转到 Hook 处理函数
.quad 0x0000000108123456
```
同时将被覆盖的原指令（修正 PC 相对寻址如 `ADRP`/`B` 后）拷贝至独立跳板内存块以支持调用原函数。

### 2. 蓝队如何检测运行时方法/函数是否被 Hook？
1. **ObjC `IMP` 所属镜像校验 (`dladdr`)**：
   - 使用 `class_getMethodImplementation(cls, sel)` 获取关键安全方法（如签名、证书校验、支付确认）的真实 `IMP`；
   - 调用 `dladdr((void *)imp, &info)` 检查 `info.dli_fname` 是否严格位于主可执行文件或预期的系统库路径中——若落入未知 `.dylib` 或匿名动态内存页，即可判定被 Method Swizzling 劫持。
2. **代码段指令特征与内存哈希校验**：
   - 检查关键 C 函数入口前 8 字节是否被篡改为 `LDR X16, #8; BR X16` (`0x58000050` / `0xD61F0200`) 等典型 Inline Hook 跳板特征码；
   - 定期在后台线程对关键安全函数或 `__TEXT,__text` 子区间计算 SHA-256 摘要并与基准校验和比对。
