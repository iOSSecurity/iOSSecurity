# Mach-O 二进制格式与 `dyld4` 动态加载深度解析

> [⬅️ 返回 05-iOS开发基础](./README.md) | [🏠 返回主目录](../README.md)

理解 **Mach-O (Mach Object)** 的二进制布局以及 **`dyld` (Dynamic Link Editor)** 的加载、重定位与初始化时序，是掌握 iOS 二进制静态分析、代码签名机制、`fishhook` 原理、动态库加载安全与客户端完整性校验的核心基础。

---

## 一、通用二进制 (Universal / Fat Binary) 与切片结构

为了在同一文件中兼容多种架构（例如早期的 `armv7` + `arm64`，或 macOS 上的 `x86_64` + `arm64`），Apple 定义了 **Fat Binary** 容器格式：

```
+-------------------------------------------------------------+
| fat_header (Big-Endian)                                     |
|   magic = 0xCAFEBABE (FAT_MAGIC) / 0xCAFEBABF (FAT_MAGIC_64)|
|   nfat_arch = 切片数量                                       |
+-------------------------------------------------------------+
| fat_arch[0]: cputype, cpusubtype, offset, size, align       |
| fat_arch[1]: cputype, cpusubtype, offset, size, align       |
+-------------------------------------------------------------+
| Slice 0 (Offset -> 完整的 Thin Mach-O 文件)                  |
+-------------------------------------------------------------+
| Slice 1 (Offset -> 完整的 Thin Mach-O 文件)                  |
+-------------------------------------------------------------+
```

> 💡 现代 iOS App 上架 App Store 时会通过 **App Thinning** 拆分为单一 `arm64` / `arm64e` 切片；在静态分析或编写自动化解析工具（如本仓库的 [`ipa_audit.py`](../04-iOS安全工具/scripts/ipa_audit.py)）时，需同时兼容 Fat Header（大端序）与 Thin `mach_header_64`（ARM64 小端序）。

---

## 二、64 位 Thin Mach-O 三段式结构详解

### 1. Header (`mach_header_64`, 32 字节)
```c
struct mach_header_64 {
    uint32_t magic;      // 0xFEEDFACF (MH_MAGIC_64)
    cpu_type_t cputype;  // 0x0100000C (CPU_TYPE_ARM64)
    cpu_subtype_t cpusubtype; // 0 = arm64, 2 = arm64e (带 PAC 指针认证)
    uint32_t filetype;   // MH_EXECUTE(2), MH_DYLIB(6), MH_BUNDLE(8)
    uint32_t ncmds;      // Load Commands 数量
    uint32_t sizeofcmds; // Load Commands 总字节数
    uint32_t flags;      // 关键安全标志: MH_PIE (0x200000), MH_NO_HEAP_EXECUTION
    uint32_t reserved;   // 64位对齐保留字段
};
```

### 2. 高关注度 Load Commands（加载命令）
| Load Command | 安全与逆向意义 |
| :--- | :--- |
| **`LC_SEGMENT_64`** | 定义内核如何将文件段映射到虚拟内存及页面读写执行权限 (`initprot` / `maxprot`) |
| **`LC_LOAD_DYLIB` / `LC_LOAD_WEAK_DYLIB`** | 声明进程启动依赖的系统库与第三方 `.framework` / `.dylib`；静态重打包分析中常检查此处是否被新增非预期动态库 |
| **`LC_ENCRYPTION_INFO_64`** | 记录 App Store FairPlay DRM 加密区间 (`cryptoff`, `cryptsize`) 及标志位 `cryptid`（`0` 表示未加密/开发包，`1` 表示已加密） |
| **`LC_DYLD_CHAINED_FIXUPS`** | **iOS 15+ 现代重定位格式**：替代旧版 `LC_DYLD_INFO_ONLY`，以紧凑链表方式将指针 rebase、外部符号 bind 与 `arm64e` PAC 签名元数据直接编码进 `__DATA` 段 |
| **`LC_FUNCTION_STARTS`** | 压缩编码记录二进制内所有函数的起始偏移（即便剥离符号表，反编译工具也能借此准确识别函数边界） |
| **`LC_MAIN`** | 指定 `main()` 函数相对于 `__TEXT` 段的入口偏移 (`entryoff`) |
| **`LC_CODE_SIGNATURE`** | 指向 `__LINKEDIT` 末尾的代码签名超块（SuperBlob：含 `CodeDirectory` 页哈希、Entitlements XML 与 CMS 证书链） |

### 3. 四大核心 Segment（段）与关键 Section（节）
- **`__PAGEZERO`**：起始虚拟地址 `0x0`，大小 `4GB`（`0x100000000`），权限 `---`（不可读、不可写、不可执行），专门捕获空指针解引用，防止低地址内存映射攻击。
- **`__TEXT` (`r-x`，只读可执行)**：
  - `__text`：编译生成的 ARM64 机器码指令；
  - `__stubs` / `__stub_helper`：外部动态库函数调用桩；
  - `__cstring` / `__objc_methname` / `__objc_classname`：C 字符串常量与 Objective-C 元数据；
  - `__swift5_types` / `__swift5_fieldmd`：Swift 类型与属性反射元数据。
- **`__DATA_CONST` (`rw-` 加载后转为 `r--`) & `__DATA` (`rw-`，可读可写不可执行)**：
  - `__got` / `__la_symbol_ptr`：外部符号指针表（传统 `fishhook` 重绑定的核心目标，现代二进制在 `__DATA_CONST,__auth_got` 中受 PAC 与只读页保护）；
  - `__objc_classlist` / `__objc_data`：Objective-C 类结构体与方法列表；
  - `__mod_init_func`：C/C++ 静态构造函数 (`__attribute__((constructor))`) 指针数组。
- **`__LINKEDIT` (`r--`，只读链接元数据)**：存放符号表、字符串表、Chained Fixups、Function Starts 以及完整的 **Code Signature 签名数据**。

---

## 三、`dyld4` 启动加载与初始化完整时序

了解进程从内核加载到进入 `main()` 之间的精确执行顺序，对于理解**反调试放置时机、RASP 启动顺序以及运行时完整性校验**至关重要：

```
1. XNU 内核 execve()
   ├── 映射主程序 Mach-O 的 __PAGEZERO / __TEXT / __DATA / __LINKEDIT
   ├── 通过 TXM / CoreTrust 验证 LC_CODE_SIGNATURE 与 Entitlements
   ├── 应用 ASLR 随机偏移 (slide)
   └── 加载 /usr/lib/dyld 并将控制权移交 dyld 入口 (_dyld_start)

2. dyld4 (PrebuiltLoader / JustInTimeLoader)
   ├── 解析环境变量（注意：受限进程 / 硬签名进程内核会自动剥离 DYLD_INSERT_LIBRARIES）
   ├── 映射系统共享缓存 dyld_shared_cache（包含 Foundation/UIKit/Security 等数百系统库）
   ├── 递归加载主程序及所有 LC_LOAD_DYLIB 依赖动态库
   ├── 执行 Chained Fixups：应用 Rebase (ASLR 修正)、Bind (外部符号绑定) 与 PAC 指针签名
   └── 将 __DATA_CONST 段页权限设为只读 (mprotect PROT_READ)，防运行期篡改 GOT

3. 运行时初始化（严格在 main() 之前执行！）
   ├── 触发 libSystem & libobjc 初始化（注册所有 Mach-O 中的 ObjC 类与分类）
   ├── 依次调用所有动态库与主程序的 Objective-C `+load` 方法
   └── 依次执行所有 `__DATA,__mod_init_func` 中的 C/C++ `__attribute__((constructor))` 函数

4. 进入主程序入口
   └── 跳转至 LC_MAIN 指定的 main() -> UIApplicationMain()
```

---

## 四、现代 `dyld4` + `Chained Fixups` 带来的安全与分析变化

1. **`__DATA_CONST` 与 `__auth_got` 的加固意义**：
   - 在现代 Xcode 构建（iOS 15+）中，外部 C 函数指针表默认迁入 `__DATA_CONST,__got` / `__auth_got`，`dyld` 完成绑定后即将该内存页锁定为**只读**，并且指针在 `arm64e` 上带有 PAC 签名；传统直接覆写 `__la_symbol_ptr` 的旧版代码若未处理页权限与 PAC 验签会直接触发崩溃。
2. **代码段完整性自校验 (CRCCheck / SHA-256)**：
   - 蓝队在构建 RASP 防护时，可通过 `_dyld_get_image_header(0)` 获取主二进制内存基址，定位 `__TEXT,__text` 段计算内存页哈希并与编译期预置摘要比对，及时发现运行时指令补丁修改。
