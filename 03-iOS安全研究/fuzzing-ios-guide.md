# iOS / Darwin 覆盖率引导模糊测试 (Fuzzing) 入门与工程实践指南

> [⬅️ 返回 03-iOS安全研究](./README.md) | [⚙️ XNU 与 XPC 安全指南](./xnu-and-ipc-internals.md) | [🏠 返回主目录](../README.md)

从历年高危 CVE 统计可见，绝大多数高价值内存破坏漏洞（堆/栈越界写、整数溢出、UAF）均诞生于**处理不可信外部输入的复杂解析器**（图像、音视频、字体、Protobuf/ASN.1、网络协议帧、压缩归档）。通过**覆盖率引导模糊测试（Coverage-Guided Fuzzing）**配合内存消毒器（ASan/UBSan），研发与安全团队可以在上线前主动批量发掘隐藏的深层内存缺陷。

---

## 一、iOS / Darwin 平台三大主流 Fuzzing 路线对比

| Fuzzing 路线 | 核心工具栈 | 运行速度 | 适用目标与优缺点 |
| :--- | :--- | :---: | :--- |
| **1. 源码级跨平台 Harness Fuzzing（首选高 ROI）** | **Clang `libFuzzer`** + **ASan / UBSan** / AFL++ | **极快** (1,000 ~ 50,000 exec/s) | 适用于自研 C/C++/ObjC/Swift 协议解码库、自定义加密/压缩/解析模块及开源框架（如 WebKit/libpng）。在 Mac/Linux 服务器集群 24h 跑测，零真机依赖 |
| **2. macOS 同源框架跨端 Fuzzing** | `libFuzzer` / `Jackalope` / `TinyInst` | **快** (500 ~ 10,000 exec/s) | iOS 与 macOS 共享绝大部分高层框架（`ImageIO`、`CoreGraphics`、`CoreAudio`、`Security`、`FontParser`）；可直接在 Apple Silicon Mac 上高速 Fuzz 同源解析逻辑 |
| **3. iOS 真机进程内覆盖率 Fuzzing** | **Frida Stalker** / **[ToothPicker](https://github.com/seemoo-lab/toothpicker)** | 中–慢 (10 ~ 500 exec/s) | 适用于仅存在于 iOS 真机且依赖专属硬件/守护进程的目标（如蓝牙、基带、部分封闭 iOS 系统框架） |

---

## 二、快速编写第一个 C / Objective-C `libFuzzer` + ASan 测试桩 (Harness)

在 macOS 上，Apple Clang / Homebrew LLVM 原生支持 `-fsanitize=fuzzer,address,undefined`，只需实现标准入口函数 `LLVMFuzzerTestOneInput` 即可将任意待测解析函数转化为高吞吐模糊测试器：

```c
// fuzz_packet_parser.c — 针对自定义二进制协议解析函数的模糊测试 Harness
#include <stddef.h>
#include <stdint.h>

// 待测业务解析函数声明
extern int parse_custom_packet(const uint8_t *buf, size_t len);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 65536) {
        return 0;
    }
    parse_custom_packet(data, size);
    return 0;
}
```

### 编译与运行命令（配合语料库 Corpus 与字典）
```bash
# 1. 使用带覆盖率插桩与 AddressSanitizer / UndefinedBehaviorSanitizer 的 LLVM 编译
/opt/homebrew/opt/llvm/bin/clang -g -O1 \
  -fsanitize=fuzzer,address,undefined \
  fuzz_packet_parser.c packet_parser.c \
  -o fuzz_packet_parser

# 2. 准备合法输入种子目录 (corpus/) 并多核启动模糊测试
mkdir -p corpus crashes
./fuzz_packet_parser corpus/ \
  -artifact_prefix=crashes/ \
  -max_len=4096 \
  -jobs=4 -workers=4 \
  -max_total_time=3600

# 3. 最小化触发崩溃的输入样本 (Crash Minimization)，方便开发精准复现修复
./fuzz_packet_parser -minimize_crash=1 -max_total_time=60 crashes/crash-xxxx
```

---

## 三、高效语料库建设与崩溃分诊 (Crash Triage) 规范

1. **高质量初始种子 (Seed Corpus)**：收集 20–100 个覆盖全部协议分支的最小合法样本（越精简吞吐越高），配合 `-dict=protocol.dict` 提供关键魔数（Magic Bytes）与字段分隔符，覆盖率提升往往立竿见影。
2. **崩溃去重与严重度初评**：
   - **高危 (P0)**：`heap-buffer-overflow`（尤其是 `WRITE` 越界写）、`heap-use-after-free`、`stack-buffer-overflow`、`double-free`；
   - **中危 (P1)**：越界读 (`heap-buffer-overflow READ`，可能导致敏感内存/指针泄露打破 ASLR)、未初始化内存读取；
   - **低危 / DoS (P2)**：空指针解引用 (`SEGV on unknown address 0x00000000`)、除零异常、无限递归栈耗尽。
3. **纳入 CI 回归防复发**：每个经修复的真实崩溃最小化样本都应永久沉淀至单元测试语料库，确保后续代码重构永不再引入同类内存破坏漏洞。
