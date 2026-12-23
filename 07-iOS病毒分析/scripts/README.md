# iOS `sysdiagnose` 应急取证快速初筛工具 (`sysdiagnose_triage.py`)

> [⬅️ 返回 07-iOS病毒分析](../README.md) | [🔬 取证与应急响应实战 SOP](../forensics-and-incident-response.md) | [🏠 返回主目录](../../README.md)

[`sysdiagnose_triage.py`](./sysdiagnose_triage.py) 是一款**零第三方依赖（仅 Python 3 标准库）**的 iOS 应急响应初筛脚本，支持直接解析 `.tar.gz` 压缩归档或已解压的 `sysdiagnose` 目录（亦可通过统一入口 `python3 scripts/iossec.py triage` 调用）：

1. **安全解压防 Zip-Slip**：内置路径归一化防护，解析归档中的 `Shutdown.log` 检出驻留于 `/private/var/tmp/`、`/tmp/`、`/private/var/db/` 等异常可写路径的可疑进程痕迹；
2. **高敏解析器崩溃聚类**：自动扫描 `CrashReporter` 中的 `.ips` / `.crash` 崩溃日志，标记 `IMTranscoderAgent`、`BlastDoor`、`WebContent`、`AudioConverterService` 等常见零点击入口的异常内存/PAC 崩溃；
3. **与 MVT 互补**：适合在应急现场 5 秒内完成初筛定级，随后配合 `MVT` + STIX2 IOC 指标库执行深度法证时间线关联。

---

## 快速使用

```bash
# 1. 直接扫描 sysdiagnose 压缩包并输出 Markdown 初筛报告
python3 scripts/iossec.py triage sysdiagnose_2026.tar.gz --format markdown -o triage-report.md

# 2. 导出 JSON 结构化结果
python3 07-iOS病毒分析/scripts/sysdiagnose_triage.py /path/to/sysdiagnose_dir --format json

# 3. 运行单元测试
python3 -m unittest discover -s 07-iOS病毒分析/scripts -p "test_*.py" -v
```
