# iOS 语义级污点分析：CodeQL (Swift / ObjC) 与三层白盒审计体系指南

> [⬅️ 返回 06-iOS代码审计](./README.md) | [🔍 Semgrep 51 条规则集](./rules/README.md) | [⚙️ 零依赖 SAST 扫描器](./scripts/README.md) | [🏠 返回主目录](../README.md)

在实际的企业级 iOS 白盒代码审计中，单一扫描工具往往存在盲区：正则/轻量模式扫描速度快但无法跨函数追踪数据流，而全量语义污点引擎精准度高但需要完整构建环境。本指南介绍如何将 **零依赖扫描 + Semgrep + GitHub CodeQL** 组合为三层白盒纵深审计体系，并给出 CodeQL Swift 污点分析核心建模思路。

---

## 一、企业级 iOS 三层白盒审计体系架构

| 防线层级 | 代表工具 | 技术原理 | 典型耗时 | 最适用场景 |
| :---: | :--- | :--- | :---: | :--- |
| **第一层：零依赖秒级快检** | 本仓库 [`ios_sast_scan.py`](./scripts/ios_sast_scan.py) + [`privacy_api_audit.py`](./scripts/privacy_api_audit.py) + [`.swiftlint.security.yml`](./rules/.swiftlint.security.yml) | 正则 + Plist/SBOM 解析 | **< 2 秒** | 本地开发提交前 (`pre-commit`)、Xcode 编译阶段、无外部依赖的轻量 CI |
| **第二层：轻量语法树匹配 (AST)** | **Semgrep** + 本仓库 [`ios-security.semgrep.yml`](./rules/ios-security.semgrep.yml) (51 条) | 跨语言 AST 模式匹配（无需编译） | **5 ~ 30 秒** | Pull Request 自动化安全门禁、高频 API 误用与配置缺陷拦截 |
| **第三层：跨函数语义污点追踪** | **GitHub CodeQL (Swift & C/ObjC)** | 编译期提取完整语义数据库 + 全局数据流/污点图求解 | **3 ~ 15 分钟** | 深度漏洞挖掘（外部 URL/网络输入 → 经过多层函数传递 → 最终落入 SQL/JS/文件读写高危 Sink） |

---

## 二、CodeQL Swift 污点分析核心三要素建模

CodeQL 通过将源代码编译为关系型语义数据库，使审计人员可以用声明式 QL 语言精确追踪 **`Source（不可信输入源） → Sanitizer（净化校验点） → Sink（高危汇聚点）`**：

1. **常见 iOS 不可信数据源 (`Sources`)**：
   - 外部深度链接入口：`application(_:open:options:)` / `scene(_:openURLContexts:)` / `onOpenURL` 传入的 `URL` 及其 `queryItems`；
   - 网络响应体：`URLSession` 返回的 `Data` / HTTP Headers；
   - `WKWebView` JSBridge 消息：`WKScriptMessage.body`；
   - 全局剪切板：`UIPasteboard.general.string`；
   - 外部传入的文件内容（AirDrop / 共享扩展 / 文件选择器）。
2. **常见高危汇聚点 (`Sinks`)**：
   - `WKWebView.load(_:)` / `WKWebView.evaluateJavaScript(_:)`（任意 URL 加载 / DOM XSS）；
   - `sqlite3_exec` / `NSPredicate(format:)`（SQL / 谓词注入）；
   - `FileManager` 文件路径拼接写入/删除（路径遍历）；
   - `NSKeyedUnarchiver` 反序列化与 `XMLParser` 解析；
   - `UserDefaults.standard.set` / `print` / `NSLog`（敏感信息流向不安全存储或日志）。

### 示例：使用 CodeQL CLI 分析 Swift 工程并输出 SARIF

```bash
# 1. 在 macOS 构建环境为 iOS Swift 工程创建 CodeQL 语义数据库
codeql database create ./codeql-ios-db \
  --language=swift \
  --command="xcodebuild build -workspace MyApp.xcworkspace -scheme MyApp -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO"

# 2. 运行官方 Swift 安全扩展查询包 (swift-security-and-quality)
codeql database analyze ./codeql-ios-db \
  codeql/swift-queries:codeql-suites/swift-security-and-quality.qls \
  --format=sarif-latest \
  --output=codeql-ios-results.sarif
```

---

## 三、编写高信噪比自定义审计规则的四大黄金法则

1. **优先做“低误报阻断项”**：将明确无歧义的致命缺陷（`kCCOptionECBMode`、`NSAllowsArbitraryLoads`、`DisabledTrustEvaluator`、`UIWebView`、`get-task-allow`）定级为 `ERROR` 阻断合并；将需结合业务上下文人工复核的条目（`LAContext` 硬件绑定、JSBridge 域名核查）定级为 `INFO` 审计提醒。
2. **每条规则必须配套正反例夹具**：参考本仓库 [`06-iOS代码审计/rules/tests/`](./rules/tests/vulnerable_sample.swift)，确保每次调整规则后正例必命中、合规写法零误报。
3. **提供可控的审计豁免机制**：为经安全评审确认无风险的特殊行提供显式行内注释豁免（如 `// ios-sast-ignore: <rule_id>` 或 `// nosemgrep: <rule_id>`），同时在 Code Review 中重点审计所有新增豁免注释。
4. **打通 SARIF 统一可视化**：将 `ios_sast_scan.py`、Semgrep 与 CodeQL 的结果统一输出为 **SARIF 2.1.0** 上传至 GitHub Security / 内部漏洞平台，实现告警去重与闭环追踪。
