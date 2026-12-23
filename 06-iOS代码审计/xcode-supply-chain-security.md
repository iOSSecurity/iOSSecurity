# iOS 构建期与软件供应链安全指南 (Xcode Build Phases / CocoaPods / SwiftPM / XCFramework)

> [⬅️ 返回 06-iOS代码审计](./README.md) | [⚙️ Xcode 工程审计工具](../04-iOS安全工具/scripts/xcode_project_audit.py) | [🏠 返回主目录](../README.md)

从历史上轰动全球的 **XcodeGhost（2015）** 非官方编译器投毒，到近年来针对开源模板仓库的恶意 **`PBXShellScriptBuildPhase` 构建脚本后门** 以及 **CocoaPods Trunk 认领接管风险**，构建期与第三方依赖供应链已成为针对 iOS 研发团队最高危的攻击向量之一。

---

## 一、iOS 供应链四大核心攻击面与防御措施

### 1. Xcode 工程 `PBXShellScriptBuildPhase` 构建期投毒
- **风险原理**：打开从网上下载的第三方 Demo 或开源模板工程点击 `Cmd + B` 编译时，`project.pbxproj` 中的 `PBXShellScriptBuildPhase` 会在开发者主机权限下静默执行任意 Shell 命令（例如 `curl -fsSL ... | sh` 窃取 SSH 密钥、Apple 开发者证书或植入后门）。
- **自动化拦截**：
  - 在打开外部工程前，先运行本仓库工具 [`xcode_project_audit.py`](../04-iOS安全工具/scripts/xcode_project_audit.py) 扫描所有 `shellScript` 条目：
    ```bash
    python3 scripts/iossec.py xcode /path/to/ExternalProject.xcodeproj --fail-on-high
    ```
  - 在自有生产工程中强制启用 Xcode 15+ 引入的 **`ENABLE_USER_SCRIPT_SANDBOXING = YES`**，限制构建脚本只能访问显式声明的输入输出文件。

### 2. Xcode 工具链本体完整性校验
- 严禁从非官方网盘、第三方加速镜像站下载 Xcode；仅从 **Mac App Store** 或 **Apple Developer 官方下载页** 获取，并通过 Apple 官方代码签名校验编译器本体：
  ```bash
  spctl --assess --verbose /Applications/Xcode.app
  codesign --verify --deep --strict /Applications/Xcode.app
  ```

### 3. CocoaPods & SwiftPM 依赖锁定与 SBOM 治理
- **强制提交锁文件**：必须将 `Podfile.lock` 或 `Package.resolved` 纳入 Git 版本控制，禁止在 CI 中使用浮动的 `pod update` 拉取未经评审的新版本。
- **固定 Commit Hash / 镜像源审查**：引用外部 SwiftPM 仓库时优先锁定语义化版本号或完整 40 位 Commit Revision；定期使用 [`ios_sast_scan.py`](./scripts/ios_sast_scan.py) 提取依赖清单 (SBOM) 并清理含废弃 `UIWebView` 或已知 CVE 的旧版 SDK（如 `AFNetworking < 4.0`）。

### 4. 第三方闭源二进制 SDK (`XCFramework`) 签名与隐私清单核验
- 优先选择源码可审计的 SwiftPM 依赖；若必须接入闭源二进制 `.xcframework`，必须核查：
  1. 是否附带合法的 Apple 开发者代码签名（`codesign -dv --verbose=4 SDK.xcframework`）；
  2. 是否包含完整的 `PrivacyInfo.xcprivacy` 隐私清单（通过 `ipa_audit.py` 检查 SDK 隐私覆盖率）；
  3. 使用 `macho_inspector.py` 与 `otool -L` 核验其未开启 `rwx` 违规段、未链接可疑私有框架且已开启 Stack Canary。
