# iOS 应用安全测试评估报告与 Checklist 模板 (OWASP MASVS v2)

> [⬅️ 返回 02-iOS安全测试](./README.md) | [🏠 返回主目录](../README.md)

本模板可直接复制用于企业级 iOS 客户端渗透测试、上线前安全评审及合规验收交付。

---

## 一、项目基本信息

| 项目字段 | 填写内容 |
| :--- | :--- |
| **被测应用名称** | `<App Name>` |
| **Bundle Identifier** | `com.example.app` |
| **应用版本 / Build 号** | `v1.0.0 (100)` |
| **安装包哈希 (SHA-256)** | `<sha256sum Target.ipa>` |
| **测试环境与设备** | `iPhone XX / iOS 17.x`（说明：已授权测试机） |
| **评估标准依据** | OWASP MASVS v2.0 / MASTG / JR/T 0092-2019 / GB/T 35273-2020 |
| **测试周期 / 评估人员** | `YYYY-MM-DD ~ YYYY-MM-DD` / `<Tester>` |

---

## 二、风险统计汇总

| 风险等级 | 数量 | 整改要求建议 |
| :--- | :---: | :--- |
| 🔴 **高危 (High / Critical)** | `0` | **阻塞上线**：必须在发版前彻底修复并复测通过 |
| 🟠 **中危 (Medium)** | `0` | **限期整改**：建议在当前版本或下一个热更周期内修复 |
| 🟡 **低危 (Low)** | `0` | **排期优化**：纳入后续版本迭代安全加固计划 |
| 🔵 **安全建议 (Info)** | `0` | 纵深防御与最佳实践参考 |

---

## 三、OWASP MASVS 七大域详细检测清单 (Checklist)

> 状态标识：`[✅ 通过]` | `[❌ 不通过]` | `[⚠️ 部分通过]` | `[➖ 不适用]`

### 1. 数据存储与隐私安全 (`MASVS-STORAGE`)
- [ ] **IOS-ST-01** `NSUserDefaults` / `Library/Preferences/*.plist` 无明文敏感凭据（密码、Token、身份证号等）
- [ ] **IOS-ST-02** 本地 SQLite / Realm / CoreData 数据库已加密（如 SQLCipher）且未落盘明文隐私数据
- [ ] **IOS-ST-03** Keychain 保护等级配置合理（禁止 `kSecAttrAccessibleAlways*`），高危凭据绑定 `ThisDeviceOnly`
- [ ] **IOS-ST-04** 敏感沙盒文件已设置合理的数据保护等级（`NSFileProtectionComplete` / `CompleteUnlessOpen`）
- [ ] **IOS-ST-05** `NSURLCache` (`Cache.db`) 未缓存含敏感响应数据的 HTTPS 报文
- [ ] **IOS-ST-06** 敏感业务页（登录、支付、资产）切后台时已启用模糊遮罩，防止 `Snapshots/` 截屏泄露
- [ ] **IOS-ST-07** 密码/验证码输入框已启用 `secureTextEntry` 并禁用自动更正缓存；未向全局剪切板泄露敏感信息
- [ ] **IOS-ST-08** Release 版本控制台 (`idevicesyslog` / `Console.app`) 无明文账密、密钥或完整请求报文日志输出
- [ ] **IOS-ST-09** 未不必要地开启 `UIFileSharingEnabled` (iTunes/Finder 沙盒文件共享)

### 2. 密码学与密钥管理 (`MASVS-CRYPTO`)
- [ ] **IOS-CR-01** Mach-O 二进制与资源文件中无硬编码 AES 密钥、RSA 私钥、云存储 AK/SK
- [ ] **IOS-CR-02** 未将已淘汰算法（MD5、SHA1、DES、3DES、RC4）或 AES-ECB 模式用于敏感数据加密或签名
- [ ] **IOS-CR-03** 密钥、Nonce、IV 及会话随机数均使用密码学安全随机源（`SecRandomCopyBytes` / `CryptoKit`）

### 3. 身份认证与会话管理 (`MASVS-AUTH`)
- [ ] **IOS-AU-01** Touch ID / Face ID 认证已通过 Keychain + `SecAccessControl` 绑定硬件密钥，而非仅依赖布尔回调判断
- [ ] **IOS-AU-02** 本地手势/数字密码校验不存在本地状态篡改风险，且具备服务端或防爆破错误次数锁定机制

### 4. 网络通信安全 (`MASVS-NETWORK`)
- [ ] **IOS-NW-01** `Info.plist` 中未全局开启 `NSAllowsArbitraryLoads = YES`，全链路强制 HTTPS (TLS 1.2+)
- [ ] **IOS-NW-02** 服务端证书校验逻辑完整，不存在空实现 `didReceiveChallenge:` 无条件放行伪造证书的缺陷
- [ ] **IOS-NW-03** 核心金融/登录接口已合理配置 SSL Pinning（如 SPKI 公钥固定或 `NSPinnedDomains`）并具备证书轮换预案

### 5. 平台交互与组件安全 (`MASVS-PLATFORM`)
- [ ] **IOS-PL-01** 所有 `CFBundleURLTypes` (URL Scheme) 与 Universal Links 入口均执行严格参数与域名白名单校验
- [ ] **IOS-PL-02** 已全面移除废弃的 `UIWebView`，`WKWebView` 未开启 `allowFileAccessFromFileURLs`，JSBridge 已校验 `securityOrigin.host` 白名单
- [ ] **IOS-PL-03** `App Groups` 与 `Keychain Access Groups` 权限遵循最小化原则，无跨应用未授权数据暴露

### 6. 代码质量与二进制编译保护 (`MASVS-CODE`)
- [ ] **IOS-CD-01** 主二进制及核心动态库均开启 **PIE (ASLR)**、**Stack Canary (`___stack_chk_guard`)** 与 **ARC**
- [ ] **IOS-CD-02** 签名 Entitlements 中确认 Release 包未残留调试权限 `get-task-allow = true`
- [ ] **IOS-CD-03** 第三方 SDK 与依赖库（`Podfile.lock` / `Package.resolved`）无已知高危 CVE 漏洞

### 7. 抗逆向与客户端韧性 (`MASVS-RESILIENCE`)
- [ ] **IOS-RS-01** 高敏业务已实施合理的越狱环境感知、反调试与完整性校验（如重签名 `TeamID` 核验）
- [ ] **IOS-RS-02** Release 二进制已剥离调试符号表（Strip Symbols），核心算法模块经过适当混淆或迁移至服务端校验

---

## 四、漏洞发现详情模板（按单条问题复制填写）

### 【漏洞编号】`VULN-001` — `<漏洞简要标题>`

- **风险等级**：`高危 / 中危 / 低危`
- **OWASP MASVS 分类**：`MASVS-XXX`
- **影响位置**：`文件名 / 类名 / 接口路径 / Info.plist 键名`
- **问题描述**：
  > 清晰阐述漏洞成因及业务影响面。
- **验证步骤与证据**：
  1. 步骤一……
  2. 步骤二……
  3. 附截图、日志片段或脱敏后的静态扫描输出。
- **修复建议**：
  > 提供可落地的代码修改示例或安全配置变更方案。
- **复测结果**：`待修复 / 已修复通过 (YYYY-MM-DD)`
