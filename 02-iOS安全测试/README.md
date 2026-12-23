# 02 - iOS 安全测试指南 (iOS Security Testing)

> [⬅️ 返回主目录](../README.md)

本模块提供符合 **OWASP MASVS / MASTG** 标准的 iOS 移动应用安全测试方法论、完整检查清单（Checklist）、主流企业测试规范以及本地离线测试手册。

---

## 一、仓库内置权威测试手册与实战资产

- 📗 **[《OWASP 移动应用测试指南 (MSTG) v1.5》中文离线版 PDF](./OWASP移动应用测试指南v1.5.pdf)**
- 📋 **[企业级 iOS 安全测试评估报告与 Checklist 模板 (`checklist-template.md`)](./checklist-template.md)** — 可直接复制用于项目交付与上线安全评审
- 🔒 **[iOS 隐私合规与 `PrivacyInfo.xcprivacy` 审计实战指南 (`privacy-compliance-guide.md`)](./privacy-compliance-guide.md)** — 涵盖 Apple 隐私清单、Required Reason API 与国内监管动态合规检查表
- 🏪 **[App Store 安全与隐私上架审核防拒审指南 (`app-store-security-review-guide.md`)](./app-store-security-review-guide.md)** — `ITMS-91053` / `UIWebView` / Guideline 2.5.2 / 出口加密合规与提审前自动化预检流程
- 🌐 **[现代 iOS 网络抓包、证书信任链与 `rvictl` 底层流量分析指南 (`network-mitm-setup-guide.md`)](./network-mitm-setup-guide.md)** — HTTPS/HTTP3(QUIC) 抓包配置、非代理流量捕获与排障手册
- 🖥️ **[iOS 安全测试与逆向研究环境搭建指南 (`pentest-env-setup-guide.md`)](./pentest-env-setup-guide.md)** — macOS 装机清单、非越狱合规评估与授权越狱 USB 通道双轨配置
- 🧩 **[跨平台框架 iOS 安全审计指南 (`cross-platform-ios-security.md`)](./cross-platform-ios-security.md)** — Flutter / React Native / Hybrid 小程序 / KMP 跨端应用专项审计要点
- 🔗 **[深度链接与 App Extensions 攻击面审计指南 (`deeplink-and-ipc-audit-guide.md`)](./deeplink-and-ipc-audit-guide.md)** — URL Scheme 劫持、Universal Links (AASA) 配置审计、App Groups 与扩展组件隔离
- 🏗️ **[企业级 iOS DevSecOps 流水线与四维合规映射矩阵 (`devsecops-and-compliance-matrix.md`)](./devsecops-and-compliance-matrix.md)** — OWASP MASVS ↔ JR/T 0092 ↔ GB/T 35273 ↔ App Store 对照表与 CI/CD 安全门禁模板
- 📡 **[Frida 运行时合规观测脚本集 (`frida-audit/`)](./frida-audit/README.md)** — 开箱即用的密码学、本地存储/Keychain、网络、剪切板与 WebView 只读合规观测脚本
- 🛠️ **[零依赖 IPA 静态安全体检工具 (`ipa_audit.py`)](../04-iOS安全工具/scripts/README.md)** — 自动审计 `Info.plist`、签名权限与 Mach-O 安全保护头
- 🌐 **[OWASP MASTG (Mobile Application Security Testing Guide) 最新在线文档](https://mas.owasp.org/MASTG/)**

---

## 二、iOS 安全测试核心检查清单 (Pentest Checklist)

参照 OWASP MASVS 七大安全域，iOS 客户端渗透测试与安全评估应覆盖以下核心测试项：

### 1. 数据存储与隐私安全 (`MASVS-STORAGE`)
| 测试编号 | 测试项 | 检测方法与重点文件 | 风险表现 |
| :--- | :--- | :--- | :--- |
| **IOS-ST-01** | **沙盒明文数据存储** | 检查 `/var/mobile/Containers/Data/Application/<UUID>/` 下的 `Documents/`、`Library/Preferences/*.plist`、`Caches/` | `NSUserDefaults` 或 Plist 中明文保存 Token、密码、手机号、身份证号 |
| **IOS-ST-02** | **SQLite / Realm 数据库安全** | 导出 `.db` / `.sqlite` / `.realm` 文件，使用 `sqlite3` 或 DB Browser 查看 | 敏感业务数据、聊天记录、交易明细未采用 SQLCipher 等加密存储 |
| **IOS-ST-03** | **Keychain（钥匙串）安全配置** | 使用 `objection` (`ios keychain dump`) 或 `keychain-dumper` 导出钥匙串项 | 未合理设置 `kSecAttrAccessible`（如误用 `kSecAttrAccessibleAlways`），或敏感凭据未绑定生物识别 (`SecAccessControl`) |
| **IOS-ST-04** | **文件数据保护级别 (Data Protection)** | 使用 `objection` 或检查文件的 `NSFileProtectionKey` 属性 | 未启用 `NSFileProtectionComplete` 或 `CompleteUnlessOpen`，设备锁屏状态下仍可通过物理提取读取 |
| **IOS-ST-05** | **NSURLCache 网络请求缓存** | 检查 `Library/Caches/<BundleID>/Cache.db` (`cfurl_cache_receiver_data` 表) | HTTPS 敏感接口响应报文（含个人隐私、会话凭证）被系统默认缓存落盘 |
| **IOS-ST-06** | **后台切换快照泄露 (Snapshot)** | 按 Home 键或上滑将 App 退至后台，检查 `Library/SplashBoard/Snapshots/` | 支付页面、密码输入页、资产页退后台时未做高斯模糊或遮罩，导致截屏落盘泄露 |
| **IOS-ST-07** | **键盘缓存与剪切板泄露** | 检查 `UITextField` 的 `autocorrectionType` / `secureTextEntry` 及 `UIPasteboard` | 敏感输入框未开启 `secureTextEntry` 导致输入记录进入系统动态字典；密码可被任意第三方 App 从全局剪切板读取 |
| **IOS-ST-08** | **系统日志与崩溃报告泄露** | 使用 `Console.app` 或 `idevicesyslog` 监听实时日志 | 生产环境未剥离 `NSLog` / `os_log` / `print`，在控制台打印明文账密、加密密钥或请求报文 |

### 2. 密码学与密钥管理 (`MASVS-CRYPTO`)
| 测试编号 | 测试项 | 检测方法 | 风险表现 |
| :--- | :--- | :--- | :--- |
| **IOS-CR-01** | **硬编码密钥与敏感凭据** | 使用 `strings`、`rabin2 -zz`、IDA/Ghidra 分析 Mach-O 的 `__TEXT,__cstring` 段 | 在二进制或配置文件中硬编码 AES Key、IV、RSA 私钥、云存储 AK/SK |
| **IOS-CR-02** | **脆弱加密算法与模式** | Hook `CCCrypt` / `CC_MD5` / `CC_SHA1` / `SecKeyEncrypt` | 使用已淘汰的 DES、3DES、RC4、MD5、SHA1，或 AES 使用不安全的 `ECB` 模式、固定零值 IV |
| **IOS-CR-03** | **不安全的随机数生成** | 检查随机数生成 API 调用 | 在生成密钥或 Token 时使用可预测的 `rand()` / `random()` 而非密码学安全的 `SecRandomCopyBytes` |

### 3. 身份认证与会话管理 (`MASVS-AUTH`)
| 测试编号 | 测试项 | 检测方法 | 风险表现 |
| :--- | :--- | :--- | :--- |
| **IOS-AU-01** | **LocalAuthentication (FaceID/TouchID) 绕过** | 使用 Frida / `objection` (`ios ui biometrics_bypass`) Hook `-[LAContext evaluatePolicy:localizedReason:reply:]` | 仅依赖布尔值回调判断生物识别成功，而非基于 Keychain + Secure Enclave 的密码学凭据签名校验 |
| **IOS-AU-02** | **手势密码与本地锁绕过** | Hook 本地锁控制器校验方法或篡改 `NSUserDefaults` 中的错误计数 | 本地校验逻辑可被客户端篡改绕过，或本地锁错误次数限制可在本地重置 |

### 4. 网络通信安全 (`MASVS-NETWORK`)
| 测试编号 | 测试项 | 检测方法 | 风险表现 |
| :--- | :--- | :--- | :--- |
| **IOS-NW-01** | **ATS (App Transport Security) 配置不当** | 检查 `Info.plist` 中的 `NSAppTransportSecurity` 字典 | 全局开启 `NSAllowsArbitraryLoads = YES`，允许降级为明文 HTTP 通信 |
| **IOS-NW-02** | **SSL/TLS 证书校验绕过** | 检查代码中是否调用 `setAllowsAnyHTTPSCertificate` 或空实现 `URLSession:didReceiveChallenge:` | 忽略服务端证书有效性校验，导致任意中间人（MITM）无需安装受信任证书即可劫持流量 |
| **IOS-NW-03** | **缺失 SSL Pinning（证书绑定）** | 使用代理工具（Burp Suite / Charles / mitmproxy）配合设备信任自签证书抓包 | 关键业务未实施公钥固定（Public Key Pinning）或可被 `SSL Kill Switch 2` / `objection` 轻易绕过 |

### 5. 平台交互与组件安全 (`MASVS-PLATFORM`)
| 测试编号 | 测试项 | 检测方法 | 风险表现 |
| :--- | :--- | :--- | :--- |
| **IOS-PL-01** | **URL Scheme / Universal Links 劫持与注入** | 检查 `Info.plist` 中的 `CFBundleURLTypes` 及 `application:openURL:options:` 实现 | 未校验唤醒源 (`sourceApplication`) 及 URL 参数合法性，导致 CSRF、任意页面跳转或敏感操作越权执行 |
| **IOS-PL-02** | **WKWebView 安全风险** | 审计 `WKWebView` 的 `addScriptMessageHandler` 与 `evaluateJavaScript:` 调用 | 弃用的 `UIWebView` 未升级；JSBridge 接口未校验当前域名白名单，导致通过恶意外链或 XSS 调用原生特权接口；开启 `allowFileAccessFromFileURLs` 导致跨域读取沙盒文件 |
| **IOS-PL-03** | **App Extension 与 App Groups 数据共享** | 检查 `entitlements` 中的 `com.apple.security.application-groups` | 共享容器目录权限控制不当，或敏感数据暴露给非预期的扩展组件 |

### 6. 代码质量与内存安全 (`MASVS-CODE`)
| 测试编号 | 测试项 | 检测方法 | 风险表现 |
| :--- | :--- | :--- | :--- |
| **IOS-CD-01** | **二进制安全编译选项缺失** | 使用 `otool -hv`、`rabin2 -I` 或 MobSF 检查 Mach-O Header Flags | 未开启 **PIE** (Position Independent Executable / ASLR)、**ARC** (`_objc_release`)、**Stack Canary** (`___stack_chk_guard`) |
| **IOS-CD-02** | **格式化字符串与内存破坏漏洞** | 审计 C/C++/ObjC 混编代码中的 `NSLog(userInput)`、`strcpy`、`sprintf` | 用户可控输入直接作为格式化字符串传入 `NSLog` 或 C 函数，导致信息泄露或崩溃 |
| **IOS-CD-03** | **第三方 SDK 与依赖库漏洞** | 审计 `Podfile.lock`、`Package.resolved` 及 `Frameworks/` 目录 | 引入含已知 CVE 漏洞的过时三方库（如旧版 OpenSSL、AFNetworking、SDWebImage） |

### 7. 客户端抗逆向与韧性防护 (`MASVS-RESILIENCE`)
| 测试编号 | 测试项 | 检测方法 | 风险表现 |
| :--- | :--- | :--- | :--- |
| **IOS-RS-01** | **越狱环境检测缺失或易绕过** | 在 Rootful / Rootless (Dopamine) 越狱设备及开启屏蔽插件 (Shadow / Choicy) 下运行 | 未检测越狱特征（特殊路径、dyld 注入环境变量、沙盒越界写测试、符号链接），或仅在单点 Objective-C 方法中检测 |
| **IOS-RS-02** | **反调试与反动态注入缺失** | 使用 `lldb` / `debugserver` 附加进程，或通过 `frida -U -f` 注入 | 未调用 `ptrace(PT_DENY_ATTACH)`、`sysctl` (`P_TRACED`)、`syscall(26)`，且未检测 Frida 默认端口 (`27042`) 及特征线程 (`gmain` / `gum-js-loop`) |
| **IOS-RS-03** | **重签名与篡改校验缺失** | 使用 `ios-app-signer`、`zsign` 或 `MonkeyDev` 修改二进制并替换为个人开发者证书重打包安装 | 启动时未校验 `embedded.mobileprovision` 中的 `TeamIdentifier` / `BundleID` 及 Mach-O `__TEXT` 段代码哈希完整性 |
| **IOS-RS-04** | **符号表未剥离与缺乏代码混淆** | 使用 `nm`、`class-dump`、`ipsw` 提取二进制符号与头文件 | 未开启 Strip Symbols，全部类名、方法名与核心加密签名逻辑完全裸露，未做符号混淆或控制流平坦化 (OLLVM) |

---

## 三、标准测试命令速查 (Quick Commands)

```bash
# 1. 检查 Mach-O 编译保护标志 (PIE, Stack Canary, ARC, Encrypted)
rabin2 -I Payload/App.app/App
otool -hv Payload/App.app/App
otool -l Payload/App.app/App | grep -A 4 LC_ENCRYPTION_INFO

# 2. 查看应用的签名权限与 Entitlements (重点关注 get-task-allow, application-groups, keychain-access-groups)
codesign -d --entitlements :- Payload/App.app

# 3. 提取 Objective-C 头文件与 Swift 类型信息
class-dump -H Payload/App.app/App -o ./Headers/
ipsw class-dump Payload/App.app/App --headers -o ./Headers/

# 4. 使用 Objection 快速开展运行时黑盒测试
objection -g "AppName" explore
# 在 objection 交互终端内：
# -> env                          # 查看沙盒目录路径
# -> ios plist cat Info.plist     # 查看 Info.plist
# -> ios nsuserdefaults get       # 导出 NSUserDefaults
# -> ios keychain dump            # 导出 Keychain 数据
# -> ios cookies get              # 导出 HTTPCookieStorage
# -> ios sslpinning disable       # 通用 SSL Pinning 绕过
# -> ios jailbreak disable        # 通用越狱检测绕过
# -> ios ui biometrics_bypass     # 绕过 TouchID / FaceID
```

---

## 四、知名安全厂商与社区测试指南

### 1. 企业与机构安全测试标准文档
- **[OWASP MASTG (Mobile Application Security Testing Guide)](https://github.com/OWASP/mastg)** — 全球最权威的开源移动应用安全测试标准。
- **绿盟科技《iOS 安全测试指南》** — 覆盖客户端静态分析、动态存储、传输层与业务层漏洞验证规范。
- **奇安信《iOS 应用安全测试手册》** — 企业级红蓝对抗与移动客户端合规检测指南。
- **知道创宇《iOS 安全测试指南》** — 结合 Seebug 与实战渗透经验总结的检测流程。
- **平安科技《iOS 应用安全漏洞 Wiki》** — 针对金融保险行业高安全要求的客户端代码规范与测试基线。

### 2. 开源渗透测试速查表 (Cheatsheets) 与方法论
- **[tanprathan/MobileApp-Pentest-Cheatsheet](https://github.com/tanprathan/MobileApp-Pentest-Cheatsheet)** — 极其实用的 Android & iOS 渗透测试命令与漏洞点速查表。
- **[0xmachos/iOS-Security-Guides](https://github.com/0xmachos/iOS-Security-Guides)** — 系统化的 iOS 渗透测试环境搭建与测试步骤指南。
- **[psychsecurity/iOS-Pentesting](https://github.com/psychsecurity/iOS-Pentesting)** — iOS 渗透测试检查清单与工具使用笔记。
- **[Snifer/Pentesting-Mobile](https://github.com/Snifer/Pentesting-Mobile)** — 移动应用渗透测试思维导图与实战技巧。
- **[allyomalley/pentest_scripts](https://github.com/allyomalley/pentest_scripts)** — 针对 iOS/Android 移动安全测试的自动化辅助脚本集。
- **[vadim-a-yegorov/iOS-Internals-and-Security-Testing](https://github.com/vadim-a-yegorov/iOS-Internals-and-Security-Testing)** — 结合 iOS 底层机制的安全测试研究指南。
- **[FreeBuf: iOS APP 渗透测试漏洞汇总——工具环境和漏洞列表](https://www.freebuf.com/vuls/278913.html)** — 中文实战测试流程梳理。
