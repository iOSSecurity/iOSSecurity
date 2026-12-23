#!/usr/bin/env python3
"""
Zero-Dependency iOS Source Code SAST & Dependency (SBOM) Scanner (v2).

A lightweight, pure Python 3 standard library static application security
testing (SAST) scanner aligned with OWASP MASVS v2. Scans Swift, Objective-C,
C/C++, Info.plist, and extracts third-party dependency manifests from
`Podfile.lock` and `Package.resolved` (SwiftPM).

Features:
  - 28 OWASP MASVS v2 static rules across Crypto, Storage, Network, Platform,
    Auth, Code Quality, and SwiftUI/Deserialization
  - Inline suppression comments (`// ios-sast-ignore` or `// ios-sast-ignore: <rule_id>`)
  - Custom directory/file exclusion (`--exclude`)
  - CocoaPods (`Podfile.lock`) & SwiftPM (`Package.resolved`) SBOM inventory +
    deprecated SDK checks
  - Exports CLI text, Markdown, JSON, and SARIF 2.1.0 (GitHub Code Scanning)
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Pattern, Set, Tuple


SEVERITY_ORDER = {"ERROR": 0, "WARNING": 1, "INFO": 2}
SARIF_LEVEL = {"ERROR": "error", "WARNING": "warning", "INFO": "note"}

DEFAULT_SKIP_DIRS = {
    ".git",
    "Pods",
    "Carthage",
    "DerivedData",
    "build",
    ".build",
    "node_modules",
    "__pycache__",
}

IGNORE_COMMENT_RE = re.compile(r"ios-sast-ignore(?:\s*:\s*([a-z0-9_,-]+))?", re.IGNORECASE)


@dataclasses.dataclass(frozen=True)
class SastRule:
    rule_id: str
    masvs: str
    cwe: str
    severity: str  # ERROR, WARNING, INFO
    extensions: Tuple[str, ...]
    pattern: Pattern[str]
    message: str
    remediation: str
    multiline: bool = False


RULES: List[SastRule] = [
    # --- MASVS-CRYPTO ---
    SastRule(
        rule_id="ios-weak-hash-md5-sha1",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-328",
        severity="WARNING",
        extensions=(".swift", ".m", ".mm", ".h", ".c"),
        pattern=re.compile(r"\b(?:CC_MD5|CC_SHA1|Insecure\.MD5\.hash|Insecure\.SHA1\.hash)\s*\("),
        message="检测到使用已淘汰的弱哈希算法 (MD5 / SHA1)。",
        remediation="请迁移至 CryptoKit 的 SHA256/SHA512 或 CommonCrypto 的 CC_SHA256。",
    ),
    SastRule(
        rule_id="ios-weak-cipher-des-rc4",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-327",
        severity="ERROR",
        extensions=(".swift", ".m", ".mm", ".h", ".c"),
        pattern=re.compile(r"\bkCCAlgorithm(?:DES|3DES|RC4|RC2)\b"),
        message="检测到使用不安全的对称加密算法 (DES / 3DES / RC4 / RC2)。",
        remediation="请升级为 AES-256-GCM (CryptoKit.AES.GCM) 或 ChaChaPoly。",
    ),
    SastRule(
        rule_id="ios-aes-ecb-mode",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-327",
        severity="ERROR",
        extensions=(".swift", ".m", ".mm", ".h", ".c"),
        pattern=re.compile(r"\bkCCOptionECBMode\b"),
        message="检测到对称加密启用了不安全的 ECB 模式 (kCCOptionECBMode)。",
        remediation="禁用 ECB 模式，改用带随机 Nonce 的 AES-GCM 认证加密。",
    ),
    SastRule(
        rule_id="ios-insecure-random",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-338",
        severity="WARNING",
        extensions=(".swift", ".m", ".mm", ".h", ".c"),
        pattern=re.compile(r"\b(?:rand|random|drand48)\s*\(\s*\)"),
        message="检测到使用非密码学安全伪随机数函数 (rand/random/drand48)。",
        remediation="生成密钥、Token 或 IV 时请改用 SecRandomCopyBytes 或 SystemRandomNumberGenerator。",
    ),
    SastRule(
        rule_id="ios-hardcoded-private-key",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-798",
        severity="ERROR",
        extensions=(".swift", ".m", ".mm", ".h", ".c", ".plist", ".json"),
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        message="检测到源码或配置文件中疑似硬编码 PEM 私钥。",
        remediation="立即撤销并轮换私钥，切勿在客户端内置任何私钥凭证。",
    ),
    SastRule(
        rule_id="ios-hardcoded-cloud-key",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-798",
        severity="ERROR",
        extensions=(".swift", ".m", ".mm", ".h", ".plist", ".json"),
        pattern=re.compile(r"\b(?:AKIA[0-9A-Z]{16}|LTAI[0-9A-Za-z]{16,22})\b"),
        message="检测到源码或配置中疑似硬编码云服务商 AccessKey (AWS/阿里云)。",
        remediation="立即撤销泄露密钥，改为后端下发短期 STS 临时凭证。",
    ),
    # --- MASVS-STORAGE ---
    SastRule(
        rule_id="ios-keychain-accessible-always",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-522",
        severity="ERROR",
        extensions=(".swift", ".m", ".mm", ".h"),
        pattern=re.compile(r"\bkSecAttrAccessibleAlways(?:ThisDeviceOnly)?\b"),
        message="Keychain 保护级别过宽 (kSecAttrAccessibleAlways*)，锁屏状态下仍可提取。",
        remediation="请升级为 kSecAttrAccessibleWhenUnlockedThisDeviceOnly 或 AfterFirstUnlockThisDeviceOnly。",
    ),
    SastRule(
        rule_id="ios-file-protection-none",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-311",
        severity="WARNING",
        extensions=(".swift", ".m", ".mm"),
        pattern=re.compile(r"\b(?:FileProtectionType\.none|NSFileProtectionNone)\b"),
        message="检测到显式关闭沙盒文件加密保护 (FileProtectionType.none / NSFileProtectionNone)。",
        remediation="敏感文件应启用 .completeFileProtection 或 NSFileProtectionCompleteUnlessOpen。",
    ),
    SastRule(
        rule_id="ios-userdefaults-sensitive-key",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        severity="WARNING",
        extensions=(".swift", ".m", ".mm"),
        pattern=re.compile(
            r"(?:UserDefaults\.standard\.set|standardUserDefaults\]\s*setObject:).*"
            r"(?:password|passwd|token|secret|apikey|api_key|privateKey|session)",
            re.IGNORECASE,
        ),
        message="疑似向明文存储的 UserDefaults 写入敏感凭据。",
        remediation="敏感凭据必须存储于受硬件密钥保护的 Keychain 中。",
    ),
    SastRule(
        rule_id="ios-swiftui-appstorage-sensitive",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        severity="WARNING",
        extensions=(".swift",),
        pattern=re.compile(
            r'@AppStorage\(\s*"[^"]*(?:password|passwd|token|secret|apikey|session|pin)[^"]*"\s*\)',
            re.IGNORECASE,
        ),
        message="SwiftUI @AppStorage 底层基于明文 UserDefaults，疑似存储敏感凭据。",
        remediation="请勿使用 @AppStorage 保存令牌或密码，改为封装 Keychain 读取。",
    ),
    SastRule(
        rule_id="ios-pasteboard-global-write",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-200",
        severity="INFO",
        extensions=(".swift", ".m", ".mm"),
        pattern=re.compile(r"\bUIPasteboard\.general\.string\s*=|generalPasteboard\]\.string\s*="),
        message="直接写入全局剪切板可能导致敏感文本长期滞留并通过 Handoff 跨设备同步。",
        remediation="如涉及敏感内容，请改用 setItems(_:options:) 并配置 .localOnly 与 .expirationDate。",
    ),
    SastRule(
        rule_id="ios-sensitive-logging",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-532",
        severity="INFO",
        extensions=(".swift", ".m", ".mm"),
        pattern=re.compile(
            r"\b(?:print|debugPrint|NSLog)\s*\([^\n]*(?:password|token|secret|authorization|cookie|session)",
            re.IGNORECASE,
        ),
        message="日志调用语句中疑似包含敏感凭据字段。",
        remediation="在 Release 编译下剥离调试日志，或使用 os.Logger 并将敏感插值标注为 privacy: .private。",
    ),
    SastRule(
        rule_id="ios-urlcache-disk-capacity",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-524",
        severity="INFO",
        extensions=(".swift", ".m", ".mm"),
        pattern=re.compile(r"\bURLCache\s*\([^)]*diskCapacity\s*:\s*[1-9]\d*"),
        message="检测到显式配置了非零 URLCache 磁盘缓存容量，可能将敏感 HTTPS 响应报文落盘至 Cache.db。",
        remediation="对于含敏感隐私数据的接口，应设置 urlCache = nil 或响应头 Cache-Control: no-store。",
    ),
    SastRule(
        rule_id="ios-sqlite-plaintext-open",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-311",
        severity="INFO",
        extensions=(".swift", ".m", ".mm", ".c"),
        pattern=re.compile(r"\bsqlite3_open(?:_v2)?\s*\("),
        message="检测到直接打开原生 SQLite 数据库。如存储用户隐私数据，请确认启用 SQLCipher 加密。",
        remediation="使用 SQLCipher 加密数据库文件并为数据库目录启用 FileProtectionType.complete。",
    ),
    # --- MASVS-NETWORK ---
    SastRule(
        rule_id="ios-urlsession-trust-all-certs",
        masvs="MASVS-NETWORK-1",
        cwe="CWE-295",
        severity="ERROR",
        extensions=(".swift", ".m", ".mm"),
        pattern=re.compile(
            r"(?:URLCredential\(\s*trust:|credentialForTrust:|DisabledTrustEvaluator|"
            r"allowInvalidCertificates\s*=\s*YES|validatesDomainName\s*=\s*NO)"
        ),
        message="检测到不安全的 TLS 证书校验绕过配置或无条件信任 serverTrust。",
        remediation="移除信任放行逻辑，严格校验信任链并使用 NSPinnedDomains / SPKI 公钥固定。",
    ),
    SastRule(
        rule_id="ios-sectrust-anchor-only-false",
        masvs="MASVS-NETWORK-1",
        cwe="CWE-295",
        severity="WARNING",
        extensions=(".swift", ".m", ".mm"),
        pattern=re.compile(r"\bSecTrustSetAnchorCertificatesOnly\s*\([^,]+,\s*(?:false|NO)\s*\)"),
        message="SecTrustSetAnchorCertificatesOnly 设为 false 将允许系统默认 CA 绕过自定义证书锚点。",
        remediation="实施自定义 CA 绑定时请将 SecTrustSetAnchorCertificatesOnly 设为 true。",
    ),
    SastRule(
        rule_id="ios-cookie-insecure-flags",
        masvs="MASVS-NETWORK-1",
        cwe="CWE-614",
        severity="WARNING",
        extensions=(".swift",),
        pattern=re.compile(r"HTTPCookiePropertyKey\.secure\s*:\s*(?:false|\"FALSE\")", re.IGNORECASE),
        message="检测到显式创建非 Secure 标记的 HTTPCookie，存在明文传输泄露会话风险。",
        remediation="为敏感会话 Cookie 设置 .secure: true 及 HttpOnly 属性。",
    ),
    SastRule(
        rule_id="ios-ats-allows-arbitrary-loads",
        masvs="MASVS-NETWORK-1",
        cwe="CWE-319",
        severity="ERROR",
        extensions=(".plist",),
        pattern=re.compile(r"<key>NSAllowsArbitraryLoads</key>\s*<true\s*/>"),
        message="Info.plist 全局启用了 NSAllowsArbitraryLoads，放行明文 HTTP 传输。",
        remediation="移除全局例外，全链路强制 HTTPS (TLS 1.2+)。",
        multiline=True,
    ),
    SastRule(
        rule_id="ios-itunes-file-sharing-enabled",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-200",
        severity="WARNING",
        extensions=(".plist",),
        pattern=re.compile(r"<key>UIFileSharingEnabled</key>\s*<true\s*/>"),
        message="Info.plist 开启了 UIFileSharingEnabled，向桌面端暴露 Documents 目录。",
        remediation="如非必要请关闭该选项，且严禁在 Documents 存放敏感数据。",
        multiline=True,
    ),
    SastRule(
        rule_id="ios-entitlements-get-task-allow",
        masvs="MASVS-RESILIENCE-2",
        cwe="CWE-489",
        severity="ERROR",
        extensions=(".entitlements",),
        pattern=re.compile(r"<key>get-task-allow</key>\s*<true\s*/>"),
        message="Entitlements 配置包含 get-task-allow = true，生产 Release 包严禁启用调试附加权限。",
        remediation="确保生产构建签名配置中 get-task-allow 为 false。",
        multiline=True,
    ),
    # --- MASVS-PLATFORM ---
    SastRule(
        rule_id="ios-deprecated-uiwebview",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-477",
        severity="ERROR",
        extensions=(".swift", ".m", ".mm", ".h"),
        pattern=re.compile(r"\bUIWebView\b"),
        message="检测到使用已废弃且缺乏独立进程隔离的 UIWebView。",
        remediation="全面迁移至 WKWebView。",
    ),
    SastRule(
        rule_id="ios-wkwebview-allow-file-access",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-200",
        severity="ERROR",
        extensions=(".swift", ".m", ".mm"),
        pattern=re.compile(r"allow(?:Universal|File)AccessFromFileURLs"),
        message="检测到开启 WKWebView 本地文件跨域访问属性，存在沙盒文件泄露风险。",
        remediation="禁止开启 allowFileAccessFromFileURLs / allowUniversalAccessFromFileURLs。",
    ),
    SastRule(
        rule_id="ios-wkwebview-js-interpolation",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-79",
        severity="WARNING",
        extensions=(".swift",),
        pattern=re.compile(r'\.evaluateJavaScript\(\s*"[^"]*\\\([^)]+\)[^"]*"'),
        message="WKWebView evaluateJavaScript 存在字符串插值拼接，易引发 DOM XSS。",
        remediation="先通过 JSONSerialization 严格转义编码后再传递给前端脚本。",
    ),
    # --- MASVS-CODE & SERIALIZATION ---
    SastRule(
        rule_id="ios-insecure-keyed-unarchiver",
        masvs="MASVS-CODE-4",
        cwe="CWE-502",
        severity="ERROR",
        extensions=(".swift", ".m", ".mm"),
        pattern=re.compile(
            r"(?:NSKeyedUnarchiver\.unarchiveObject\(|unarchiveObjectWith(?:Data|File):|"
            r"requiresSecureCoding\s*=\s*(?:false|NO))"
        ),
        message="检测到不安全的 NSKeyedUnarchiver 反序列化（未启用 NSSecureCoding），可能引发对象注入。",
        remediation="使用 unarchivedObject(ofClass:from:) 并强制保持 requiresSecureCoding = true。",
    ),
    SastRule(
        rule_id="ios-nspredicate-interpolation",
        masvs="MASVS-CODE-4",
        cwe="CWE-943",
        severity="WARNING",
        extensions=(".swift",),
        pattern=re.compile(r'NSPredicate\(\s*format:\s*"[^"]*\\\([^)]+\)[^"]*"\s*\)'),
        message="NSPredicate(format:) 使用字符串插值拼接，可能导致查询逻辑注入。",
        remediation="改用参数占位符 (%@ / %K) 传入参数值。",
    ),
    SastRule(
        rule_id="ios-unsafe-c-string-api",
        masvs="MASVS-CODE-4",
        cwe="CWE-120",
        severity="WARNING",
        extensions=(".m", ".mm", ".h", ".c", ".cpp"),
        pattern=re.compile(r"\b(?:strcpy|strcat|sprintf|gets)\s*\("),
        message="检测到无长度边界检查的危险 C 字符串函数 (strcpy/strcat/sprintf/gets)。",
        remediation="替换为带缓冲区长度限制的 strlcpy / strlcat / snprintf。",
    ),
    SastRule(
        rule_id="ios-nslog-format-string",
        masvs="MASVS-CODE-4",
        cwe="CWE-134",
        severity="WARNING",
        extensions=(".m", ".mm"),
        pattern=re.compile(r"\bNSLog\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\)"),
        message="NSLog 第一参数直接传入变量而非格式化字面量，存在格式化字符串漏洞风险。",
        remediation='请改用 NSLog(@"%@", message)。',
    ),
    # --- MASVS-AUTH ---
    SastRule(
        rule_id="ios-biometrics-audit-reminder",
        masvs="MASVS-AUTH-2",
        cwe="CWE-287",
        severity="INFO",
        extensions=(".swift", ".m", ".mm"),
        pattern=re.compile(r"\bevaluatePolicy\s*[:(]"),
        message="检测到 LAContext 生物识别调用，请确认敏感业务已绑定 Keychain SecAccessControl 而非仅依赖布尔回调。",
        remediation="配合 SecAccessControlCreateWithFlags(.biometryCurrentSet) 在硬件层绑定加密凭证。",
    ),
]


@dataclasses.dataclass
class MatchFinding:
    rule_id: str
    masvs: str
    cwe: str
    severity: str
    file: str
    line: int
    snippet: str
    message: str
    remediation: str


def _is_comment_line(line: str) -> bool:
    stripped = line.lstrip()
    return stripped.startswith(("//", "/*", "*", "<!--"))


def _is_suppressed(line: str, rule_id: str) -> bool:
    m = IGNORE_COMMENT_RE.search(line)
    if not m:
        return False
    specific = m.group(1)
    if not specific:
        return True
    ignored_ids = {item.strip().lower() for item in specific.split(",") if item.strip()}
    return rule_id.lower() in ignored_ids


def parse_podfile_lock(path: Path) -> List[Dict[str, str]]:
    """Extract top-level CocoaPods packages and versions from Podfile.lock."""
    deps: List[Dict[str, str]] = []
    in_pods = False
    for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if raw_line.startswith("PODS:"):
            in_pods = True
            continue
        if in_pods:
            if raw_line and not raw_line.startswith(" "):
                break
            m = re.match(r"^\s{2}-\s+([^\s(]+)\s+\(([^)]+)\)", raw_line)
            if m:
                deps.append({"ecosystem": "CocoaPods", "name": m.group(1), "version": m.group(2)})
    return deps


def parse_package_resolved(path: Path) -> List[Dict[str, str]]:
    """Extract SwiftPM pins from Package.resolved (v1 & v2 formats)."""
    deps: List[Dict[str, str]] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return deps

    pins = data.get("pins") or data.get("object", {}).get("pins") or []
    for pin in pins:
        if not isinstance(pin, dict):
            continue
        name = pin.get("identity") or pin.get("package") or "unknown"
        state = pin.get("state") or {}
        version = state.get("version") or state.get("branch") or str(state.get("revision", ""))[:10]
        deps.append({"ecosystem": "SwiftPM", "name": str(name), "version": str(version)})
    return deps


def audit_dependencies(deps: List[Dict[str, str]], source_file: str) -> List[MatchFinding]:
    """Flag well-known deprecated or risky legacy iOS dependency versions."""
    findings: List[MatchFinding] = []
    for dep in deps:
        name_l = dep["name"].lower()
        ver = dep["version"]
        major_m = re.match(r"^(\d+)", ver)
        major = int(major_m.group(1)) if major_m else -1

        if name_l == "afnetworking" and 0 <= major < 4:
            findings.append(
                MatchFinding(
                    rule_id="ios-dep-legacy-afnetworking",
                    masvs="MASVS-CODE-3",
                    cwe="CWE-1104",
                    severity="WARNING",
                    file=source_file,
                    line=1,
                    snippet=f"{dep['name']} ({ver})",
                    message=f"检测到旧版 AFNetworking ({ver})，该分支含废弃 UIWebView 组件且已停止安全维护。",
                    remediation="升级至 AFNetworking 4.x 或迁移至原生 URLSession / Alamofire。",
                )
            )
        elif "uiwebview" in name_l:
            findings.append(
                MatchFinding(
                    rule_id="ios-dep-deprecated-webview",
                    masvs="MASVS-PLATFORM-2",
                    cwe="CWE-477",
                    severity="WARNING",
                    file=source_file,
                    line=1,
                    snippet=f"{dep['name']} ({ver})",
                    message=f"第三方依赖 {dep['name']} 疑似绑定已废弃的 UIWebView。",
                    remediation="替换为基于 WKWebView 的现代维护组件。",
                )
            )
    return findings


def scan_file(file_path: Path, base_dir: Path) -> List[MatchFinding]:
    ext = file_path.suffix.lower()
    applicable = [r for r in RULES if ext in r.extensions]
    if not applicable:
        return []

    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    rel_path = str(file_path.relative_to(base_dir)) if file_path != base_dir else file_path.name
    findings: List[MatchFinding] = []
    lines = content.splitlines()

    for rule in applicable:
        if rule.multiline:
            for match in rule.pattern.finditer(content):
                line_no = content.count("\n", 0, match.start()) + 1
                line_text = lines[line_no - 1] if 0 <= line_no - 1 < len(lines) else ""
                if _is_suppressed(line_text, rule.rule_id):
                    continue
                snippet = match.group(0).replace("\n", " ").strip()[:120]
                findings.append(
                    MatchFinding(
                        rule_id=rule.rule_id,
                        masvs=rule.masvs,
                        cwe=rule.cwe,
                        severity=rule.severity,
                        file=rel_path,
                        line=line_no,
                        snippet=snippet,
                        message=rule.message,
                        remediation=rule.remediation,
                    )
                )
        else:
            for idx, line_text in enumerate(lines, 1):
                if _is_comment_line(line_text) or _is_suppressed(line_text, rule.rule_id):
                    continue
                if rule.pattern.search(line_text):
                    findings.append(
                        MatchFinding(
                            rule_id=rule.rule_id,
                            masvs=rule.masvs,
                            cwe=rule.cwe,
                            severity=rule.severity,
                            file=rel_path,
                            line=idx,
                            snippet=line_text.strip()[:140],
                            message=rule.message,
                            remediation=rule.remediation,
                        )
                    )
    return findings


def scan_path(target: Path, excludes: Optional[Set[str]] = None) -> Dict[str, Any]:
    if not target.exists():
        raise FileNotFoundError(f"Scan target not found: {target}")

    skip_dirs = DEFAULT_SKIP_DIRS | (excludes or set())
    files_scanned = 0
    findings: List[MatchFinding] = []
    dependencies: List[Dict[str, str]] = []
    base_dir = target if target.is_dir() else target.parent

    if target.is_file():
        if target.name == "Podfile.lock":
            deps = parse_podfile_lock(target)
            dependencies.extend(deps)
            findings.extend(audit_dependencies(deps, target.name))
        elif target.name == "Package.resolved":
            deps = parse_package_resolved(target)
            dependencies.extend(deps)
            findings.extend(audit_dependencies(deps, target.name))
        else:
            files_scanned = 1
            findings.extend(scan_file(target, base_dir))
    else:
        for path in sorted(target.rglob("*")):
            if not path.is_file():
                continue
            if any(part in skip_dirs for part in path.parts):
                continue
            if path.name == "Podfile.lock":
                deps = parse_podfile_lock(path)
                dependencies.extend(deps)
                findings.extend(audit_dependencies(deps, str(path.relative_to(base_dir))))
                continue
            if path.name == "Package.resolved":
                deps = parse_package_resolved(path)
                dependencies.extend(deps)
                findings.extend(audit_dependencies(deps, str(path.relative_to(base_dir))))
                continue
            if path.suffix.lower() not in {".swift", ".m", ".mm", ".h", ".c", ".cpp", ".plist", ".entitlements", ".json"}:
                continue
            files_scanned += 1
            findings.extend(scan_file(path, base_dir))

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.file, f.line, f.rule_id))
    return {
        "target": str(target),
        "files_scanned": files_scanned,
        "dependencies_count": len(dependencies),
        "dependencies": dependencies,
        "summary": {
            "total": len(findings),
            "ERROR": sum(1 for f in findings if f.severity == "ERROR"),
            "WARNING": sum(1 for f in findings if f.severity == "WARNING"),
            "INFO": sum(1 for f in findings if f.severity == "INFO"),
        },
        "findings": [dataclasses.asdict(f) for f in findings],
    }


def to_sarif(report: Dict[str, Any]) -> Dict[str, Any]:
    """Convert scan report to SARIF 2.1.0 format for GitHub Code Scanning."""
    rules_meta = [
        {
            "id": r.rule_id,
            "shortDescription": {"text": r.message},
            "properties": {"tags": ["security", r.masvs, r.cwe]},
        }
        for r in RULES
    ]
    results = [
        {
            "ruleId": f["rule_id"],
            "level": SARIF_LEVEL.get(f["severity"], "note"),
            "message": {"text": f"{f['message']} 修复建议: {f['remediation']}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f["file"]},
                        "region": {"startLine": f["line"]},
                    }
                }
            ],
        }
        for f in report["findings"]
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "iOSSecurity-SAST",
                        "version": "2.0.0",
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }


def format_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# iOS 白盒源码静态安全扫描报告 (iOS SAST v2)",
        "",
        f"- **扫描目标**：`{report['target']}`",
        f"- **已扫描源码文件数**：`{report['files_scanned']}` | **第三方依赖数 (SBOM)**：`{report['dependencies_count']}`",
        f"- **风险统计**：🔴 ERROR: `{s['ERROR']}` | 🟠 WARNING: `{s['WARNING']}` | 🔵 INFO: `{s['INFO']}`",
        "",
    ]
    if not report["findings"]:
        lines.append("✅ 未发现安全规则命中。")
        return "\n".join(lines)

    lines.extend(
        [
            "| 级别 | 规则 ID | MASVS | 位置 | 说明 |",
            "| :---: | :--- | :---: | :--- | :--- |",
        ]
    )
    for f in report["findings"]:
        lines.append(
            f"| `{f['severity']}` | `{f['rule_id']}` | `{f['masvs']}` | "
            f"`{f['file']}:{f['line']}` | {f['message']} |"
        )
    return "\n".join(lines)


def format_text(report: Dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "=" * 72,
        f"iOS Source SAST Scan: {report['target']} ({report['files_scanned']} file(s), {report['dependencies_count']} dep(s))",
        f"Summary -> ERROR: {s['ERROR']} | WARNING: {s['WARNING']} | INFO: {s['INFO']}",
        "=" * 72,
    ]
    for f in report["findings"]:
        lines.append(f"[{f['severity']:7}] {f['file']}:{f['line']} | {f['rule_id']} ({f['masvs']})")
        lines.append(f"          {f['message']}")
        lines.append(f"          > {f['snippet']}")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Zero-dependency iOS Swift/ObjC/Plist SAST & SBOM scanner (v2).")
    parser.add_argument("target", type=Path, help="Path to an iOS project directory or source file")
    parser.add_argument(
        "--format",
        choices=("text", "markdown", "json", "sarif"),
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument("-o", "--output", type=Path, help="Write report to a file")
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Directory or file name to exclude (can be passed multiple times)",
    )
    parser.add_argument(
        "--fail-on-error",
        action="store_true",
        help="Exit with code 2 if any ERROR severity finding is reported",
    )
    args = parser.parse_args(argv)

    try:
        report = scan_path(args.target, excludes=set(args.exclude))
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        rendered = json.dumps(report, ensure_ascii=False, indent=2)
    elif args.format == "sarif":
        rendered = json.dumps(to_sarif(report), ensure_ascii=False, indent=2)
    elif args.format == "markdown":
        rendered = format_markdown(report)
    else:
        rendered = format_text(report)

    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        print(f"[+] SAST report written to: {args.output}")
    else:
        print(rendered)

    if args.fail_on_error and report["summary"]["ERROR"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
