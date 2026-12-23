#!/usr/bin/env python3
"""
iOS IPA Static Security & OWASP MASVS Compliance Auditor (v3).

A zero-dependency static analysis tool (Python 3 standard library only) for
evaluating `.ipa` archives or unpacked `.app` bundles against OWASP MASVS v2
and Apple privacy compliance baselines:
  - Info.plist configuration (ATS, NSPinnedDomains, URL Schemes,
    LSApplicationQueriesSchemes fingerprinting, Privacy Usage, File Sharing)
  - Privacy Manifest (`PrivacyInfo.xcprivacy`) compliance audit & SDK coverage
  - embedded.mobileprovision & Entitlements (get-task-allow, profile type, groups)
  - Main Mach-O binary headers (Fat/Universal & 64-bit Thin: PIE/ASLR, encryption)
  - Binary Shannon entropy, Swift (`__swift5_types`) & ObjC (`__objc_classlist`)
    metadata exposure indicators
  - Embedded Frameworks / `.dylib` recursive Mach-O hardening & UIWebView scan
  - Exports CLI text, Markdown, JSON, and self-contained visual HTML reports

Usage:
    python3 ipa_audit.py path/to/App.ipa
    python3 ipa_audit.py path/to/App.ipa --format html -o report.html
    python3 ipa_audit.py path/to/App.ipa --format markdown -o report.md
    python3 ipa_audit.py path/to/App.app --format json -o report.json --fail-on-high
"""

from __future__ import annotations

import argparse
import dataclasses
import html
import json
import math
import plistlib
import re
import struct
import sys
import tempfile
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# Mach-O magic constants
MH_MAGIC = 0xFEEDFACE
MH_CIGAM = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA

# Mach-O header flags & load commands
MH_PIE = 0x00200000
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C

CPU_TYPE_NAMES = {
    7: "x86",
    0x01000007: "x86_64",
    12: "armv7",
    0x0100000C: "arm64",
}

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}

SENSITIVE_PLIST_PERMISSIONS = {
    "NSCameraUsageDescription": "Camera",
    "NSMicrophoneUsageDescription": "Microphone",
    "NSLocationAlwaysAndWhenInUseUsageDescription": "Location (Always)",
    "NSLocationAlwaysUsageDescription": "Location (Always - Legacy)",
    "NSLocationWhenInUseUsageDescription": "Location (When In Use)",
    "NSContactsUsageDescription": "Contacts",
    "NSPhotoLibraryUsageDescription": "Photo Library",
    "NSFaceIDUsageDescription": "Face ID",
    "NSUserTrackingUsageDescription": "App Tracking Transparency (IDFA)",
    "NSBluetoothAlwaysUsageDescription": "Bluetooth",
    "NSLocalNetworkUsageDescription": "Local Network",
}


@dataclasses.dataclass
class Finding:
    rule_id: str
    masvs: str
    severity: str  # HIGH, MEDIUM, LOW, INFO
    title: str
    detail: str
    remediation: str


@dataclasses.dataclass
class SliceInfo:
    arch: str
    is_64bit: bool
    pie_enabled: bool
    encrypted: Optional[bool]
    crypt_id: Optional[int]


def calculate_shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0.0 - 8.0 bits/byte) for packing/encryption heuristics."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def _parse_thin_macho(data: bytes, offset: int = 0) -> Optional[SliceInfo]:
    """Parse a single Mach-O header and its load commands."""
    if len(data) < offset + 28:
        return None

    magic_le = struct.unpack_from("<I", data, offset)[0]
    if magic_le == MH_MAGIC_64:
        endian = "<"
        is_64bit = True
        header_size = 32
    elif magic_le == MH_CIGAM_64:
        endian = ">"
        is_64bit = True
        header_size = 32
    elif magic_le == MH_MAGIC:
        endian = "<"
        is_64bit = False
        header_size = 28
    elif magic_le == MH_CIGAM:
        endian = ">"
        is_64bit = False
        header_size = 28
    else:
        return None

    if len(data) < offset + header_size:
        return None

    if is_64bit:
        _, cputype, cpusubtype, _, ncmds, sizeofcmds, flags, _ = struct.unpack_from(
            f"{endian}IIIIIIII", data, offset
        )
    else:
        _, cputype, cpusubtype, _, ncmds, sizeofcmds, flags = struct.unpack_from(
            f"{endian}IIIIIII", data, offset
        )

    arch = CPU_TYPE_NAMES.get(cputype, f"cpu_0x{cputype:x}")
    if cputype == 0x0100000C and (cpusubtype & 0xFF) == 2:
        arch = "arm64e"

    pie_enabled = bool(flags & MH_PIE)
    crypt_id: Optional[int] = None

    cmd_offset = offset + header_size
    cmd_end = min(len(data), cmd_offset + sizeofcmds)
    for _ in range(ncmds):
        if cmd_offset + 8 > cmd_end:
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", data, cmd_offset)
        if cmdsize < 8 or cmd_offset + cmdsize > len(data):
            break
        if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and cmdsize >= 20:
            _, _, _, _, crypt_id = struct.unpack_from(f"{endian}IIIII", data, cmd_offset)
        cmd_offset += cmdsize

    encrypted = None if crypt_id is None else (crypt_id != 0)
    return SliceInfo(
        arch=arch,
        is_64bit=is_64bit,
        pie_enabled=pie_enabled,
        encrypted=encrypted,
        crypt_id=crypt_id,
    )


def parse_macho_slices(binary_data: bytes) -> List[SliceInfo]:
    """Parse thin or fat/universal Mach-O binary slices."""
    if len(binary_data) < 8:
        return []

    magic_be = struct.unpack_from(">I", binary_data, 0)[0]
    slices: List[SliceInfo] = []

    if magic_be in (FAT_MAGIC, FAT_MAGIC_64):
        nfat_arch = struct.unpack_from(">I", binary_data, 4)[0]
        is_fat64 = magic_be == FAT_MAGIC_64
        entry_size = 32 if is_fat64 else 20
        cursor = 8
        for _ in range(min(nfat_arch, 16)):
            if cursor + entry_size > len(binary_data):
                break
            if is_fat64:
                _, _, slice_offset, slice_size, _, _ = struct.unpack_from(
                    ">IIQQII", binary_data, cursor
                )
            else:
                _, _, slice_offset, slice_size, _ = struct.unpack_from(
                    ">IIIII", binary_data, cursor
                )
            cursor += entry_size
            if slice_offset + slice_size <= len(binary_data):
                info = _parse_thin_macho(binary_data, slice_offset)
                if info:
                    slices.append(info)
        return slices

    thin = _parse_thin_macho(binary_data, 0)
    if thin:
        slices.append(thin)
    return slices


def parse_mobileprovision(prov_bytes: bytes) -> Optional[Dict[str, Any]]:
    """Extract embedded XML plist from a CMS-signed embedded.mobileprovision file."""
    start = prov_bytes.find(b"<?xml")
    end = prov_bytes.find(b"</plist>")
    if start == -1 or end == -1 or end < start:
        return None
    xml_data = prov_bytes[start : end + len(b"</plist>")]
    try:
        return plistlib.loads(xml_data)
    except Exception:
        return None


def audit_info_plist(plist_data: Dict[str, Any]) -> Tuple[Dict[str, Any], List[Finding]]:
    """Audit Info.plist for security misconfigurations and privacy metadata."""
    findings: List[Finding] = []
    metadata: Dict[str, Any] = {
        "bundle_id": plist_data.get("CFBundleIdentifier", "Unknown"),
        "bundle_name": plist_data.get("CFBundleDisplayName")
        or plist_data.get("CFBundleName", "Unknown"),
        "version": plist_data.get("CFBundleShortVersionString", "Unknown"),
        "build": plist_data.get("CFBundleVersion", "Unknown"),
        "min_os_version": plist_data.get("MinimumOSVersion", "Unknown"),
        "executable": plist_data.get("CFBundleExecutable", ""),
        "url_schemes": [],
        "query_schemes_count": 0,
        "pinned_domains": [],
        "background_modes": [],
        "permissions": [],
    }

    ats = plist_data.get("NSAppTransportSecurity")
    if isinstance(ats, dict):
        if ats.get("NSAllowsArbitraryLoads") is True:
            findings.append(
                Finding(
                    rule_id="IOS-NW-01",
                    masvs="MASVS-NETWORK",
                    severity="HIGH",
                    title="ATS 全局明文传输开关已启用 (NSAllowsArbitraryLoads = YES)",
                    detail="Info.plist 中配置了 NSAllowsArbitraryLoads = true，允许应用向任意域名发起未加密 HTTP 连接或降级 TLS 校验。",
                    remediation="移除全局 NSAllowsArbitraryLoads，强制所有业务接口使用 HTTPS (TLS 1.2+)，仅对必要过渡域名在 NSExceptionDomains 中做最小化例外配置。",
                )
            )
        if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
            findings.append(
                Finding(
                    rule_id="IOS-NW-01B",
                    masvs="MASVS-NETWORK",
                    severity="MEDIUM",
                    title="WebView 允许加载任意 HTTP 内容 (NSAllowsArbitraryLoadsInWebContent = YES)",
                    detail="NSAllowsArbitraryLoadsInWebContent 已开启，WebView 加载外部 HTTP 资源时易遭中间人内容注入。",
                    remediation="确保内嵌 H5 与第三方页面均升级至 HTTPS，并关闭此例外开关。",
                )
            )
        exceptions = ats.get("NSExceptionDomains")
        if isinstance(exceptions, dict) and exceptions:
            insecure_domains = [
                dom
                for dom, cfg in exceptions.items()
                if isinstance(cfg, dict)
                and (
                    cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True
                    or cfg.get("NSTemporaryExceptionAllowsInsecureHTTPLoads") is True
                )
            ]
            if insecure_domains:
                findings.append(
                    Finding(
                        rule_id="IOS-NW-02",
                        masvs="MASVS-NETWORK",
                        severity="MEDIUM",
                        title=f"ATS 存在 {len(insecure_domains)} 个允许 HTTP 明文通信的例外域名",
                        detail=f"例外域名列表: {', '.join(insecure_domains[:10])}",
                        remediation="核查上述域名是否仍需 HTTP 兼容，尽快全站升级 HTTPS 并清理过期例外项。",
                    )
                )
        pinned = ats.get("NSPinnedDomains")
        if isinstance(pinned, dict) and pinned:
            metadata["pinned_domains"] = sorted(str(k) for k in pinned.keys())

    if plist_data.get("UIFileSharingEnabled") is True:
        findings.append(
            Finding(
                rule_id="IOS-ST-09",
                masvs="MASVS-STORAGE",
                severity="MEDIUM",
                title="已开启 iTunes/Finder 文件共享 (UIFileSharingEnabled = YES)",
                detail="应用沙盒 Documents 目录直接暴露给 USB 连接的桌面端 Finder/iTunes，可能导致敏感缓存、数据库或配置泄露。",
                remediation="除非业务明确需要文档导入导出，否则关闭 UIFileSharingEnabled；若必须开启，切勿在 Documents 目录存放敏感凭据或用户隐私数据库。",
            )
        )

    url_types = plist_data.get("CFBundleURLTypes")
    schemes: List[str] = []
    if isinstance(url_types, list):
        for item in url_types:
            if isinstance(item, dict) and isinstance(item.get("CFBundleURLSchemes"), list):
                schemes.extend(str(s) for s in item["CFBundleURLSchemes"])
    metadata["url_schemes"] = schemes
    if schemes:
        findings.append(
            Finding(
                rule_id="IOS-PL-01",
                masvs="MASVS-PLATFORM",
                severity="INFO",
                title=f"应用注册了 {len(schemes)} 个自定义 URL Scheme",
                detail=f"已注册 Scheme: {', '.join(schemes[:15])}",
                remediation="在 application:openURL:options: / scene:openURLContexts: 中严格校验参数与路由白名单；高敏感跳转建议优先采用 Universal Links。",
            )
        )

    query_schemes = plist_data.get("LSApplicationQueriesSchemes")
    if isinstance(query_schemes, list):
        metadata["query_schemes_count"] = len(query_schemes)
        if len(query_schemes) > 15:
            findings.append(
                Finding(
                    rule_id="IOS-PRIV-07",
                    masvs="MASVS-STORAGE",
                    severity="LOW",
                    title=f"LSApplicationQueriesSchemes 声明探测 {len(query_schemes)} 个外部应用 Scheme",
                    detail="大量声明外部应用 Scheme 可能存在超范围探测用户已安装应用列表的隐私合规风险。",
                    remediation="遵循最小化原则，仅保留业务明确需要的支付/分享/地图跳转 Scheme。",
                )
            )

    bg_modes = plist_data.get("UIBackgroundModes")
    if isinstance(bg_modes, list):
        metadata["background_modes"] = [str(m) for m in bg_modes]

    perms = [
        f"{label} ({key})"
        for key, label in SENSITIVE_PLIST_PERMISSIONS.items()
        if key in plist_data
    ]
    metadata["permissions"] = perms

    min_os = str(metadata["min_os_version"])
    major_match = re.match(r"^(\d+)", min_os)
    if major_match and int(major_match.group(1)) < 13:
        findings.append(
            Finding(
                rule_id="IOS-CD-04",
                masvs="MASVS-CODE",
                severity="LOW",
                title=f"最低支持系统版本偏低 (MinimumOSVersion = {min_os})",
                detail="支持过于陈旧的 iOS 版本会导致无法默认启用现代系统安全特性（如更严格的 TLS 策略、CryptoKit 等）。",
                remediation="结合线上用户设备分布，逐步提升 MinimumOSVersion 至 iOS 14/15 及以上。",
            )
        )

    return metadata, findings


def audit_privacy_manifest(app_dir: Path, plist_data: Dict[str, Any]) -> Tuple[Dict[str, Any], List[Finding]]:
    """Audit Apple Privacy Manifest (PrivacyInfo.xcprivacy) compliance."""
    findings: List[Finding] = []
    manifest_path = app_dir / "PrivacyInfo.xcprivacy"
    meta: Dict[str, Any] = {
        "present": manifest_path.is_file(),
        "tracking": False,
        "tracking_domains": [],
        "accessed_api_categories": [],
        "collected_data_types_count": 0,
    }

    if not manifest_path.is_file():
        findings.append(
            Finding(
                rule_id="IOS-PRIV-01",
                masvs="MASVS-STORAGE",
                severity="LOW",
                title="主应用包未包含 Apple 隐私清单 (PrivacyInfo.xcprivacy)",
                detail="未在 .app 根目录检测到 PrivacyInfo.xcprivacy。自 2024 年 5 月起，使用 Required Reason API 的应用及常见三方 SDK 均须提供隐私清单。",
                remediation="在 Xcode 工程中新建 App Privacy 文件 (PrivacyInfo.xcprivacy)，准确申报 NSPrivacyAccessedAPITypes 与数据采集类型。",
            )
        )
        return meta, findings

    try:
        with manifest_path.open("rb") as f:
            manifest = plistlib.load(f)
    except Exception as exc:
        findings.append(
            Finding(
                rule_id="IOS-PRIV-02",
                masvs="MASVS-STORAGE",
                severity="MEDIUM",
                title="PrivacyInfo.xcprivacy 文件解析失败",
                detail=f"隐私清单格式损坏或不是合法 Plist：{exc}",
                remediation="使用 plutil -lint PrivacyInfo.xcprivacy 检查并修复 XML/Plist 语法错误。",
            )
        )
        return meta, findings

    tracking = bool(manifest.get("NSPrivacyTracking", False))
    tracking_domains = manifest.get("NSPrivacyTrackingDomains") or []
    api_types = manifest.get("NSPrivacyAccessedAPITypes") or []
    collected = manifest.get("NSPrivacyCollectedDataTypes") or []

    meta["tracking"] = tracking
    meta["tracking_domains"] = [str(d) for d in tracking_domains] if isinstance(tracking_domains, list) else []
    meta["accessed_api_categories"] = [
        str(item.get("NSPrivacyAccessedAPIType", "Unknown"))
        for item in api_types
        if isinstance(item, dict)
    ] if isinstance(api_types, list) else []
    meta["collected_data_types_count"] = len(collected) if isinstance(collected, list) else 0

    if tracking and "NSUserTrackingUsageDescription" not in plist_data:
        findings.append(
            Finding(
                rule_id="IOS-PRIV-03",
                masvs="MASVS-STORAGE",
                severity="MEDIUM",
                title="隐私清单声明跨应用追踪 (NSPrivacyTracking = true) 但 Info.plist 缺失 ATT 授权文案",
                detail="NSPrivacyTracking 为 true 时必须配置 NSUserTrackingUsageDescription 并通过 AppTrackingTransparency 征得用户同意。",
                remediation="若确实需要跨应用追踪，请补齐 NSUserTrackingUsageDescription 并接入 ATTrackingManager；否则将 NSPrivacyTracking 设为 false。",
            )
        )

    return meta, findings


def audit_mobileprovision(prov_data: Dict[str, Any]) -> Tuple[Dict[str, Any], List[Finding]]:
    """Audit embedded.mobileprovision entitlements and profile type."""
    findings: List[Finding] = []
    entitlements = prov_data.get("Entitlements", {})
    if not isinstance(entitlements, dict):
        entitlements = {}

    profile_type = "App Store / Distribution"
    if prov_data.get("ProvisionsAllDevices") is True:
        profile_type = "Enterprise (In-House)"
    elif entitlements.get("get-task-allow") is True:
        profile_type = "Development"
    elif "ProvisionedDevices" in prov_data:
        profile_type = "Ad-Hoc"

    info = {
        "name": prov_data.get("Name", "Unknown"),
        "team_name": prov_data.get("TeamName", "Unknown"),
        "team_id": prov_data.get("TeamIdentifier", []),
        "profile_type": profile_type,
        "get_task_allow": bool(entitlements.get("get-task-allow", False)),
        "associated_domains": entitlements.get("com.apple.developer.associated-domains", []),
        "app_groups": entitlements.get("com.apple.security.application-groups", []),
        "keychain_groups": entitlements.get("keychain-access-groups", []),
    }

    if info["get_task_allow"]:
        findings.append(
            Finding(
                rule_id="IOS-RS-05",
                masvs="MASVS-RESILIENCE",
                severity="HIGH",
                title="签名权限包含调试开关 (get-task-allow = true)",
                detail="当前构建包附带 get-task-allow 调试凭证，允许调试器附加与运行时内存检查。若该包面向生产环境分发属于高危配置错误。",
                remediation="生产发布包必须使用 Distribution 证书签名并确保 Entitlements 中 get-task-allow 为 false。",
            )
        )

    if profile_type == "Enterprise (In-House)":
        findings.append(
            Finding(
                rule_id="IOS-RS-06",
                masvs="MASVS-RESILIENCE",
                severity="INFO",
                title="检测到企业级内部分发签名 (Enterprise Provisioning Profile)",
                detail=f"TeamName: {info['team_name']}。企业证书不经过 App Store FairPlay 加密分发，二进制可直接被静态分析。",
                remediation="企业内部分发应用建议额外加强代码混淆、服务端鉴权与运行环境完整性校验，并严格管控企业证书防止泄露滥用。",
            )
        )

    return info, findings


def audit_macho_binary(binary_data: bytes) -> Tuple[Dict[str, Any], List[Finding]]:
    """Audit Mach-O binary headers, entropy, metadata, hardening flags, and indicators."""
    findings: List[Finding] = []
    slices = parse_macho_slices(binary_data)
    entropy = calculate_shannon_entropy(binary_data)

    has_stack_canary = b"___stack_chk_guard" in binary_data or b"__stack_chk_fail" in binary_data
    has_arc = b"_objc_release" in binary_data or b"_objc_retain" in binary_data or b"swift_release" in binary_data
    uses_uiwebview = b"UIWebView" in binary_data
    has_swift_metadata = b"__swift5_types" in binary_data or b"__swift5_fieldmd" in binary_data
    has_objc_metadata = b"__objc_classlist" in binary_data or b"__objc_methname" in binary_data

    unsafe_c_apis = [
        api.decode()
        for api in (b"_strcpy", b"_strcat", b"_sprintf", b"_vsprintf", b"_gets")
        if api in binary_data
    ]

    if not slices:
        findings.append(
            Finding(
                rule_id="IOS-CD-00",
                masvs="MASVS-CODE",
                severity="INFO",
                title="未能识别标准 Mach-O 头格式",
                detail="主可执行文件可能为空、损坏或采用非标准封装格式。",
                remediation="确认 CFBundleExecutable 指向有效的 Mach-O 可执行文件。",
            )
        )
    else:
        non_pie_arches = [s.arch for s in slices if not s.pie_enabled]
        if non_pie_arches:
            findings.append(
                Finding(
                    rule_id="IOS-CD-01",
                    masvs="MASVS-CODE",
                    severity="HIGH",
                    title=f"二进制未开启 PIE/ASLR 地址空间随机化 ({', '.join(non_pie_arches)})",
                    detail="Mach-O Header Flags 中缺少 MH_PIE 标志，导致可执行段加载地址固定，降低内存破坏漏洞利用门槛。",
                    remediation="在 Xcode Build Settings 中确保 Generate Position-Dependent Executable (LD_NO_PIE) 为 NO。",
                )
            )

        unencrypted_arches = [s.arch for s in slices if s.encrypted is False]
        encrypted_arches = [s.arch for s in slices if s.encrypted is True]
        if encrypted_arches:
            findings.append(
                Finding(
                    rule_id="IOS-RS-00",
                    masvs="MASVS-RESILIENCE",
                    severity="INFO",
                    title=f"二进制已启用 FairPlay 加密 (cryptid != 0, 架构: {', '.join(encrypted_arches)})",
                    detail="加密态二进制中的字符串和符号扫描可能不完整，深度代码审计建议结合源码或授权测试包执行。",
                    remediation="此为 App Store 正常分发状态，无需修复。",
                )
            )
        elif unencrypted_arches:
            findings.append(
                Finding(
                    rule_id="IOS-RS-00B",
                    masvs="MASVS-RESILIENCE",
                    severity="INFO",
                    title=f"二进制未加密 (cryptid = 0, 架构: {', '.join(unencrypted_arches)})",
                    detail="当前文件为未加密的测试包、企业包或解密包，已完成完整静态特征扫描。",
                    remediation="上架 App Store 后由 Apple 自动附加 FairPlay DRM；核心算法仍需依靠编译期混淆与服务端校验保护。",
                )
            )

    if entropy >= 7.4 and len(binary_data) >= 1024:
        findings.append(
            Finding(
                rule_id="IOS-RS-07",
                masvs="MASVS-RESILIENCE",
                severity="INFO",
                title=f"二进制整体香农熵偏高 (Entropy = {entropy:.2f} / 8.0)",
                detail="高熵值通常表明二进制处于 FairPlay 加密态、经过高强度资源加密/加壳保护或内嵌大量压缩资源。",
                remediation="如需开展深入静态审计，请使用未加密授权测试构建或结合源码审计。",
            )
        )

    if not has_stack_canary and slices:
        findings.append(
            Finding(
                rule_id="IOS-CD-02",
                masvs="MASVS-CODE",
                severity="MEDIUM",
                title="未检测到 Stack Canary 栈溢出保护符号 (___stack_chk_guard)",
                detail="二进制中未发现栈保护金丝雀符号，可能未开启 -fstack-protector-all 编译选项（或二进制仍处于加密状态）。",
                remediation="在 Xcode Other C Flags 中添加 -fstack-protector-all 以增强栈缓冲区溢出缓解能力。",
            )
        )

    if not has_arc and slices:
        findings.append(
            Finding(
                rule_id="IOS-CD-03",
                masvs="MASVS-CODE",
                severity="LOW",
                title="未检测到 ARC 自动引用计数符号 (_objc_release / swift_release)",
                detail="可能使用手动内存管理 (MRC) 或为纯 C 二进制，增加了 Use-After-Free 与内存泄露风险。",
                remediation="在 Xcode Build Settings 中开启 Objective-C Automatic Reference Counting (CLANG_ENABLE_OBJC_ARC = YES)。",
            )
        )

    if uses_uiwebview:
        findings.append(
            Finding(
                rule_id="IOS-PL-02",
                masvs="MASVS-PLATFORM",
                severity="MEDIUM",
                title="检测到已废弃的 UIWebView 引用",
                detail="二进制中包含 UIWebView 符号或字符串。UIWebView 缺乏现代沙盒进程隔离且已被 Apple 正式废弃。",
                remediation="全面迁移至 WKWebView，排查第三方静态库/SDK 中的残留引用。",
            )
        )

    if unsafe_c_apis:
        findings.append(
            Finding(
                rule_id="IOS-CD-05",
                masvs="MASVS-CODE",
                severity="LOW",
                title=f"检测到潜在不安全的 C 字符串函数符号 ({', '.join(unsafe_c_apis)})",
                detail="非边界检查的 C 字符串函数若处理外部可控输入易引发缓冲区溢出。",
                remediation="审计相关 C/C++ 代码调用点，优先替换为 strlcpy、snprintf 等带长度边界限制的安全函数。",
            )
        )

    secret_patterns = [
        ("PEM Private Key", re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
        ("AWS Access Key ID", re.compile(rb"\bAKIA[0-9A-Z]{16}\b")),
        ("Alibaba Cloud AccessKey ID", re.compile(rb"\bLTAI[0-9A-Za-z]{16,22}\b")),
    ]
    matched_secrets = [label for label, pat in secret_patterns if pat.search(binary_data)]
    if matched_secrets:
        findings.append(
            Finding(
                rule_id="IOS-CR-01",
                masvs="MASVS-CRYPTO",
                severity="HIGH",
                title=f"二进制中疑似存在硬编码敏感密钥 ({', '.join(matched_secrets)})",
                detail="静态扫描命中私钥头或云服务商 AccessKey 格式特征，硬编码凭证极易被静态逆向提取。",
                remediation="立即轮换泄露密钥，将云存储/API 凭证迁移至后端通过短期 STS 临时令牌下发。",
            )
        )

    http_urls = set()
    for match in re.finditer(rb"http://[A-Za-z0-9._:/?=&%-]{6,120}", binary_data):
        url = match.group(0).decode("ascii", errors="ignore")
        if any(
            skip in url
            for skip in (
                "schemas.xmlsoap.org",
                "www.w3.org",
                "www.apple.com/DTDs",
                "ns.adobe.com",
                "purl.org",
                "localhost",
                "127.0.0.1",
            )
        ):
            continue
        http_urls.add(url)

    if http_urls:
        sample = sorted(http_urls)[:8]
        findings.append(
            Finding(
                rule_id="IOS-NW-04",
                masvs="MASVS-NETWORK",
                severity="LOW",
                title=f"二进制中发现 {len(http_urls)} 个明文 HTTP URL 字符串",
                detail=f"示例: {', '.join(sample)}",
                remediation="核查这些明文 HTTP 接口是否为活跃业务接口或第三方 SDK 上报地址，统一切换为 HTTPS。",
            )
        )

    summary = {
        "slices": [dataclasses.asdict(s) for s in slices],
        "size_bytes": len(binary_data),
        "shannon_entropy": entropy,
        "stack_canary": has_stack_canary,
        "arc_enabled": has_arc,
        "uses_uiwebview": uses_uiwebview,
        "has_swift_metadata": has_swift_metadata,
        "has_objc_metadata": has_objc_metadata,
        "unsafe_c_apis": unsafe_c_apis,
        "http_url_count": len(http_urls),
    }
    return summary, findings


def audit_embedded_frameworks(app_dir: Path) -> Tuple[List[Dict[str, Any]], Dict[str, Any], List[Finding]]:
    """Recursively scan embedded Frameworks/*.framework and *.dylib binaries."""
    frameworks_dir = app_dir / "Frameworks"
    empty_cov = {"total_frameworks": 0, "with_privacy_manifest": 0, "coverage_pct": 100.0}
    if not frameworks_dir.is_dir():
        return [], empty_cov, []

    scanned: List[Dict[str, Any]] = []
    findings: List[Finding] = []
    uiwebview_sdks: List[str] = []
    no_canary_sdks: List[str] = []
    missing_privacy_sdks: List[str] = []

    candidates: List[Tuple[str, Path, bool, bool]] = []
    for entry in sorted(frameworks_dir.iterdir()):
        if entry.is_dir() and entry.suffix == ".framework":
            bin_path = entry / entry.stem
            has_privacy = (entry / "PrivacyInfo.xcprivacy").is_file()
            if bin_path.is_file():
                candidates.append((entry.name, bin_path, has_privacy, True))
        elif entry.is_file() and entry.suffix == ".dylib":
            candidates.append((entry.name, entry, False, False))

    fw_only_count = 0
    fw_with_privacy = 0
    for name, bin_path, has_privacy, is_framework in candidates:
        data = bin_path.read_bytes()
        slices = parse_macho_slices(data)
        if not slices:
            continue
        has_canary = b"___stack_chk_guard" in data or b"__stack_chk_fail" in data
        uses_uiwebview = b"UIWebView" in data
        scanned.append(
            {
                "name": name,
                "arches": [s.arch for s in slices],
                "entropy": calculate_shannon_entropy(data),
                "stack_canary": has_canary,
                "uses_uiwebview": uses_uiwebview,
                "has_privacy_manifest": has_privacy,
            }
        )
        if is_framework:
            fw_only_count += 1
            if has_privacy:
                fw_with_privacy += 1
            else:
                missing_privacy_sdks.append(name)
        if uses_uiwebview:
            uiwebview_sdks.append(name)
        if not has_canary:
            no_canary_sdks.append(name)

    coverage_pct = round((fw_with_privacy / fw_only_count * 100.0), 1) if fw_only_count else 100.0
    coverage = {
        "total_frameworks": fw_only_count,
        "with_privacy_manifest": fw_with_privacy,
        "coverage_pct": coverage_pct,
    }

    if uiwebview_sdks:
        findings.append(
            Finding(
                rule_id="IOS-PL-02B",
                masvs="MASVS-PLATFORM",
                severity="MEDIUM",
                title=f"嵌入的第三方动态库检测到已废弃的 UIWebView 引用 ({len(uiwebview_sdks)} 个)",
                detail=f"命中动态库: {', '.join(uiwebview_sdks[:10])}",
                remediation="升级或替换上述包含 UIWebView 符号的第三方 SDK，避免安全隐患及 App Store 审核拒审。",
            )
        )

    if missing_privacy_sdks:
        findings.append(
            Finding(
                rule_id="IOS-PRIV-04",
                masvs="MASVS-STORAGE",
                severity="INFO",
                title=f"部分嵌入 Framework 未包含 PrivacyInfo.xcprivacy ({len(missing_privacy_sdks)}/{fw_only_count})",
                detail=f"缺失隐私清单的 Framework: {', '.join(missing_privacy_sdks[:10])}",
                remediation="核查上述组件是否属于 Apple 强制清单 SDK 列表，及时升级至包含签名与 PrivacyInfo.xcprivacy 的最新版本。",
            )
        )

    if no_canary_sdks:
        findings.append(
            Finding(
                rule_id="IOS-CD-02B",
                masvs="MASVS-CODE",
                severity="INFO",
                title=f"部分嵌入动态库未检测到 Stack Canary 符号 ({len(no_canary_sdks)} 个)",
                detail=f"涉及库: {', '.join(no_canary_sdks[:10])}",
                remediation="如为自研动态库，建议开启 -fstack-protector-all；如为第三方闭源 SDK，建议核实其最新版本安全编译基线。",
            )
        )

    return scanned, coverage, findings


def _locate_app_bundle(root: Path) -> Path:
    if root.is_dir() and root.suffix == ".app":
        return root
    payload = root / "Payload"
    search_dir = payload if payload.is_dir() else root
    for entry in search_dir.iterdir():
        if entry.is_dir() and entry.suffix == ".app":
            return entry
    raise FileNotFoundError(f"Could not find a .app bundle under {root}")


def run_audit(target_path: Path) -> Dict[str, Any]:
    """Run full static security audit on an `.ipa` file or `.app` directory."""
    if not target_path.exists():
        raise FileNotFoundError(f"Target not found: {target_path}")

    temp_dir: Optional[tempfile.TemporaryDirectory[str]] = None
    try:
        if target_path.is_file():
            temp_dir = tempfile.TemporaryDirectory(prefix="ipa_audit_")
            with zipfile.ZipFile(target_path, "r") as zf:
                zf.extractall(temp_dir.name)
            app_dir = _locate_app_bundle(Path(temp_dir.name))
        else:
            app_dir = _locate_app_bundle(target_path)

        findings: List[Finding] = []
        result: Dict[str, Any] = {
            "target": str(target_path),
            "app_bundle": app_dir.name,
            "info_plist": {},
            "privacy_manifest": {},
            "provisioning": None,
            "binary": {},
            "frameworks": [],
            "sdk_privacy_coverage": {},
            "findings": [],
            "summary": {},
        }

        info_plist_path = app_dir / "Info.plist"
        if not info_plist_path.is_file():
            raise FileNotFoundError(f"Info.plist not found in {app_dir}")

        with info_plist_path.open("rb") as f:
            plist_data = plistlib.load(f)

        plist_meta, plist_findings = audit_info_plist(plist_data)
        result["info_plist"] = plist_meta
        findings.extend(plist_findings)

        privacy_meta, privacy_findings = audit_privacy_manifest(app_dir, plist_data)
        result["privacy_manifest"] = privacy_meta
        findings.extend(privacy_findings)

        prov_path = app_dir / "embedded.mobileprovision"
        if prov_path.is_file():
            prov_data = parse_mobileprovision(prov_path.read_bytes())
            if prov_data:
                prov_meta, prov_findings = audit_mobileprovision(prov_data)
                result["provisioning"] = prov_meta
                findings.extend(prov_findings)

        exec_name = plist_meta.get("executable")
        if exec_name:
            exec_path = app_dir / exec_name
            if exec_path.is_file():
                binary_meta, binary_findings = audit_macho_binary(exec_path.read_bytes())
                result["binary"] = binary_meta
                findings.extend(binary_findings)

        fw_meta, fw_cov, fw_findings = audit_embedded_frameworks(app_dir)
        result["frameworks"] = fw_meta
        result["sdk_privacy_coverage"] = fw_cov
        findings.extend(fw_findings)

        findings.sort(key=lambda item: (SEVERITY_ORDER.get(item.severity, 99), item.rule_id))
        result["findings"] = [dataclasses.asdict(f) for f in findings]
        result["summary"] = {
            "total": len(findings),
            "HIGH": sum(1 for f in findings if f.severity == "HIGH"),
            "MEDIUM": sum(1 for f in findings if f.severity == "MEDIUM"),
            "LOW": sum(1 for f in findings if f.severity == "LOW"),
            "INFO": sum(1 for f in findings if f.severity == "INFO"),
        }
        return result
    finally:
        if temp_dir is not None:
            temp_dir.cleanup()


def format_markdown(report: Dict[str, Any]) -> str:
    """Render audit results as a structured Markdown report."""
    info = report["info_plist"]
    priv = report.get("privacy_manifest") or {}
    cov = report.get("sdk_privacy_coverage") or {}
    summary = report["summary"]
    lines = [
        f"# iOS IPA 静态安全体检报告 — {info.get('bundle_name', report['app_bundle'])}",
        "",
        "## 1. 应用基本信息",
        "",
        "| 字段 | 值 |",
        "| :--- | :--- |",
        f"| **目标路径** | `{report['target']}` |",
        f"| **Bundle ID** | `{info.get('bundle_id')}` |",
        f"| **版本号 / Build** | `{info.get('version')}` (`{info.get('build')}`) |",
        f"| **最低系统版本** | `iOS {info.get('min_os_version')}` |",
        f"| **可执行文件** | `{info.get('executable')}` |",
        f"| **主包 Privacy Manifest** | `{'✅ 已存在' if priv.get('present') else '⚠️ 未检测到'}` |",
    ]
    if cov.get("total_frameworks"):
        lines.append(
            f"| **SDK Privacy 清单覆盖率** | `{cov['with_privacy_manifest']}/{cov['total_frameworks']} ({cov['coverage_pct']}%)` |"
        )
    if info.get("pinned_domains"):
        lines.append(f"| **NSPinnedDomains** | `{', '.join(info['pinned_domains'])}` |")

    prov = report.get("provisioning")
    if prov:
        lines.append(f"| **签名类型** | `{prov.get('profile_type')}` ({prov.get('team_name')}) |")

    lines.extend(
        [
            "",
            "## 2. 风险统计概览",
            "",
            f"- 🔴 **高危 (HIGH)**：{summary.get('HIGH', 0)}",
            f"- 🟠 **中危 (MEDIUM)**：{summary.get('MEDIUM', 0)}",
            f"- 🟡 **低危 (LOW)**：{summary.get('LOW', 0)}",
            f"- 🔵 **提示 (INFO)**：{summary.get('INFO', 0)}",
            "",
            "## 3. 二进制保护与元数据特征",
            "",
        ]
    )

    binary = report.get("binary") or {}
    slices = binary.get("slices", [])
    if slices:
        lines.append("| 架构 | 64-bit | PIE (ASLR) | FairPlay 加密 |")
        lines.append("| :--- | :---: | :---: | :---: |")
        for s in slices:
            enc = "未知" if s["encrypted"] is None else ("已加密" if s["encrypted"] else "未加密")
            lines.append(
                f"| `{s['arch']}` | {'✅' if s['is_64bit'] else '❌'} | "
                f"{'✅' if s['pie_enabled'] else '❌'} | {enc} |"
            )
        lines.append("")
        lines.append(f"- **Shannon Entropy（香农熵）**：`{binary.get('shannon_entropy', 0.0)} / 8.0`")
        lines.append(
            f"- **Stack Canary**：{'✅ 已检测到' if binary.get('stack_canary') else '⚠️ 未检测到'} | "
            f"**ARC**：{'✅ 已检测到' if binary.get('arc_enabled') else '⚠️ 未检测到'}"
        )
        lines.append(
            f"- **运行时元数据暴露**：Swift (`__swift5_*`)={'存在' if binary.get('has_swift_metadata') else '未见'} | "
            f"ObjC (`__objc_*`)={'存在' if binary.get('has_objc_metadata') else '未见'}"
        )
    else:
        lines.append("> 未能解析到 Mach-O 二进制切片信息。")

    frameworks = report.get("frameworks") or []
    if frameworks:
        lines.extend(["", f"### 嵌入动态库扫描摘要（共 {len(frameworks)} 个）", ""])
        lines.append("| 动态库 | 架构 | 熵值 | Stack Canary | UIWebView 残留 | Privacy Manifest |")
        lines.append("| :--- | :--- | :---: | :---: | :---: | :---: |")
        for fw in frameworks:
            lines.append(
                f"| `{fw['name']}` | `{', '.join(fw['arches'])}` | `{fw['entropy']}` | "
                f"{'✅' if fw['stack_canary'] else '⚠️'} | "
                f"{'⚠️ 是' if fw['uses_uiwebview'] else '✅ 否'} | "
                f"{'✅' if fw['has_privacy_manifest'] else '—'} |"
            )

    lines.extend(["", "## 4. 安全发现明细", ""])
    if not report["findings"]:
        lines.append("✅ 未发现明显的静态安全配置缺陷。")
    else:
        for idx, item in enumerate(report["findings"], 1):
            lines.extend(
                [
                    f"### {idx}. [{item['severity']}] {item['rule_id']} — {item['title']}",
                    f"- **OWASP MASVS 域**：`{item['masvs']}`",
                    f"- **风险详情**：{item['detail']}",
                    f"- **修复建议**：{item['remediation']}",
                    "",
                ]
            )

    perms = info.get("permissions") or []
    if perms:
        lines.extend(["## 5. 隐私权限声明清单", ""])
        for p in perms:
            lines.append(f"- {p}")
        lines.append("")

    return "\n".join(lines)


def format_html(report: Dict[str, Any]) -> str:
    """Render a self-contained single-file HTML visual audit report."""
    esc = html.escape
    info = report["info_plist"]
    summary = report["summary"]
    binary = report.get("binary") or {}
    cov = report.get("sdk_privacy_coverage") or {}

    badge_colors = {
        "HIGH": "#dc2626",
        "MEDIUM": "#ea580c",
        "LOW": "#ca8a04",
        "INFO": "#2563eb",
    }

    findings_html = []
    for item in report["findings"]:
        color = badge_colors.get(item["severity"], "#475569")
        findings_html.append(
            f"""<div class="card">
  <div class="card-head">
    <span class="badge" style="background:{color}">{esc(item['severity'])}</span>
    <code>{esc(item['rule_id'])}</code>
    <span class="masvs">{esc(item['masvs'])}</span>
    <strong>{esc(item['title'])}</strong>
  </div>
  <p><strong>风险详情：</strong>{esc(item['detail'])}</p>
  <p><strong>修复建议：</strong>{esc(item['remediation'])}</p>
</div>"""
        )

    findings_block = "\n".join(findings_html) if findings_html else "<p>✅ 未发现明显静态安全缺陷。</p>"

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>iOS IPA 安全体检报告 - {esc(str(info.get('bundle_name', report['app_bundle'])))}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; background: #f8fafc; color: #0f172a; line-height: 1.6; }}
  .wrap {{ max-width: 980px; margin: 28px auto; padding: 0 20px; }}
  h1 {{ font-size: 1.6rem; margin-bottom: 4px; }}
  .meta {{ color: #475569; margin-bottom: 20px; }}
  .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }}
  .stat {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px; text-align: center; }}
  .stat .num {{ font-size: 1.8rem; font-weight: 700; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 16px; margin-bottom: 12px; }}
  .card-head {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 8px; }}
  .badge {{ color: #fff; font-size: 0.75rem; font-weight: 700; padding: 2px 8px; border-radius: 999px; }}
  .masvs {{ background: #e2e8f0; color: #334155; font-size: 0.75rem; padding: 2px 8px; border-radius: 6px; }}
  code {{ background: #f1f5f9; padding: 2px 6px; border-radius: 4px; font-size: 0.85em; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>iOS IPA 静态安全体检报告 — {esc(str(info.get('bundle_name', report['app_bundle'])))}</h1>
  <div class="meta">
    Bundle ID: <code>{esc(str(info.get('bundle_id')))}</code> |
    Version: <code>{esc(str(info.get('version')))} ({esc(str(info.get('build')))})</code> |
    Min iOS: <code>{esc(str(info.get('min_os_version')))}</code> |
    Entropy: <code>{esc(str(binary.get('shannon_entropy', 0.0)))}</code> |
    SDK Privacy Coverage: <code>{esc(str(cov.get('coverage_pct', 100.0)))}%</code>
  </div>
  <div class="grid">
    <div class="stat"><div class="num" style="color:#dc2626">{summary.get('HIGH', 0)}</div><div>HIGH</div></div>
    <div class="stat"><div class="num" style="color:#ea580c">{summary.get('MEDIUM', 0)}</div><div>MEDIUM</div></div>
    <div class="stat"><div class="num" style="color:#ca8a04">{summary.get('LOW', 0)}</div><div>LOW</div></div>
    <div class="stat"><div class="num" style="color:#2563eb">{summary.get('INFO', 0)}</div><div>INFO</div></div>
  </div>
  <h2>安全发现明细 ({summary.get('total', 0)})</h2>
  {findings_block}
</div>
</body>
</html>
"""


def format_text(report: Dict[str, Any]) -> str:
    """Render concise CLI text summary."""
    info = report["info_plist"]
    s = report["summary"]
    binary = report.get("binary") or {}
    lines = [
        "=" * 72,
        f"iOS IPA Static Security Audit: {info.get('bundle_name')} ({info.get('bundle_id')})",
        f"Version: {info.get('version')} ({info.get('build')}) | Min iOS: {info.get('min_os_version')} | "
        f"Entropy: {binary.get('shannon_entropy', 0.0)} | Frameworks: {len(report.get('frameworks') or [])}",
        f"Findings -> HIGH: {s['HIGH']} | MEDIUM: {s['MEDIUM']} | LOW: {s['LOW']} | INFO: {s['INFO']}",
        "=" * 72,
    ]
    for item in report["findings"]:
        lines.append(f"[{item['severity']:6}] {item['rule_id']} ({item['masvs']}) - {item['title']}")
        lines.append(f"         Detail: {item['detail']}")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-dependency iOS IPA static security & OWASP MASVS compliance auditor (v3)."
    )
    parser.add_argument("target", type=Path, help="Path to an .ipa file or unpacked .app directory")
    parser.add_argument(
        "--format",
        choices=("text", "markdown", "json", "html"),
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument("-o", "--output", type=Path, help="Write report to a file path")
    parser.add_argument(
        "--fail-on-high",
        action="store_true",
        help="Exit with code 2 if any HIGH severity finding is detected (useful for CI/CD gates)",
    )
    args = parser.parse_args(argv)

    try:
        report = run_audit(args.target)
    except Exception as exc:
        print(f"[ERROR] Audit failed: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        rendered = json.dumps(report, ensure_ascii=False, indent=2)
    elif args.format == "markdown":
        rendered = format_markdown(report)
    elif args.format == "html":
        rendered = format_html(report)
    else:
        rendered = format_text(report)

    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        print(f"[+] Audit report written to: {args.output}")
    else:
        print(rendered)

    if args.fail_on_high and report["summary"]["HIGH"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
