// Semgrep Rule Positive Test Fixture (Intentionally Vulnerable Patterns for SAST Verification)
// DO NOT USE IN PRODUCTION.

import CommonCrypto
import CryptoKit
import Foundation
import LocalAuthentication
import Security
import UIKit
import WebKit

func vulnerableCryptoSamples(data: Data) {
    // ruleid: ios-weak-hash-md5-sha1-swift
    let _ = Insecure.MD5.hash(data: data)
    // ruleid: ios-weak-hash-md5-sha1-swift
    let _ = Insecure.SHA1.hash(data: data)
    // ruleid: ios-aes-ecb-mode-swift
    let _ = CCOptions(kCCOptionECBMode)
    // ruleid: ios-weak-cipher-des-rc4-swift
    let _ = CCAlgorithm(kCCAlgorithmDES)
    // ruleid: ios-insecure-random-swift
    let _ = rand()
}

func vulnerableStorageSamples(token: String) {
    // ruleid: ios-keychain-accessible-always-swift
    let _ = kSecAttrAccessibleAlwaysThisDeviceOnly
    // ruleid: ios-file-protection-none-swift
    let _ = FileProtectionType.none
    // ruleid: ios-userdefaults-sensitive-key-swift
    UserDefaults.standard.set(token, forKey: "user_auth_token")
    // ruleid: ios-pasteboard-global-write-swift
    UIPasteboard.general.string = token
    // ruleid: ios-sensitive-logging-swift
    print("Debug auth token: \(token)")
}

func vulnerablePlatformSamples(webView: WKWebView, userInput: String) {
    // ruleid: ios-deprecated-uiwebview-swift
    let _ = UIWebView(frame: .zero)
    // ruleid: ios-wkwebview-allow-file-access-swift
    webView.configuration.preferences.setValue(true, forKey: "allowFileAccessFromFileURLs")
    // ruleid: ios-wkwebview-javascript-eval-interpolation-swift
    webView.evaluateJavaScript("window.handle('\(userInput)')", completionHandler: nil)
    // ruleid: ios-nspredicate-format-interpolation-swift
    let _ = NSPredicate(format: "username == '\(userInput)'")
}

func vulnerableBiometricsSample() {
    let ctx = LAContext()
    // ruleid: ios-biometrics-boolean-only-swift
    ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Auth") { _, _ in }
}
