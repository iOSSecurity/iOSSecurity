// Semgrep Rule Negative Test Fixture (Compliant Secure Swift Patterns)
// Should produce 0 ERROR/WARNING findings under ios-security.semgrep.yml.

import CryptoKit
import Foundation
import Security
import UIKit
import WebKit
import os

func compliantCryptoSamples(data: Data, key: SymmetricKey) throws {
    let _ = SHA256.hash(data: data)
    let _ = try AES.GCM.seal(data, using: key)
    var buf = Data(count: 32)
    _ = buf.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
}

func compliantStorageSamples(tokenData: Data, fileURL: URL) throws {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "com.example.auth",
        kSecAttrAccount as String: "session",
        kSecValueData as String: tokenData,
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    ]
    SecItemAdd(query as CFDictionary, nil)
    try tokenData.write(to: fileURL, options: [.atomic, .completeFileProtection])

    UIPasteboard.general.setItems(
        [[UIPasteboard.typeAutomatic: "one-time-code"]],
        options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)]
    )

    let logger = Logger(subsystem: "com.example.app", category: "Auth")
    logger.info("Auth state updated")
}

func compliantQuerySample(username: String) {
    let _ = NSPredicate(format: "username == %@", username)
}
