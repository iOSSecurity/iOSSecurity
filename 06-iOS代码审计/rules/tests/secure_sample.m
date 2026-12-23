// Semgrep & iOS SAST Objective-C Negative Test Fixture (Compliant Secure Patterns)

#import <CommonCrypto/CommonCrypto.h>
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <WebKit/WebKit.h>

void compliantObjCSamples(const char *input, size_t len) {
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(input, (CC_LONG)len, digest);

    uint8_t randomBytes[32];
    SecRandomCopyBytes(kSecRandomDefault, sizeof(randomBytes), randomBytes);

    char safeBuf[32];
    strlcpy(safeBuf, input, sizeof(safeBuf));

    NSDictionary *kc = @{
        (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    };
    (void)kc;

    WKWebView *webView = [[WKWebView alloc] initWithFrame:CGRectZero];
    (void)webView;
}
