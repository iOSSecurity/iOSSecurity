// Semgrep & iOS SAST Objective-C Positive Test Fixture (Intentionally Vulnerable Patterns)
// DO NOT USE IN PRODUCTION.

#import <CommonCrypto/CommonCrypto.h>
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

void vulnerableObjCSamples(const char *input, NSString *secretToken) {
    unsigned char digest[CC_MD5_DIGEST_LENGTH];
    CC_MD5(input, (CC_LONG)strlen(input), digest);

    CCOptions opts = kCCOptionECBMode;
    CCAlgorithm alg = kCCAlgorithm3DES;
    (void)opts;
    (void)alg;

    int r = rand();
    (void)r;

    char buf[32];
    strcpy(buf, input);

    NSDictionary *kc = @{
        (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAlways,
    };
    (void)kc;

    [[NSUserDefaults standardUserDefaults] setObject:secretToken forKey:@"user_password"];
    NSLog(@"User password=%@", secretToken);

    UIWebView *legacyWeb = [[UIWebView alloc] initWithFrame:CGRectZero];
    (void)legacyWeb;
}
