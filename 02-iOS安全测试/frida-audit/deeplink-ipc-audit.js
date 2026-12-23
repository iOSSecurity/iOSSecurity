/**
 * MASVS-PLATFORM Deep Link & Universal Links Auditor (Read-Only Observability)
 *
 * Monitors incoming Universal Links (NSUserActivity webpageURL) and custom
 * URL Scheme routing delegates to assist QA/AppSec teams in auditing external
 * entry points and route parameter validation during authorized testing.
 */
'use strict';

function monitorUniversalLinks() {
  const resolver = new ApiResolver('objc');
  const patterns = [
    '-[* application:continueUserActivity:restorationHandler:]',
    '-[* scene:continueUserActivity:]',
    '-[* application:openURL:options:]',
    '-[* scene:openURLContexts:]',
  ];

  patterns.forEach((pattern) => {
    const matches = resolver.enumerateMatches(pattern);
    matches.forEach((m) => {
      Interceptor.attach(m.address, {
        onEnter(args) {
          try {
            if (pattern.includes('continueUserActivity')) {
              const activity = new ObjC.Object(args[3]);
              const actType = activity.activityType().toString();
              const url = activity.webpageURL() ? activity.webpageURL().absoluteString().toString() : '<nil>';
              console.log(`[MASVS-PLATFORM] Universal Link (${m.name}) | type=${actType} | url=${url}`);
            } else if (pattern.includes('openURL:options:')) {
              const url = new ObjC.Object(args[3]).absoluteString().toString();
              console.log(`[MASVS-PLATFORM] Incoming URL Scheme (${m.name}) | url=${url}`);
            } else {
              console.log(`[MASVS-PLATFORM] Scene openURLContexts invoked (${m.name})`);
            }
          } catch (_) {}
        },
      });
    });
  });
  console.log('[+] Attached read-only monitors for Universal Links & incoming URL Schemes.');
}

if (ObjC.available) {
  monitorUniversalLinks();
} else {
  console.log('[!] Objective-C runtime is not available.');
}
