/**
 * MASVS-NETWORK Runtime Compliance Auditor (Read-Only Observability)
 *
 * Monitors NSURLSession data/download/upload task creation and URLSession
 * TLS authentication challenge delegates to verify HTTPS enforcement and
 * inspect certificate validation coverage during authorized QA testing.
 */
'use strict';

function monitorURLSessionRequests() {
  const NSURLSession = ObjC.classes.NSURLSession;
  if (!NSURLSession) return;

  const selectors = [
    '- dataTaskWithRequest:',
    '- dataTaskWithRequest:completionHandler:',
    '- dataTaskWithURL:',
    '- dataTaskWithURL:completionHandler:',
    '- downloadTaskWithRequest:',
    '- uploadTaskWithRequest:fromData:',
  ];

  selectors.forEach((sel) => {
    const method = NSURLSession[sel];
    if (!method) return;

    Interceptor.attach(method.implementation, {
      onEnter(args) {
        try {
          if (args[2].isNull()) return;
          const argObj = new ObjC.Object(args[2]);
          let urlStr = '<unknown>';
          if (argObj.isKindOfClass_(ObjC.classes.NSURLRequest)) {
            urlStr = argObj.URL() ? argObj.URL().absoluteString().toString() : '<nil>';
          } else if (argObj.isKindOfClass_(ObjC.classes.NSURL)) {
            urlStr = argObj.absoluteString().toString();
          }

          if (urlStr.startsWith('http://')) {
            console.log(`[MASVS-NETWORK] ⚠️ PLAINTEXT HTTP REQUEST via ${sel}: ${urlStr}`);
          } else if (urlStr.startsWith('https://')) {
            console.log(`[MASVS-NETWORK] HTTPS request: ${urlStr}`);
          }
        } catch (_) {}
      },
    });
  });
  console.log('[+] Attached read-only network compliance monitors to NSURLSession.');
}

function monitorTLSChallenges() {
  const resolver = new ApiResolver('objc');
  const matches = resolver.enumerateMatches('-[* URLSession:*didReceiveChallenge:completionHandler:]');
  matches.forEach((m) => {
    Interceptor.attach(m.address, {
      onEnter(args) {
        try {
          const challenge = new ObjC.Object(args[3]);
          const space = challenge.protectionSpace();
          const host = space.host().toString();
          const authMethod = space.authenticationMethod().toString();
          console.log(
            `[MASVS-NETWORK] TLS Challenge handler invoked (${m.name}) | host=${host} | method=${authMethod}`
          );
        } catch (_) {}
      },
    });
  });
  console.log(`[+] Monitoring ${matches.length} custom URLSession TLS challenge handler(s).`);
}

if (ObjC.available) {
  monitorURLSessionRequests();
  monitorTLSChallenges();
} else {
  console.log('[!] Objective-C runtime is not available.');
}
