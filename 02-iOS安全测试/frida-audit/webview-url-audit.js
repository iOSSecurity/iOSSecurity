/**
 * MASVS-PLATFORM Runtime Compliance Auditor (Read-Only Observability)
 *
 * Monitors WKWebView request loads, evaluateJavaScript calls, and application
 * openURL invocations to verify HTTPS enforcement, domain allowlists, and
 * JSBridge surface hygiene during authorized security testing.
 */
'use strict';

function monitorWKWebView() {
  const WKWebView = ObjC.classes.WKWebView;
  if (!WKWebView) {
    console.log('[!] WKWebView class not loaded yet.');
    return;
  }

  const loadReq = WKWebView['- loadRequest:'];
  if (loadReq) {
    Interceptor.attach(loadReq.implementation, {
      onEnter(args) {
        try {
          const req = new ObjC.Object(args[2]);
          const url = req.URL() ? req.URL().absoluteString().toString() : '<nil>';
          const flag = url.startsWith('http://') ? ' ⚠️ [PLAINTEXT HTTP]' : '';
          console.log(`[MASVS-PLATFORM] WKWebView loadRequest: ${url}${flag}`);
        } catch (_) {}
      },
    });
    console.log('[+] Attached read-only monitor to -[WKWebView loadRequest:].');
  }

  const evalJS = WKWebView['- evaluateJavaScript:completionHandler:'];
  if (evalJS) {
    Interceptor.attach(evalJS.implementation, {
      onEnter(args) {
        try {
          const js = new ObjC.Object(args[2]).toString();
          const preview = js.length > 160 ? js.slice(0, 160) + '...' : js;
          console.log(`[MASVS-PLATFORM] WKWebView evaluateJavaScript: ${preview}`);
        } catch (_) {}
      },
    });
    console.log('[+] Attached read-only monitor to -[WKWebView evaluateJavaScript:completionHandler:].');
  }
}

function monitorOpenURL() {
  const UIApplication = ObjC.classes.UIApplication;
  if (!UIApplication) return;

  const openURL = UIApplication['- openURL:options:completionHandler:'];
  if (openURL) {
    Interceptor.attach(openURL.implementation, {
      onEnter(args) {
        try {
          const url = new ObjC.Object(args[2]).absoluteString().toString();
          console.log(`[MASVS-PLATFORM] UIApplication openURL: ${url}`);
        } catch (_) {}
      },
    });
    console.log('[+] Attached read-only monitor to -[UIApplication openURL:options:completionHandler:].');
  }
}

if (ObjC.available) {
  monitorWKWebView();
  monitorOpenURL();
} else {
  console.log('[!] Objective-C runtime is not available.');
}
