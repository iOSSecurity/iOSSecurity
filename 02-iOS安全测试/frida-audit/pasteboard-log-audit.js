/**
 * MASVS-STORAGE Privacy & Log Hygiene Auditor (Read-Only Observability)
 *
 * Monitors UIPasteboard reads/writes (checking for silent clipboard snooping or
 * sensitive clipboard leaks) and NSLog output to catch accidental credential
 * logging in Release builds during authorized compliance testing.
 */
'use strict';

const SENSITIVE_PATTERN = /(pass(word|wd)?|token|bearer|authorization|secret|cookie|session|idcard|cvv|private\s*key)/i;

function monitorPasteboard() {
  const UIPasteboard = ObjC.classes.UIPasteboard;
  if (!UIPasteboard) return;

  const getString = UIPasteboard['- string'];
  if (getString) {
    Interceptor.attach(getString.implementation, {
      onEnter() {
        console.log('[MASVS-STORAGE] ℹ️ App read UIPasteboard.string (verify user-initiated consent & privacy compliance)');
      },
    });
  }

  const setString = UIPasteboard['- setString:'];
  if (setString) {
    Interceptor.attach(setString.implementation, {
      onEnter(args) {
        try {
          const text = args[2].isNull() ? '' : new ObjC.Object(args[2]).toString();
          const flagged = SENSITIVE_PATTERN.test(text) ? ' ⚠️ [POTENTIAL SENSITIVE DATA]' : '';
          console.log(
            `[MASVS-STORAGE] App wrote UIPasteboard.setString: (len=${text.length})${flagged}`
          );
        } catch (_) {}
      },
    });
  }

  const setItems = UIPasteboard['- setItems:options:'];
  if (setItems) {
    Interceptor.attach(setItems.implementation, {
      onEnter(args) {
        try {
          const opts = args[3].isNull() ? '<none>' : new ObjC.Object(args[3]).toString();
          console.log(`[MASVS-STORAGE] App wrote UIPasteboard.setItems:options: ${opts}`);
        } catch (_) {}
      },
    });
  }
  console.log('[+] Attached read-only compliance monitors to UIPasteboard.');
}

function monitorNSLog() {
  const addr = Module.findExportByName('Foundation', 'NSLog');
  if (!addr) return;

  Interceptor.attach(addr, {
    onEnter(args) {
      try {
        if (args[0].isNull()) return;
        const fmt = new ObjC.Object(args[0]).toString();
        if (SENSITIVE_PATTERN.test(fmt)) {
          console.log(`[MASVS-STORAGE] ⚠️ Sensitive keyword in NSLog format: "${fmt}"`);
        }
      } catch (_) {}
    },
  });
  console.log('[+] Attached read-only log hygiene monitor to NSLog.');
}

if (ObjC.available) {
  monitorPasteboard();
  monitorNSLog();
} else {
  console.log('[!] Objective-C runtime is not available.');
}
