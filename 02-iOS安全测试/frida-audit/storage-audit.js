/**
 * MASVS-STORAGE Runtime Compliance Auditor (Read-Only Observability)
 *
 * Monitors NSUserDefaults writes and Security.framework Keychain mutations
 * (SecItemAdd / SecItemUpdate) to detect potential plaintext credential storage
 * or overly permissive kSecAttrAccessible attributes during authorized QA.
 */
'use strict';

const SENSITIVE_KEY_PATTERN = /(pass(word|wd)?|token|secret|apikey|api_key|auth|session|cookie|private|pin|card|idcard|phone)/i;

function monitorUserDefaults() {
  const NSUserDefaults = ObjC.classes.NSUserDefaults;
  if (!NSUserDefaults) return;

  const setObjMethod = NSUserDefaults['- setObject:forKey:'];
  if (!setObjMethod) return;

  Interceptor.attach(setObjMethod.implementation, {
    onEnter(args) {
      try {
        const key = new ObjC.Object(args[3]).toString();
        const valObj = args[2].isNull() ? 'nil' : new ObjC.Object(args[2]).$className;
        if (SENSITIVE_KEY_PATTERN.test(key)) {
          console.log(
            `[MASVS-STORAGE] ⚠️ Suspicious NSUserDefaults write | key="${key}" | valueType=${valObj}`
          );
        }
      } catch (_) {
        // Ignore non-ObjC edge cases
      }
    },
  });
  console.log('[+] Attached read-only monitor to -[NSUserDefaults setObject:forKey:].');
}

function monitorKeychainAttributes(funcName) {
  const addr = Module.findExportByName('Security', funcName);
  if (!addr) return;

  Interceptor.attach(addr, {
    onEnter(args) {
      try {
        if (args[0].isNull()) return;
        const query = new ObjC.Object(args[0]);
        if (!query.isKindOfClass_(ObjC.classes.NSDictionary)) return;

        const accessible = query.objectForKey_('pdmn'); // kSecAttrAccessible
        const service = query.objectForKey_('svce');    // kSecAttrService
        const account = query.objectForKey_('acct');    // kSecAttrAccount

        const accStr = accessible ? accessible.toString() : '<default>';
        const svcStr = service ? service.toString() : '<none>';
        const acctStr = account ? account.toString() : '<none>';

        console.log(
          `[MASVS-STORAGE] ${funcName} | service="${svcStr}" | account="${acctStr}" | accessible=${accStr}`
        );

        // dk = kSecAttrAccessibleAlways, dku = kSecAttrAccessibleAlwaysThisDeviceOnly
        if (accStr === 'dk' || accStr === 'dku') {
          console.log(
            '  [⚠️ COMPLIANCE WARNING] Keychain item uses kSecAttrAccessibleAlways*, accessible even when device is locked!'
          );
        }
      } catch (_) {
        // Ignore parse failures
      }
    },
  });
  console.log(`[+] Attached read-only monitor to ${funcName}.`);
}

if (ObjC.available) {
  monitorUserDefaults();
  monitorKeychainAttributes('SecItemAdd');
  monitorKeychainAttributes('SecItemUpdate');
} else {
  console.log('[!] Objective-C runtime is not available.');
}
