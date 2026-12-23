/**
 * MASVS-RESILIENCE / SBOM Runtime Inventory Auditor (Read-Only Observability)
 *
 * Enumerates non-system embedded frameworks/dylibs loaded inside the app
 * bundle and lists security-relevant Objective-C class names (e.g. Crypto,
 * Auth, Keychain, WebView, Jailbreak) to support obfuscation verification and
 * runtime attack-surface inventory during authorized QA assessments.
 */
'use strict';

const SECURITY_CLASS_PATTERN = /(Crypto|Cipher|Keychain|Auth|Token|Session|WebView|Bridge|Jailbreak|Security|Pinning|Biometric)/i;

function auditLoadedAppModules() {
  const mainBundlePath = ObjC.classes.NSBundle.mainBundle().bundlePath().toString();
  console.log(`[INVENTORY] Main Bundle: ${mainBundlePath}`);

  const appModules = Process.enumerateModules().filter((m) => m.path.startsWith(mainBundlePath));
  console.log(`[INVENTORY] Loaded in-bundle Mach-O images (${appModules.length}):`);
  appModules.forEach((m) => {
    console.log(`  - ${m.name} @ ${m.base} (size=${m.size}B)`);
  });
}

function auditSecurityRelevantClasses() {
  const mainBundlePath = ObjC.classes.NSBundle.mainBundle().bundlePath().toString();
  const matched = [];
  for (const className in ObjC.classes) {
    if (!Object.prototype.hasOwnProperty.call(ObjC.classes, className)) continue;
    if (!SECURITY_CLASS_PATTERN.test(className)) continue;
    try {
      const cls = ObjC.classes[className];
      const bundle = ObjC.classes.NSBundle.bundleForClass_(cls);
      const bPath = bundle ? bundle.bundlePath().toString() : '';
      if (bPath.startsWith(mainBundlePath)) {
        matched.push(className);
      }
    } catch (_) {}
  }

  matched.sort();
  console.log(`[INVENTORY] App-owned security-relevant ObjC classes (${matched.length}):`);
  matched.slice(0, 60).forEach((name) => console.log(`  - ${name}`));
  if (matched.length > 60) {
    console.log(`  ... (${matched.length - 60} more omitted)`);
  }
}

if (ObjC.available) {
  auditLoadedAppModules();
  auditSecurityRelevantClasses();
} else {
  console.log('[!] Objective-C runtime is not available.');
}
