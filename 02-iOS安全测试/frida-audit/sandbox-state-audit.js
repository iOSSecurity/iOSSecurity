/**
 * MASVS-STORAGE Sandbox & Cookie Hygiene Snapshot Auditor (Read-Only Observability)
 *
 * Inspects runtime NSHTTPCookieStorage flags (Secure / HTTPOnly) and
 * NSURLCache memory/disk capacity configuration for authorized compliance QA.
 */
'use strict';

function auditCookieStorage() {
  const storage = ObjC.classes.NSHTTPCookieStorage.sharedHTTPCookieStorage();
  if (!storage) return;
  const cookies = storage.cookies();
  const count = cookies ? cookies.count() : 0;
  console.log(`[MASVS-STORAGE] Shared HTTPCookieStorage count: ${count}`);

  for (let i = 0; i < count; i++) {
    const c = cookies.objectAtIndex_(i);
    const name = c.name().toString();
    const domain = c.domain().toString();
    const isSecure = Boolean(c.isSecure());
    const isHttpOnly = Boolean(c.isHTTPOnly());
    const warn = !isSecure || !isHttpOnly ? ' ⚠️ [MISSING SECURE/HTTPONLY]' : '';
    console.log(`  - ${domain} | ${name} | secure=${isSecure} | httpOnly=${isHttpOnly}${warn}`);
  }
}

function auditURLCache() {
  const cache = ObjC.classes.NSURLCache.sharedURLCache();
  if (!cache) return;
  const memCap = cache.memoryCapacity();
  const diskCap = cache.diskCapacity();
  const curDisk = cache.currentDiskUsage();
  const warn = curDisk > 0 ? ' ⚠️ [DISK CACHE IN USE - INSPECT Cache.db]' : '';
  console.log(
    `[MASVS-STORAGE] Shared NSURLCache | memCap=${memCap}B | diskCap=${diskCap}B | curDisk=${curDisk}B${warn}`
  );
}

if (ObjC.available) {
  auditCookieStorage();
  auditURLCache();
} else {
  console.log('[!] Objective-C runtime is not available.');
}
