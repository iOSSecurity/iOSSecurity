/**
 * MASVS-CRYPTO Runtime Compliance Auditor (Read-Only Observability)
 *
 * Monitors CommonCrypto calls (CCCrypt, CC_MD5, CC_SHA1) to help AppSec/QA
 * teams identify deprecated cryptographic algorithms or insecure modes (ECB)
 * during authorized security testing.
 */
'use strict';

const ALGORITHMS = {
  0: 'AES',
  1: 'DES (DEPRECATED)',
  2: '3DES (DEPRECATED)',
  3: 'CAST',
  4: 'RC4 (DEPRECATED)',
  5: 'RC2 (DEPRECATED)',
  6: 'Blowfish',
};

const OPERATIONS = {
  0: 'Encrypt',
  1: 'Decrypt',
};

function logBacktrace(context) {
  const trace = Thread.backtrace(context, Backtracer.ACCURATE)
    .slice(0, 6)
    .map(DebugSymbol.fromAddress)
    .join('\n    ');
  console.log('  [CallStack]\n    ' + trace);
}

function hookCCCrypt() {
  const addr = Module.findExportByName('libcommonCrypto.dylib', 'CCCrypt');
  if (!addr) {
    console.log('[!] CCCrypt export not found.');
    return;
  }

  Interceptor.attach(addr, {
    onEnter(args) {
      const op = args[0].toInt32();
      const alg = args[1].toInt32();
      const options = args[2].toInt32();
      const keyLen = args[4].toInt32();
      const ivPtr = args[5];
      const dataInLen = args[7].toInt32();

      const algName = ALGORITHMS[alg] || `Unknown(${alg})`;
      const opName = OPERATIONS[op] || `Op(${op})`;
      const isECB = (options & 0x0002) !== 0; // kCCOptionECBMode = 2
      const isPKCS7 = (options & 0x0001) !== 0;
      const hasIV = !ivPtr.isNull();

      console.log(
        `[MASVS-CRYPTO] CCCrypt | op=${opName} | alg=${algName} | keyLen=${keyLen}B | ` +
        `dataLen=${dataInLen}B | mode=${isECB ? 'ECB' : 'CBC/Other'} | pkcs7=${isPKCS7} | iv=${hasIV ? 'present' : 'NULL'}`
      );

      if (isECB || alg === 1 || alg === 2 || alg === 4 || alg === 5) {
        console.log('  [⚠️ COMPLIANCE WARNING] Weak cipher or insecure ECB mode detected!');
        logBacktrace(this.context);
      }
    },
  });
  console.log('[+] Attached read-only compliance monitor to CCCrypt.');
}

function hookWeakHash(symbolName) {
  const addr = Module.findExportByName('libcommonCrypto.dylib', symbolName);
  if (!addr) return;

  Interceptor.attach(addr, {
    onEnter(args) {
      const len = args[1].toInt32();
      console.log(`[MASVS-CRYPTO] ⚠️ Deprecated hash call: ${symbolName} (inputLen=${len}B)`);
    },
  });
  console.log(`[+] Attached read-only compliance monitor to ${symbolName}.`);
}

if (ObjC.available) {
  hookCCCrypt();
  hookWeakHash('CC_MD5');
  hookWeakHash('CC_SHA1');
} else {
  console.log('[!] Objective-C runtime is not available.');
}
