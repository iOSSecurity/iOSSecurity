/**
 * MASVS-AUTH Biometrics & LocalAuthentication Auditor (Read-Only Observability)
 *
 * Monitors LAContext policy evaluation calls (Touch ID / Face ID / Passcode)
 * to help AppSec/QA teams confirm policy strictness and verify that sensitive
 * authentication flows are bound to Keychain SecAccessControl rather than
 * relying solely on a boolean callback.
 */
'use strict';

const LA_POLICIES = {
  1: 'deviceOwnerAuthenticationWithBiometrics (Biometrics Only)',
  2: 'deviceOwnerAuthentication (Biometrics + Passcode Fallback)',
  3: 'deviceOwnerAuthenticationWithWatch',
  4: 'deviceOwnerAuthenticationWithBiometricsOrWatch',
};

function monitorLAContext() {
  const LAContext = ObjC.classes.LAContext;
  if (!LAContext) {
    console.log('[!] LocalAuthentication (LAContext) not loaded.');
    return;
  }

  const evalPolicy = LAContext['- evaluatePolicy:localizedReason:reply:'];
  if (evalPolicy) {
    Interceptor.attach(evalPolicy.implementation, {
      onEnter(args) {
        try {
          const policyId = args[2].toInt32();
          const policyName = LA_POLICIES[policyId] || `Unknown(${policyId})`;
          const reason = args[3].isNull() ? '<nil>' : new ObjC.Object(args[3]).toString();
          console.log(
            `[MASVS-AUTH] LAContext evaluatePolicy | policy="${policyName}" | reason="${reason}"`
          );
          console.log(
            '  [ℹ️ COMPLIANCE CHECK] Verify that authentication unlocks a SecAccessControl-protected Keychain item rather than gating solely on the boolean callback.'
          );
        } catch (_) {}
      },
    });
    console.log('[+] Attached read-only monitor to -[LAContext evaluatePolicy:localizedReason:reply:].');
  }

  const canEval = LAContext['- canEvaluatePolicy:error:'];
  if (canEval) {
    Interceptor.attach(canEval.implementation, {
      onEnter(args) {
        const policyId = args[2].toInt32();
        const policyName = LA_POLICIES[policyId] || `Unknown(${policyId})`;
        console.log(`[MASVS-AUTH] LAContext canEvaluatePolicy | policy="${policyName}"`);
      },
    });
  }
}

if (ObjC.available) {
  monitorLAContext();
} else {
  console.log('[!] Objective-C runtime is not available.');
}
