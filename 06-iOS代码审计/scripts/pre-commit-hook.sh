#!/usr/bin/env bash
# ============================================================================
# iOS Security Pre-Commit Git Hook (Zero-Dependency Local SAST Gate)
#
# Install into any iOS Git repository:
#   cp 06-iOS代码审计/scripts/pre-commit-hook.sh /path/to/ios-app/.git/hooks/pre-commit
#   chmod +x /path/to/ios-app/.git/hooks/pre-commit
#   export IOS_SAST_SCRIPT="/path/to/iOSSecurity/06-iOS代码审计/scripts/ios_sast_scan.py"
#
# Scans only staged Swift / Objective-C / C / Plist / Entitlements files
# before commit and blocks commits introducing ERROR-level security defects.
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SAST_SCRIPT="${IOS_SAST_SCRIPT:-${SCRIPT_DIR}/ios_sast_scan.py}"

if [[ ! -f "${SAST_SCRIPT}" ]]; then
  echo "[iOS-SAST Hook] Warning: ios_sast_scan.py not found at ${SAST_SCRIPT}. Set IOS_SAST_SCRIPT env var."
  exit 0
fi

STAGED_FILES=()
while IFS= read -r file; do
  [[ -n "${file}" ]] && STAGED_FILES+=("${file}")
done < <(git diff --cached --name-only --diff-filter=ACM | grep -E '\.(swift|m|mm|h|c|cpp|plist|entitlements)$' || true)

if [[ ${#STAGED_FILES[@]} -eq 0 ]]; then
  exit 0
fi

echo "[iOS-SAST Hook] Scanning ${#STAGED_FILES[@]} staged iOS source/config file(s)..."
FAILED=0
for f in "${STAGED_FILES[@]}"; do
  if [[ -f "${f}" ]]; then
    if ! python3 "${SAST_SCRIPT}" "${f}" --fail-on-error; then
      FAILED=1
    fi
  fi
done

if [[ ${FAILED} -ne 0 ]]; then
  echo ""
  echo "[BLOCKED] High-severity iOS security issue(s) detected in staged changes."
  echo "          Fix the reported issues above, or annotate verified false positives with '// ios-sast-ignore: <rule_id>'."
  exit 1
fi

echo "[iOS-SAST Hook] Passed!"
