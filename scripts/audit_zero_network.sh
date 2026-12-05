#!/bin/zsh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
TARGET="${1:---manifests-only}"

NETWORK_CALLS='socket|socketpair|connect|connectx|bind|listen|accept|accept4|send|sendto|sendmsg|recv|recvfrom|recvmsg|getaddrinfo|gethostbyname|gethostbyname2|res_query|res_9_query'
NETWORK_APIS='NSURLConnection|NWConnection|NWListener|NWPathMonitor|CFSocket|CFHost|CFStreamCreatePairWithSocket|SCNetworkReachability|WKWebView|SFSafariViewController|DNSService(Browse|Resolve|Register)|NetServiceBrowser'
PRIVATE_SPIS='_ptrace|__dyld_get_shared_cache_range'

audit_manifests() {
  echo "==> [Audit 1/3] Validating manifests/Info.plist & manifests/PrivacyInfo.xcprivacy..."
  python3 - "$REPO_DIR/manifests/Info.plist" "$REPO_DIR/manifests/PrivacyInfo.xcprivacy" <<'PY'
import plistlib
import sys

info = plistlib.load(open(sys.argv[1], "rb"))
pm = plistlib.load(open(sys.argv[2], "rb"))

for forbidden in ("UIBackgroundModes", "NSLocalNetworkUsageDescription", "NSBonjourServices", "NSCameraUsageDescription", "NSPhotoLibraryUsageDescription", "CFBundleURLTypes"):
    if forbidden in info:
        sys.exit(f"❌ Info.plist contains forbidden key: {forbidden}")

for flag in ("UIFileSharingEnabled", "LSSupportsOpeningDocumentsInPlace", "ITSAppUsesNonExemptEncryption"):
    if info.get(flag) is not False:
        sys.exit(f"❌ Info.plist must set {flag} = false")

ats = info.get("NSAppTransportSecurity", {})
for key in ("NSAllowsArbitraryLoads", "NSAllowsArbitraryLoadsInWebContent", "NSAllowsLocalNetworking"):
    if ats.get(key) is not False:
        sys.exit(f"❌ Info.plist NSAppTransportSecurity.{key} must be false")

if pm.get("NSPrivacyTracking") is not False:
    sys.exit("❌ PrivacyInfo.xcprivacy must declare NSPrivacyTracking = false")
if pm.get("NSPrivacyTrackingDomains") != []:
    sys.exit("❌ PrivacyInfo.xcprivacy must declare empty NSPrivacyTrackingDomains")
if pm.get("NSPrivacyCollectedDataTypes") != []:
    sys.exit("❌ PrivacyInfo.xcprivacy must declare empty NSPrivacyCollectedDataTypes")

reasons = {
    entry["NSPrivacyAccessedAPIType"]: set(entry.get("NSPrivacyAccessedAPITypeReasons", []))
    for entry in pm.get("NSPrivacyAccessedAPITypes", [])
}
expected = {
    "NSPrivacyAccessedAPICategorySystemBootTime": {"35F9.1"},
    "NSPrivacyAccessedAPICategoryFileTimestamp": {"C617.1", "3B52.1"},
    "NSPrivacyAccessedAPICategoryUserDefaults": {"CA92.1"},
}
if reasons != expected:
    sys.exit(f"❌ PrivacyInfo.xcprivacy Required Reason API mismatch: got {reasons}, expected {expected}")
PY
  echo "    ✓ Manifests verified (0 network/camera/photo permissions, NSPrivacyTracking=false, CollectedDataTypes=[])."
}

audit_manifests

if [[ "$TARGET" == "--manifests-only" ]]; then
  echo "✅ Manifest zero-network & privacy audit passed."
  exit 0
fi

if [[ ! -e "$TARGET" ]]; then
  echo "❌ Target IPA or .app bundle not found: $TARGET" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [[ "$TARGET" == *.ipa ]]; then
  /usr/bin/unzip -q "$TARGET" -d "$TMP_DIR/unzipped"
  APP_BUNDLE="$(find "$TMP_DIR/unzipped/Payload" -maxdepth 1 -name '*.app' | head -n 1)"
else
  APP_BUNDLE="$TARGET"
fi

if [[ -z "${APP_BUNDLE:-}" || ! -d "$APP_BUNDLE" ]]; then
  echo "❌ No .app bundle found inside $TARGET" >&2
  exit 1
fi

EXEC_NAME="$(python3 -c 'import plistlib, sys; print(plistlib.load(open(sys.argv[1], "rb"))["CFBundleExecutable"])' "$APP_BUNDLE/Info.plist")"
MAIN_BIN="$APP_BUNDLE/$EXEC_NAME"

echo "==> [Audit 2/3] Checking codesign entitlements..."
if /usr/bin/codesign -d --entitlements - --xml "$APP_BUNDLE" > "$TMP_DIR/ent.plist" 2>/dev/null && [[ -s "$TMP_DIR/ent.plist" ]]; then
  python3 - "$TMP_DIR/ent.plist" <<'PY'
import plistlib, sys
raw = open(sys.argv[1], "rb").read()
idx = raw.find(b"<?xml")
if idx >= 0:
    ent = plistlib.loads(raw[idx:])
    for key in ent:
        if any(m in key.lower() for m in ("aps-environment", "icloud", "ubiquity", "networking", "multipath", "associated-domains")):
            sys.exit(f"❌ Forbidden entitlement detected: {key}")
    if ent.get("get-task-allow") is True:
        sys.exit("❌ Signed release IPA must have get-task-allow = false")
PY
  echo "    ✓ Entitlements verified (0 cloud/push/network keys, get-task-allow=false)."
fi

echo "==> [Audit 3/3] Checking Mach-O linked libraries & undefined symbols..."
/usr/bin/otool -L "$MAIN_BIN" > "$TMP_DIR/libs"
/usr/bin/nm -u "$MAIN_BIN" > "$TMP_DIR/syms"

if /usr/bin/grep -E '((Network|CFNetwork|WebKit|SafariServices|NetworkExtension|SystemConfiguration|AdSupport|AppTrackingTransparency|MultipeerConnectivity|LinkPresentation)\.framework|lib(network|resolv|dns_sd)[.])' "$TMP_DIR/libs"; then
  echo "❌ Forbidden network or tracking framework linked!" >&2
  exit 1
fi

if /usr/bin/grep -E "(^|[[:space:]])_(${NETWORK_CALLS})([\$].*)?$|[[:space:]]_(nw_|DNSService)|${NETWORK_APIS}" "$TMP_DIR/syms"; then
  echo "❌ Forbidden network/socket symbol imported!" >&2
  exit 1
fi

if /usr/bin/grep -E "(^|[[:space:]])(${PRIVATE_SPIS})([\$].*)?$" "$TMP_DIR/syms"; then
  echo "❌ Non-public SPI symbol imported!" >&2
  exit 1
fi

echo "✅ Zero-network, zero-SPI & sandbox isolation audit passed for: $TARGET"
