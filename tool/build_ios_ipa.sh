#!/usr/bin/env bash
# Build unsigned/ad-hoc-entitled iOS Release IPA packages for sideloading (FlareStore / Feather / AltStore).
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo_root"

test "$(uname -s)" = Darwin
output_dir="${1:-$repo_root/dist/ios}"
mkdir -p "$output_dir"
output_dir=$(cd "$output_dir" && pwd)

flutter_version="${FLUTTER_VERSION:-3.44.7}"
flutter_commit="${FLUTTER_COMMIT:-84fc5cbb223bc12f83d65b647ff8a56caf779ffd}"
work_temp="${RUNNER_TEMP:-/tmp/usque-ios-build}"
mkdir -p "$work_temp"

echo "==> Installing pinned Rust toolchain from rust-toolchain.toml"
rust_channel=$(python3 -c 'import tomllib; print(tomllib.load(open("rust-toolchain.toml","rb"))["toolchain"]["channel"])')
export RUSTUP_TOOLCHAIN="$rust_channel"
rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal --component clippy,rustfmt
rustup target add aarch64-apple-ios

echo "==> Running host unit tests and Clippy on usque-ios"
cargo test --locked -p usque-ios
cargo clippy --locked -p usque-ios --all-targets -- -D warnings

echo "==> Cross-compiling libusque_ios.a (aarch64-apple-ios, iOS 15.0+)"
export IPHONEOS_DEPLOYMENT_TARGET=15.0
cargo clippy --locked -p usque-ios --target aarch64-apple-ios -- -D warnings
cargo build --locked --release -p usque-ios --target aarch64-apple-ios

rust_staticlib="$repo_root/target/aarch64-apple-ios/release/libusque_ios.a"
test -s "$rust_staticlib"
test "$(lipo -archs "$rust_staticlib")" = "arm64"

echo "==> Preparing pinned Flutter SDK ($flutter_version @ $flutter_commit)"
flutter_sdk="$work_temp/flutter"
if [[ ! -x "$flutter_sdk/bin/flutter" ]]; then
  rm -rf "$flutter_sdk"
  git init -q "$flutter_sdk"
  git -C "$flutter_sdk" fetch --depth 1 https://github.com/flutter/flutter.git \
    "refs/tags/$flutter_version:refs/tags/$flutter_version"
  git -C "$flutter_sdk" checkout -q --detach "refs/tags/$flutter_version"
fi
test "$(git -C "$flutter_sdk" rev-parse HEAD)" = "$flutter_commit"
export PATH="$flutter_sdk/bin:$PATH"

flutter --suppress-analytics precache --ios
flutter --version --machine | jq -e \
  --arg version "$flutter_version" \
  --arg revision "$flutter_commit" \
  '.frameworkVersion == $version and .frameworkRevision == $revision'

echo "==> Resolving locked Flutter dependencies and analyzing Dart sources"
(
  cd apps/usque_gui
  flutter --suppress-analytics pub get --enforce-lockfile
  flutter --suppress-analytics analyze --no-pub
)

echo "==> Ensuring Flutter iOS Xcode project scaffolding"
if [[ ! -f "apps/usque_gui/ios/Runner.xcodeproj/project.pbxproj" ]]; then
  backup_dir="$work_temp/ios-overlay-backup"
  rm -rf "$backup_dir"
  mkdir -p "$backup_dir"
  cp -R apps/usque_gui/ios/. "$backup_dir/"
  (
    cd apps/usque_gui
    flutter --suppress-analytics create --platforms=ios --org io.github.georgexie2333 --no-pub .
    rm -rf usque.iml .idea test/widget_test.dart
  )
  cp -R "$backup_dir/." apps/usque_gui/ios/
fi

mkdir -p apps/usque_gui/ios/Flutter
cp "$rust_staticlib" apps/usque_gui/ios/Flutter/libusque_ios.a
python3 tool/prepare_ios_xcodeproj.py --ios-dir apps/usque_gui/ios

echo "==> Building Flutter iOS Release Runner.app (--no-codesign)"
(
  cd apps/usque_gui
  flutter --suppress-analytics build ios --release --no-codesign --no-pub
)

runner_app="$repo_root/apps/usque_gui/build/ios/iphoneos/Runner.app"
test -d "$runner_app"
test -f "$runner_app/Runner"
test "$(lipo -archs "$runner_app/Runner")" = "arm64"

echo "==> Compiling PacketTunnel.appex (NEPacketTunnelProvider, arm64-apple-ios15.0)"
iphoneos_sdk=$(xcrun --sdk iphoneos --show-sdk-path)
module_cache="$work_temp/clang-module-cache"
appex_stage="$work_temp/PacketTunnel.appex"
rm -rf "$appex_stage"
mkdir -p "$module_cache" "$appex_stage"

xcrun swiftc \
  -swift-version 5 \
  -O \
  -sdk "$iphoneos_sdk" \
  -target arm64-apple-ios15.0 \
  -module-cache-path "$module_cache" \
  -application-extension \
  -parse-as-library \
  -module-name PacketTunnel \
  -import-objc-header "$repo_root/crates/usque-ios/include/usque_ios.h" \
  "$repo_root/apps/usque_gui/ios/PacketTunnel/PacketTunnelProvider.swift" \
  "$rust_staticlib" \
  -framework CoreFoundation \
  -framework Foundation \
  -framework Network \
  -framework NetworkExtension \
  -framework Security \
  -lc++ -lz -lresolv \
  -Xlinker -rpath -Xlinker /usr/lib/swift \
  -Xlinker -rpath -Xlinker @executable_path/Frameworks \
  -Xlinker -rpath -Xlinker @executable_path/../../Frameworks \
  -Xlinker -e -Xlinker _NSExtensionMain \
  -Xlinker -dead_strip \
  -o "$appex_stage/PacketTunnel"

xcrun strip -x "$appex_stage/PacketTunnel"
chmod 0755 "$appex_stage/PacketTunnel"
test "$(lipo -archs "$appex_stage/PacketTunnel")" = "arm64"

python3 - "$runner_app/Info.plist" "$appex_stage/Info.plist" <<'PY'
import plistlib
import sys

runner_plist_path, appex_plist_path = sys.argv[1], sys.argv[2]
with open(runner_plist_path, "rb") as handle:
    runner = plistlib.load(handle)

bundle_id = runner.get("CFBundleIdentifier", "io.github.georgexie2333.usque")
short_ver = runner.get("CFBundleShortVersionString", "0.4.0")
build_ver = runner.get("CFBundleVersion", "33")

appex_info = {
    "CFBundleDevelopmentRegion": "en",
    "CFBundleDisplayName": "UsquePacketTunnel",
    "CFBundleExecutable": "PacketTunnel",
    "CFBundleIdentifier": f"{bundle_id}.PacketTunnel",
    "CFBundleInfoDictionaryVersion": "6.0",
    "CFBundleName": "PacketTunnel",
    "CFBundlePackageType": "XPC!",
    "CFBundleShortVersionString": short_ver,
    "CFBundleSupportedPlatforms": ["iPhoneOS"],
    "CFBundleVersion": build_ver,
    "MinimumOSVersion": "15.0",
    "NSExtension": {
        "NSExtensionPointIdentifier": "com.apple.networkextension.packet-tunnel",
        "NSExtensionPrincipalClass": "PacketTunnelProvider",
    },
    "UIDeviceFamily": [1, 2],
}

for key in (
    "BuildMachineOSBuild",
    "DTCompiler",
    "DTPlatformBuild",
    "DTPlatformName",
    "DTPlatformVersion",
    "DTSDKBuild",
    "DTSDKName",
    "DTXcode",
    "DTXcodeBuild",
):
    if key in runner:
        appex_info[key] = runner[key]

with open(appex_plist_path, "wb") as handle:
    plistlib.dump(appex_info, handle)
PY

app_version=$(sed -nE 's/^version: ([^+]+)\+[0-9]+\r?$/\1/p' apps/usque_gui/pubspec.yaml)
test -n "$app_version"

vpn_ipa="$output_dir/usque-v${app_version}-ios-arm64.ipa"
proxy_ipa="$output_dir/usque-v${app_version}-ios-arm64-proxy-only.ipa"
rm -f "$vpn_ipa" "$proxy_ipa" "$output_dir/SHA256SUMS"

echo "==> Packaging full VPN + Proxy IPA ($vpn_ipa)"
stage_vpn="$work_temp/stage-vpn"
rm -rf "$stage_vpn"
mkdir -p "$stage_vpn/Payload"
cp -R "$runner_app" "$stage_vpn/Payload/Runner.app"
mkdir -p "$stage_vpn/Payload/Runner.app/PlugIns"
cp -R "$appex_stage" "$stage_vpn/Payload/Runner.app/PlugIns/PacketTunnel.appex"

if [[ -d "$stage_vpn/Payload/Runner.app/Frameworks" ]]; then
  find "$stage_vpn/Payload/Runner.app/Frameworks" -maxdepth 1 -name "*.framework" -print0 |
    while IFS= read -r -d '' fw; do
      codesign --force --sign - --timestamp=none "$fw"
    done
  find "$stage_vpn/Payload/Runner.app/Frameworks" -maxdepth 1 -name "*.dylib" -print0 |
    while IFS= read -r -d '' dylib; do
      codesign --force --sign - --timestamp=none "$dylib"
    done
fi

codesign --force --sign - --timestamp=none \
  --entitlements "$repo_root/apps/usque_gui/ios/PacketTunnel/PacketTunnel.entitlements" \
  "$stage_vpn/Payload/Runner.app/PlugIns/PacketTunnel.appex"

codesign --force --sign - --timestamp=none \
  --entitlements "$repo_root/apps/usque_gui/ios/Runner/Runner.entitlements" \
  "$stage_vpn/Payload/Runner.app"

codesign --verify --deep --strict "$stage_vpn/Payload/Runner.app"
codesign -d --entitlements - --xml "$stage_vpn/Payload/Runner.app/PlugIns/PacketTunnel.appex" |
  grep -q "packet-tunnel-provider"

(
  cd "$stage_vpn"
  ditto -c -k --sequesterRsrc --keepParent Payload "$vpn_ipa"
)
test -s "$vpn_ipa"

echo "==> Packaging no-extension Proxy-only fallback IPA ($proxy_ipa)"
stage_proxy="$work_temp/stage-proxy"
rm -rf "$stage_proxy"
mkdir -p "$stage_proxy/Payload"
cp -R "$runner_app" "$stage_proxy/Payload/Runner.app"
rm -rf "$stage_proxy/Payload/Runner.app/PlugIns"

if [[ -d "$stage_proxy/Payload/Runner.app/Frameworks" ]]; then
  find "$stage_proxy/Payload/Runner.app/Frameworks" -maxdepth 1 -name "*.framework" -print0 |
    while IFS= read -r -d '' fw; do
      codesign --force --sign - --timestamp=none "$fw"
    done
  find "$stage_proxy/Payload/Runner.app/Frameworks" -maxdepth 1 -name "*.dylib" -print0 |
    while IFS= read -r -d '' dylib; do
      codesign --force --sign - --timestamp=none "$dylib"
    done
fi

codesign --force --sign - --timestamp=none "$stage_proxy/Payload/Runner.app"
codesign --verify --deep --strict "$stage_proxy/Payload/Runner.app"

(
  cd "$stage_proxy"
  ditto -c -k --sequesterRsrc --keepParent Payload "$proxy_ipa"
)
test -s "$proxy_ipa"

(
  cd "$output_dir"
  shasum -a 256 "$(basename "$vpn_ipa")" "$(basename "$proxy_ipa")" > SHA256SUMS
  cat SHA256SUMS
)

echo "IOS_IPA_BUILD_OK=$vpn_ipa"
