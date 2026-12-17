"""Configure the Flutter iOS Xcode project for static Rust linkage and iOS 15+."""

from __future__ import annotations

import argparse
import hashlib
import re
from pathlib import Path

BUNDLE_ID = "io.github.georgexie2333.usque"
DEPLOYMENT_TARGET = "15.0"
PBX_OTHER_LDFLAGS = """\t\t\t\tOTHER_LDFLAGS = (
\t\t\t\t\t"$(inherited)",
\t\t\t\t\t"-force_load",
\t\t\t\t\t"$(PROJECT_DIR)/Flutter/libusque_ios.a",
\t\t\t\t\t"-lc++",
\t\t\t\t\t"-lz",
\t\t\t\t\t"-lresolv",
\t\t\t\t\t"-framework",
\t\t\t\t\t"CoreFoundation",
\t\t\t\t\t"-framework",
\t\t\t\t\t"NetworkExtension",
\t\t\t\t\t"-framework",
\t\t\t\t\t"Network",
\t\t\t\t\t"-framework",
\t\t\t\t\t"AuthenticationServices",
\t\t\t\t\t"-framework",
\t\t\t\t\t"Security",
\t\t\t\t\t"-framework",
\t\t\t\t\t"WebKit",
\t\t\t\t);"""


def _pbx_id(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24].upper()


def patch_xcconfig(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    lines = [
        line
        for line in text.splitlines()
        if not line.startswith("IPHONEOS_DEPLOYMENT_TARGET")
    ]
    lines.append(f"IPHONEOS_DEPLOYMENT_TARGET = {DEPLOYMENT_TARGET}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def patch_podfile(path: Path) -> None:
    if not path.is_file():
        return
    text = path.read_text(encoding="utf-8")
    updated = re.sub(
        r"^#\s*platform\s+:ios,\s*'[^']+'",
        f"platform :ios, '{DEPLOYMENT_TARGET}'",
        text,
        flags=re.MULTILINE,
    )
    updated = re.sub(
        r"^platform\s+:ios,\s*'[^']+'",
        f"platform :ios, '{DEPLOYMENT_TARGET}'",
        updated,
        flags=re.MULTILINE,
    )
    path.write_text(updated, encoding="utf-8", newline="\n")


def patch_pbxproj(pbxproj: Path, extra_swift_files: list[str]) -> None:
    text = pbxproj.read_text(encoding="utf-8")
    text = re.sub(
        r"IPHONEOS_DEPLOYMENT_TARGET = [0-9.]+;",
        f"IPHONEOS_DEPLOYMENT_TARGET = {DEPLOYMENT_TARGET};",
        text,
    )
    text = re.sub(
        r"PRODUCT_BUNDLE_IDENTIFIER = (?!.*RunnerTests)[^;]+;",
        f"PRODUCT_BUNDLE_IDENTIFIER = {BUNDLE_ID};",
        text,
    )
    if "libusque_ios.a" not in text:
        text = text.replace(
            "\t\t\t\tASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;",
            "\t\t\t\tASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;\n"
            + PBX_OTHER_LDFLAGS,
        )

    for filename in extra_swift_files:
        if f"/* {filename} */" in text:
            continue
        file_ref = _pbx_id(f"fileref:{filename}")
        build_ref = _pbx_id(f"buildfile:{filename}")
        build_entry = (
            f"\t\t{build_ref} /* {filename} in Sources */ = "
            f"{{isa = PBXBuildFile; fileRef = {file_ref} /* {filename} */; }};\n"
        )
        file_entry = (
            f"\t\t{file_ref} /* {filename} */ = "
            "{isa = PBXFileReference; fileEncoding = 4; "
            "lastKnownFileType = sourcecode.swift; "
            f"path = {filename}; sourceTree = \"<group>\"; }};\n"
        )
        text = text.replace(
            "/* End PBXBuildFile section */",
            build_entry + "/* End PBXBuildFile section */",
            1,
        )
        text = text.replace(
            "/* End PBXFileReference section */",
            file_entry + "/* End PBXFileReference section */",
            1,
        )
        text = re.sub(
            r"(/\* AppDelegate\.swift \*/,)",
            rf"\1\n\t\t\t\t{file_ref} /* {filename} */,",
            text,
            count=1,
        )
        text = re.sub(
            r"(/\* AppDelegate\.swift in Sources \*/,)",
            rf"\1\n\t\t\t\t{build_ref} /* {filename} in Sources */,",
            text,
            count=1,
        )

    pbxproj.write_text(text, encoding="utf-8", newline="\n")


def prepare_ios_project(ios_dir: Path) -> None:
    for config_name in ("Debug.xcconfig", "Release.xcconfig"):
        config_path = ios_dir / "Flutter" / config_name
        if config_path.is_file():
            patch_xcconfig(config_path)
    patch_podfile(ios_dir / "Podfile")
    pbxproj = ios_dir / "Runner.xcodeproj" / "project.pbxproj"
    if pbxproj.is_file():
        runner_dir = ios_dir / "Runner"
        extra_swift = sorted(
            path.name
            for path in runner_dir.glob("*.swift")
            if path.name not in {"AppDelegate.swift", "GeneratedPluginRegistrant.swift"}
        )
        patch_pbxproj(pbxproj, extra_swift)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--ios-dir",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "apps" / "usque_gui" / "ios",
    )
    args = parser.parse_args()
    prepare_ios_project(args.ios_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
