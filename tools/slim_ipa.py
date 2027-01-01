#!/usr/bin/env python3
"""Copy an IPA while removing only development files and unselected locales.

Executable bytes, load commands, signatures and retained resources are preserved.
The resulting archive needs to be signed by the user's normal signing tool.
Optional --strip-bg-fetch also disables declared background fetch/BG tasks;
audio and all other background modes are preserved.
"""

import argparse
import collections
import copy
import hashlib
import json
from pathlib import Path, PurePosixPath
import plistlib
import zipfile


KEEP_LOCALES = frozenset(("ru", "en", "Base"))
FFMPEG = (
    "ffmpegkit", "libavcodec", "libavdevice", "libavfilter",
    "libavformat", "libavutil", "libswresample", "libswscale",
)
PROTECTED = (
    "YouTube",
    "Frameworks/YouMod.dylib",
    "Frameworks/VolumeBoostYT.dylib",
    "Frameworks/MinimalNav.dylib",
    "Frameworks/YouTubeNativeShare.dylib",
    "Frameworks/UncappedAVPlayer.dylib",
    "Frameworks/YTUHD.dylib",
    "Frameworks/YouGroupSettings.dylib",
    "Frameworks/CydiaSubstrate.framework/CydiaSubstrate",
    "Frameworks/widevine_cdm_secured_ios.framework/widevine_cdm_secured_ios",
    "Frameworks/libswiftCompatibilitySpan.dylib",
) + tuple(f"YouMod.bundle/{name}.framework/{name}" for name in FFMPEG)
WORKFLOW_REQUIRED = (
    "YouTube",
    "Frameworks/YouMod.dylib",
    "Frameworks/UncappedAVPlayer.dylib",
    "Frameworks/YouGroupSettings.dylib",
    "Frameworks/CydiaSubstrate.framework/CydiaSubstrate",
) + tuple(f"YouMod.bundle/{name}.framework/{name}" for name in FFMPEG)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def removal_reason(relative):
    parts = PurePosixPath(relative).parts
    if len(parts) >= 3 and parts[0] == "YouMod.bundle":
        framework = parts[1]
        if framework in {name + ".framework" for name in FFMPEG}:
            if parts[2] == "Headers":
                return "ffmpeg_headers"
            if framework == "ffmpegkit.framework":
                if parts[2] == "Modules":
                    return "ffmpeg_modules"
                if parts[2:] == ("strip-frameworks.sh",):
                    return "ffmpeg_build_script"
    for index, part in enumerate(parts):
        if part.endswith(".lproj") and part[:-6] not in KEEP_LOCALES:
            # Only top-level app locales and locales inside resource bundles.
            if index == 0 or any(p.endswith(".bundle") for p in parts[:index]):
                return "other_locales"
    return None


def file_digest(archive, name):
    digest = hashlib.sha256()
    with archive.open(name) as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build(source, output, expected_sha256=None, profile="a13", required_binaries=(), strip_bg_fetch=False):
    if profile not in ("a13", "workflow"):
        raise ValueError("Unknown preservation profile: " + profile)
    source, output = source.resolve(), output.resolve()
    report_path = output.with_suffix(".audit.json")
    if source == output:
        raise ValueError("The output must be a separate file")
    if output.exists() or report_path.exists():
        raise FileExistsError("Refusing to overwrite an existing IPA or report")
    source_stat = source.stat()
    source_hash = sha256(source)
    if expected_sha256 and source_hash.lower() != expected_sha256.lower():
        raise ValueError("The source IPA does not match the expected SHA-256")
    original_hashes = {}
    removed = []
    totals = collections.defaultdict(lambda: {"files": 0, "bytes": 0, "zip_compressed_bytes": 0})
    with zipfile.ZipFile(source) as original:
        entries = original.infolist()
        if len({entry.filename for entry in entries}) != len(entries):
            raise ValueError("Duplicate ZIP paths are not supported")
        app_roots = {"/".join(PurePosixPath(e.filename).parts[:2])
                     for e in entries if len(PurePosixPath(e.filename).parts) >= 2
                     and PurePosixPath(e.filename).parts[0] == "Payload"
                     and PurePosixPath(e.filename).parts[1].endswith(".app")}
        if len(app_roots) != 1:
            raise ValueError("Expected exactly one Payload/*.app")
        app_root = app_roots.pop()
        prefix = app_root + "/"
        info_path = prefix + "Info.plist"
        info_bytes = original.read(info_path)
        old_info = plistlib.loads(info_bytes)
        new_info = dict(old_info)
        main_locales = {PurePosixPath(e.filename[len(prefix):]).parts[0][:-6]
                        for e in entries if e.filename.startswith(prefix)
                        and PurePosixPath(e.filename[len(prefix):]).parts
                        and PurePosixPath(e.filename[len(prefix):]).parts[0].endswith(".lproj")}
        new_info["CFBundleLocalizations"] = [
            locale for locale in old_info.get("CFBundleLocalizations", [])
            if locale in KEEP_LOCALES and locale in main_locales
        ]
        if not {"ru", "en"}.issubset(new_info["CFBundleLocalizations"]):
            raise ValueError("The app must retain its Russian and English locales")
        if strip_bg_fetch:
            if "UIBackgroundModes" in new_info:
                modes = new_info["UIBackgroundModes"]
                if not isinstance(modes, list) or not all(isinstance(mode, str) for mode in modes):
                    raise ValueError("UIBackgroundModes must be an array of strings")
                # Preserve audio, push and every other declared mode, including order.
                new_info["UIBackgroundModes"] = [mode for mode in modes if mode != "fetch"]
            new_info.pop("BGTaskSchedulerPermittedIdentifiers", None)
        info_format = plistlib.FMT_BINARY if info_bytes.startswith(b"bplist00") else plistlib.FMT_XML
        new_info_bytes = plistlib.dumps(new_info, fmt=info_format, sort_keys=False)
        app_original_bytes = sum(e.file_size for e in entries
                                 if e.filename.startswith(prefix) and not e.is_dir())
        required = PROTECTED if profile == "a13" else WORKFLOW_REQUIRED
        required = tuple(dict.fromkeys((*required, *required_binaries)))
        for relative in required:
            original.getinfo(prefix + relative)
            if removal_reason(relative):
                raise ValueError("A required binary matches a removal rule: " + relative)
        # Optional workflow tweaks vary by dispatch inputs. All retained files,
        # including unlisted injected dylibs and loader binaries, are hashed below.
        protected_paths = tuple(dict.fromkeys((*required, *(relative for relative in PROTECTED
                                     if prefix + relative in original.namelist()))))
        for entry in entries:
            if not entry.filename.startswith("Payload/"):
                raise ValueError("Unexpected file outside Payload: " + entry.filename)
        with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as result:
            result.comment = original.comment
            for entry in entries:
                relative = entry.filename[len(prefix):] if entry.filename.startswith(prefix) else ""
                reason = removal_reason(relative)
                if reason:
                    removed.append({"path": entry.filename, "reason": reason,
                                    "bytes": entry.file_size, "directory": entry.is_dir()})
                    if not entry.is_dir():
                        totals[reason]["files"] += 1
                        totals[reason]["bytes"] += entry.file_size
                        totals[reason]["zip_compressed_bytes"] += entry.compress_size
                    continue
                target = copy.copy(entry)
                target.compress_type = zipfile.ZIP_DEFLATED
                if hasattr(target, "compress_level"):
                    target.compress_level = 9
                else:
                    target._compresslevel = 9  # Python < 3.13 ZipInfo compatibility.
                if entry.filename == info_path:
                    result.writestr(target, new_info_bytes)
                    continue
                digest = hashlib.sha256()
                with original.open(entry) as src, result.open(target, "w") as dst:
                    for chunk in iter(lambda: src.read(1024 * 1024), b""):
                        digest.update(chunk)
                        dst.write(chunk)
                if not entry.is_dir():
                    original_hashes[entry.filename] = digest.hexdigest()
    with zipfile.ZipFile(output) as result:
        expected_paths = {e.filename for e in entries} - {e["path"] for e in removed}
        if set(result.namelist()) != expected_paths:
            raise AssertionError("Unexpected missing or added archive entries")
        for name, digest in original_hashes.items():
            if file_digest(result, name) != digest:
                raise AssertionError("Retained file changed: " + name)
        if plistlib.loads(result.read(info_path)) != new_info:
            raise AssertionError("Main Info.plist did not round-trip")
        allowed_plist_keys = {"CFBundleLocalizations"}
        if strip_bg_fetch:
            allowed_plist_keys.update(("UIBackgroundModes", "BGTaskSchedulerPermittedIdentifiers"))
            old_modes = old_info.get("UIBackgroundModes", [])
            new_modes = new_info.get("UIBackgroundModes", [])
            if new_modes != [mode for mode in old_modes if mode != "fetch"]:
                raise AssertionError("Unexpected background mode changes")
            if new_modes.count("audio") != old_modes.count("audio"):
                raise AssertionError("Background audio mode changed")
            if "BGTaskSchedulerPermittedIdentifiers" in new_info:
                raise AssertionError("Permitted background task identifiers remain")
        if {k: v for k, v in new_info.items() if k not in allowed_plist_keys} != {
                k: v for k, v in old_info.items() if k not in allowed_plist_keys}:
            raise AssertionError("Unexpected main Info.plist changes")
        remaining_locales = set()
        for entry in result.infolist():
            if entry.filename.startswith(prefix):
                relative = entry.filename[len(prefix):]
                if removal_reason(relative):
                    raise AssertionError("A removal candidate remains: " + relative)
                remaining_locales.update(p[:-6] for p in PurePosixPath(relative).parts if p.endswith(".lproj"))
        protected = [{"path": relative, "bytes": result.getinfo(prefix + relative).file_size,
                      "sha256": original_hashes[prefix + relative]} for relative in protected_paths]
        app_new_bytes = sum(e.file_size for e in result.infolist()
                            if e.filename.startswith(prefix) and not e.is_dir())
        app_new_files = sum(not e.is_dir() for e in result.infolist() if e.filename.startswith(prefix))
    after = source.stat()
    if (after.st_size, after.st_mtime_ns, sha256(source)) != (source_stat.st_size, source_stat.st_mtime_ns, source_hash):
        raise AssertionError("Source IPA changed during processing")
    report = {
        "source": {"path": str(source), "bytes": source_stat.st_size, "sha256": source_hash},
        "output": {"path": str(output), "bytes": output.stat().st_size, "sha256": sha256(output)},
        "app_root": app_root, "app_original_bytes": app_original_bytes,
        "app_new_bytes": app_new_bytes, "app_new_files": app_new_files,
        "removed_totals": dict(totals), "removed_entries": removed,
        "retained_unchanged_files": len(original_hashes), "protected_binaries": protected,
        "preservation_profile": profile, "required_binaries": list(required),
        "main_plist_original_bytes": len(info_bytes), "main_plist_new_bytes": len(new_info_bytes),
        "CFBundleLocalizations": new_info["CFBundleLocalizations"],
        "background_scheduling": {
            "strip_bg_fetch": strip_bg_fetch,
            "UIBackgroundModes_before": old_info.get("UIBackgroundModes"),
            "UIBackgroundModes_after": new_info.get("UIBackgroundModes"),
            "BGTaskSchedulerPermittedIdentifiers_before": old_info.get("BGTaskSchedulerPermittedIdentifiers"),
            "BGTaskSchedulerPermittedIdentifiers_after": new_info.get("BGTaskSchedulerPermittedIdentifiers"),
        },
        "remaining_lproj_names": sorted(remaining_locales),
        "signing": "Retained signatures are unchanged; sign the modified app before installation.",
    }
    report_path.write_text(json.dumps(report, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
    summary = {k: v for k, v in report.items() if k not in ("removed_entries", "protected_binaries")}
    print(json.dumps(summary, ensure_ascii=True, indent=2))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--expected-sha256")
    parser.add_argument("--profile", choices=("a13", "workflow"), default="a13",
                        help="a13 requires the original fixed tweak set; workflow allows unselected optional tweaks")
    parser.add_argument("--require-binary", action="append", default=[], metavar="APP_RELATIVE_PATH",
                        help="require an additional selected tweak binary (repeatable)")
    parser.add_argument("--strip-bg-fetch", action="store_true",
                        help="opt-in: remove fetch and permitted BG task identifiers, preserve audio/other modes; "
                             "may affect background refresh or download scheduling")
    args = parser.parse_args()
    build(args.source, args.output, args.expected_sha256, args.profile, args.require_binary, args.strip_bg_fetch)


if __name__ == "__main__":
    main()
