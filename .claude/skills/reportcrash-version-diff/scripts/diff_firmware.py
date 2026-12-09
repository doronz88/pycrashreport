"""Tell what changed in the binaries writing crash reports between two extracted firmwares."""

import argparse
import ast
import difflib
import hashlib
import plistlib
import re
import struct
import subprocess
from collections import Counter
from pathlib import Path

# Every binary which writes a part of a report pycrashreport parses
BINARIES = (
    "System/Library/CoreServices/ReportCrash",
    "System/Library/CoreServices/XPCServices/ReportCrashService.xpc/ReportCrashService",
    "System/Library/PrivateFrameworks/OSAnalytics.framework/OSAnalytics",
    "System/Library/PrivateFrameworks/OSAnalyticsPrivate.framework/OSAnalyticsPrivate",
    "System/Library/PrivateFrameworks/CoreDiagnostics.framework/CoreDiagnostics",
    "System/Library/PrivateFrameworks/CrashReporterSupport.framework/CrashReporterSupport",
    "System/Library/PrivateFrameworks/Symbolication.framework/Symbolication",
    "System/Library/PrivateFrameworks/CoreSymbolication.framework/CoreSymbolication",
    "usr/sbin/spindump",
    "usr/lib/libspindump.dylib",
)
FILES = (
    "System/Library/PrivateFrameworks/OSAnalytics.framework/submissionConfig.plist",
    "System/Library/LaunchDaemons/com.apple.ReportCrash.plist",
    "System/Library/CoreServices/XPCServices/ReportCrashService.xpc/com.apple.ReportCrashService.sb",
)
PARSER = Path(__file__).resolve().parents[4] / "pycrashreport" / "crash_report.py"

LC_SEGMENT_64, LC_FUNCTION_STARTS, LC_SOURCE_VERSION = 0x19, 0x26, 0x2A
READABLE = re.compile(r"^[A-Za-z][A-Za-z0-9_ .:%/@-]{4,}$")


def macho(path: Path) -> dict:
    """The source version, the size of ``__text`` and the function starts of a thin 64-bit Mach-O."""
    data = path.read_bytes()
    # shortcut: thin 64-bit only, which is what a firmware holds; slice a fat one with lipo first
    assert data[:4] == b"\xcf\xfa\xed\xfe", f"{path} is not a thin 64-bit Mach-O"
    result = {"version": None, "text_size": 0, "starts": set()}
    text_vm = 0
    offset = 32
    for _ in range(struct.unpack_from("<I", data, 16)[0]):
        cmd, size = struct.unpack_from("<II", data, offset)
        if (
            cmd == LC_SEGMENT_64
            and data[offset + 8 : offset + 24].rstrip(b"\0") == b"__TEXT"
        ):
            text_vm = struct.unpack_from("<Q", data, offset + 24)[0]
            for i in range(struct.unpack_from("<I", data, offset + 64)[0]):
                section = offset + 72 + i * 80
                if data[section : section + 16].rstrip(b"\0") == b"__text":
                    result["text_size"] = struct.unpack_from("<Q", data, section + 40)[
                        0
                    ]
        elif cmd == LC_SOURCE_VERSION:
            v = struct.unpack_from("<Q", data, offset + 8)[0]
            parts = [
                v >> 40,
                (v >> 30) & 0x3FF,
                (v >> 20) & 0x3FF,
                (v >> 10) & 0x3FF,
                v & 0x3FF,
            ]
            while len(parts) > 2 and not parts[-1]:
                parts.pop()
            result["version"] = ".".join(map(str, parts))
        elif cmd == LC_FUNCTION_STARTS:
            position, length = struct.unpack_from("<II", data, offset + 8)
            address = text_vm
            end = position + length
            while position < end:
                delta = shift = 0
                while True:
                    byte = data[position]
                    position += 1
                    delta |= (byte & 0x7F) << shift
                    shift += 7
                    if not byte & 0x80:
                        break
                if not delta:
                    break
                address += delta
                result["starts"].add(address)
        offset += size
    return result


def normalize(instruction: str) -> str:
    """An instruction without what moves when the code around it grows: addresses and page deltas."""
    return re.sub(
        r"adrp\t(\w+), -?\d+", r"adrp\t\1, P", re.sub(r"0x[0-9a-f]+", "X", instruction)
    )


def functions(path: Path, starts: set) -> list:
    """``(address, normalized instructions)`` of every function, in the order of the binary."""
    listing = subprocess.run(
        ["otool", "-tV", str(path)], capture_output=True, text=True, check=True
    ).stdout
    result = []
    for line in listing.splitlines():
        match = re.match(r"^([0-9a-f]{16})\t(.*)$", line)
        if not match:
            continue
        address = int(match.group(1), 16)
        if address in starts or not result:
            result.append((address, []))
        result[-1][1].append(normalize(match.group(2)))
    return result


def diff_functions(
    old: Path, new: Path, old_info: dict, new_info: dict, verbose: bool
) -> None:
    a, b = functions(old, old_info["starts"]), functions(new, new_info["starts"])
    digests = [
        [hashlib.md5("\n".join(body).encode()).digest() for _, body in side]
        for side in (a, b)
    ]
    changed = Counter()
    mnemonics = Counter()
    print(f"  functions: {len(a)} -> {len(b)}")
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(
        None, *digests, autojunk=False
    ).get_opcodes():
        if tag == "equal":
            continue
        olds, news = a[i1:i2], b[j1:j2]
        if len(olds) != len(news):
            print(
                f"  {tag}: {[hex(f[0]) for f in olds]} -> {[hex(f[0]) for f in news]}"
            )
            continue
        for (old_address, old_body), (new_address, new_body) in zip(olds, news):
            delta = len(new_body) - len(old_body)
            changed["resized" if delta else "same length"] += 1
            lines = list(
                difflib.unified_diff(
                    old_body, new_body, hex(old_address), hex(new_address), lineterm=""
                )
            )
            for line in lines[2:]:
                if line[0] in "+-":
                    mnemonics[f"{line[0]}{line[1:].split()[0]}"] += 1
            if delta or verbose:
                old_calls, new_calls = (
                    sum(line.startswith("bl") for line in body)
                    for body in (old_body, new_body)
                )
                print(
                    f"  {old_address:#x} -> {new_address:#x}: {delta:+d} instructions,"
                    f" calls {old_calls} -> {new_calls}"
                )
            if verbose:
                print("\n".join("    " + line for line in lines))
    print(f"  changed functions: {dict(changed)}")
    print(f"  instructions: {dict(mnemonics.most_common(24))}")


def readable_strings(path: Path) -> set:
    # without -a, the code is not searched: its bytes read as strings which change on every build
    out = subprocess.run(
        ["strings", str(path)], capture_output=True, text=True, check=True
    ).stdout
    # the path of the build differs on every build
    return {
        line
        for line in out.splitlines()
        if READABLE.match(line) and "com.apple.xbs" not in line
    }


def parser_keys() -> set:
    """Every key the parser subscripts a report with, or reads with ``.get()``."""
    keys = set()
    for node in ast.walk(ast.parse(PARSER.read_text())):
        key = None
        if isinstance(node, ast.Subscript):
            key = node.slice
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and node.args
        ):
            key = node.args[0]
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            keys.add(key.value)
    return keys


def diff_file(old: Path, new: Path) -> None:
    if old.read_bytes() == new.read_bytes():
        print("  identical")
        return
    if old.suffix == ".plist":
        texts = [
            plistlib.dumps(
                plistlib.loads(p.read_bytes()), fmt=plistlib.FMT_XML, sort_keys=True
            ).decode()
            for p in (old, new)
        ]
    else:
        texts = [p.read_text(errors="replace") for p in (old, new)]
    old_lines, new_lines = (text.splitlines() for text in texts)
    for line in difflib.unified_diff(
        old_lines, new_lines, "old", "new", lineterm="", n=1
    ):
        print("  " + line)


def main() -> None:
    assert normalize("adrp\tx0, -65 ; 0x100001000") == normalize(
        "adrp\tx0, 12 ; 0x100002000"
    )

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", type=Path, help="root of the extracted older firmware")
    parser.add_argument("new", type=Path, help="root of the extracted newer firmware")
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="print the diff of every changed function",
    )
    args = parser.parse_args()

    blobs = {"old": b"", "new": b""}
    for relative in BINARIES:
        old, new = args.old / relative, args.new / relative
        print(f"\n== {relative}")
        if not old.is_file() or not new.is_file():
            print(f"  MISSING: {'old' if not old.is_file() else 'new'}")
            continue
        blobs["old"] += old.read_bytes()
        blobs["new"] += new.read_bytes()
        old_info, new_info = macho(old), macho(new)
        print(f"  version: {old_info['version']} -> {new_info['version']}")
        if old.read_bytes() == new.read_bytes():
            print("  identical")
            continue
        old_strings, new_strings = readable_strings(old), readable_strings(new)
        for sign, strings in (
            ("-", old_strings - new_strings),
            ("+", new_strings - old_strings),
        ):
            for string in sorted(strings):
                print(f"  {sign} {string}")
        if old_strings == new_strings:
            print("  strings: same")
        print(f"  __text: {old_info['text_size']:#x} -> {new_info['text_size']:#x}")
        diff_functions(old, new, old_info, new_info, args.verbose)

    for relative in FILES:
        old, new = args.old / relative, args.new / relative
        print(f"\n== {relative}")
        if not old.is_file() or not new.is_file():
            print(f"  MISSING: {'old' if not old.is_file() else 'new'}")
            continue
        diff_file(old, new)

    print(
        f"\n== keys {PARSER.name} reads, which the older binaries hold and the newer ones do not"
    )
    gone = sorted(
        k
        for k in parser_keys()
        if k.encode() in blobs["old"] and k.encode() not in blobs["new"]
    )
    print("\n".join(f"  - {key}" for key in gone) or "  none")


if __name__ == "__main__":
    main()
