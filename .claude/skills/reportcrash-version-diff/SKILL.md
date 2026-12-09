---
name: reportcrash-version-diff
description: Use when a new iOS version or beta is out and the question is whether pycrashreport still parses its crash reports, when asked what changed in ReportCrash, OSAnalytics, CoreDiagnostics or spindump between two firmwares, or when a report from a newer OS parses wrong and the format is suspected to have changed.
---

# Diff of the report writers between two firmwares

Whether the parser needs an update is answered by the binaries which write the reports, not by
`ReportCrash` alone: the keys of a report are spread over it, its XPC service, the frameworks both
link, and `spindump`. The script compares all of them, and checks every key
`pycrashreport/crash_report.py` reads.

## Requirements

- macOS, for `otool` and `strings`.
- Both firmwares extracted to a folder each, with the frameworks of the shared cache extracted as
  files: `<root>/System/Library/PrivateFrameworks/OSAnalytics.framework/OSAnalytics` has to exist.
  A file printed as `MISSING` was not extracted, and is not covered by the answer.

## Run

From the root of the repository, into a file, for the output is hundreds of lines:

```shell
python3 .claude/skills/reportcrash-version-diff/scripts/diff_firmware.py <older root> <newer root> > diff.txt
```

Add `-v` for the diff of every changed function, once the summary points at one worth reading.

## Reading the output

The `version` line is informational: a binary of the same version may differ, and is still compared.

| Output | Meaning |
|---|---|
| A key listed in the last section | The parser reads a key no newer binary holds: the parser needs an update. |
| `- <string>` under a binary | A string is gone. The last section settles the keys the parser reads; for any other, grep `pycrashreport/` for it, since a value the parser names may be gone too. |
| `+ <string>` under a binary | A new string. A new key of a report is additive: the parser keeps working, and may tell more. |
| `- AB0ySSypG`, or `- kOCodingKeys` with `+ dOCodingKeys` | Fragments of mangled Swift names, cut and renumbered. Not a change. |
| A function with `calls N -> N`, the same on both sides | No call added or removed: checks the compiler added (`+adds +cset +tbnz +brk` are overflow checks before an allocation), or a constant changed. Not a change of what a report holds. |
| A function with `calls N -> M`, `insert:` or `delete:` | Logic added or removed. Read it with `-v`. |
| `same length` functions | Registers, offsets, or the path of the build in an assertion. Not a change, unless a string under the same binary changed too. |
| `submissionConfig.plist` differs | The bug types changed: compare the `log_types` of the diff printed with `BugType` in `pycrashreport/crash_report.py`. |

### Reading a changed function

`-v` prints what an instruction references as a comment: a C string (`literal pool for:`) and an
imported symbol are named, and often tell what the function does. An Objective-C constant string
prints as `bad cfstring ref` in all of these binaries: when the comments do not tell enough, open
the binary in a disassembler at the address printed, which is the one of the function in it.

A changed function matters when it writes a report the parser reads. When it cannot be told what
it writes, say so in the answer instead of leaving it out.

## Answer

The parser needs an update when a key it reads is gone, or when a function with changed calls
writes differently a report it parses. Otherwise it does not, and the new keys are listed as what
it could tell.

State what the comparison does not cover:

- It is static: a value which changed shape under the same key is not seen. Only a report written
  by the newer version shows it, and one is worth adding to `tests/` whenever there is one.
- The panic string of a kernel panic is written by the kernel, which is not compared.
