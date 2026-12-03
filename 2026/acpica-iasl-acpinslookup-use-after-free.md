# acpica-iasl-acpinslookup-use-after-free

| Field | Value |
|---|---|
| Vendor | Intel / ACPICA project |
| Product | ACPICA iasl |
| Affected version | commit `dee9a9e3c7979750d377995e6d58ffcc30c0d55d` (iasl 20260930, 2026-11-18) |
| Component | `source/common/adisasm.c` `AdReparseOneTable()` / `source/components/namespace/nsaccess.c` `AcpiNsLookup()` |
| Vulnerability type | CWE-416: Use After Free |
| Discovered | 2026-12-01 |
| Reported at | [pending: coordinated disclosure] |
| Fix commit | [unfixed] no upstream issue/fix/CVE |

## Summary

When iasl disassembles an ACPI table that contains external references it enters `AdReparseOneTable()`. That function first calls `AcpiPsDeleteParseTree()`, which frees the old parse tree and its namespace objects, then rebuilds the root namespace and calls `AcpiDmAddExternalListToNamespace()` to add the external definitions. The call chain `AcpiDmAddExternalListToNamespace() -> AcpiDmAddOneExternalToNamespace() -> AcpiDmResolveExternal() -> AcpiNsLookup()` still touches the freed parse/namespace objects and reads `*Path` at `nsaccess.c:411` (g49, 1966-byte PoC).

## Affected versions

Affected: commit `dee9a9e3c7979750d377995e6d58ffcc30c0d55d` (2026-11-18, iasl 20260930). The 2026 `AcpiNsLookup` issues (#1075/#1111/#1138/#1160/#1162/#1164/#1171/#1177/#1183) do not cover this reparse UAF; there is no fix commit. Verified on Ubuntu 22.04.5 LTS x86_64 with AFL++ afl-clang-fast 14.0.0 and AddressSanitizer. The discovery date is the fuzzing crash-file timestamp, 2026-12-01 00:32 UTC (BATCH3 campaign started 2026-11-27).

## Reproduction

### Build

The analysis used the prebuilt AFL++/AddressSanitizer binary from the BATCH3 fuzzing
campaign (built at the pinned commit on Ubuntu 22.04.5 LTS x86_64 with AFL++ 5.04a `afl-clang-fast`
14.0.0, `-O1 -g -fno-omit-frame-pointer`, `AFL_USE_ASAN=1`). The delivered
`iasl.tar.xz` contains this exact binary; no rebuild is required. The recorded build
configuration and the binary hash are listed in `poc/meta.txt` and
`poc/SHA256SUMS.txt`.

### Run

```bash
cd cnvd
export ASAN_OPTIONS=abort_on_error=1:symbolize=1:detect_leaks=0:allocator_may_return_null=1
tar -xJf iasl.tar.xz
chmod +x iasl
./iasl -v
./iasl -p /tmp/iasl_out poc.orig
./iasl -p /tmp/iasl_out clean.asl
```

![Trigger terminal, ASan report visible](images/acpica-iasl-acpinslookup-use-after-free-02-trigger.png)

### Sanitizer output

```text
==287288==ERROR: AddressSanitizer: heap-use-after-free on address 0x60d000003100 at pc 0x55b751a6193f bp 0x7ffccc1e52d0 sp 0x7ffccc1e52c8
READ of size 1 at 0x60d000003100 thread T0
    #0 0x55b751a6193e in AcpiNsLookup /lh/acpica/src/generate/unix/iasl/../../../source/components/namespace/nsaccess.c:411:13
    #1 0x55b7519c1b00 in AcpiDmResolveExternal /lh/acpica/src/generate/unix/iasl/../../../source/common/dmextern.c:990:14
    #2 0x55b7519c1b00 in AcpiDmAddOneExternalToNamespace /lh/acpica/src/generate/unix/iasl/../../../source/common/dmextern.c:1096:14
    #3 0x55b7519c01e7 in AcpiDmAddExternalListToNamespace /lh/acpica/src/generate/unix/iasl/../../../source/common/dmextern.c:1130:9
    #4 0x55b7519252b1 in AdReparseOneTable /lh/acpica/src/generate/unix/iasl/../../../source/common/adisasm.c:524:5
    #5 0x55b7519252b1 in AdDisassembleOneTable /lh/acpica/src/generate/unix/iasl/../../../source/common/adisasm.c:421:18
    #6 0x55b7519252b1 in AdAmlDisassemble /lh/acpica/src/generate/unix/iasl/../../../source/common/adisasm.c:253:18
    #7 0x55b751994948 in AslDoDisassembly /lh/acpica/src/generate/unix/iasl/../../../source/compiler/aslstartup.c:230:14
    #8 0x55b75195231b in main /lh/acpica/src/generate/unix/iasl/../../../source/compiler/aslmain.c:143:18
    #9 0x7f878eb2ed8f in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16
    #10 0x7f878eb2ee3f in __libc_start_main csu/../csu/libc-start.c:392:3
    #11 0x55b751820544 in _start (/opt/cnvd-nslookup/cnvd/iasl+0x158544) (BuildId: 72ee1c1f6eaa7bc34e1504661b14bb369d6ff530)

0x60d000003100 is located 0 bytes inside of 144-byte region [0x60d000003100,0x60d000003190)
freed by thread T0 here:
    #0 0x55b7518a30e2 in free (/opt/cnvd-nslookup/cnvd/iasl+0x1db0e2) (BuildId: 72ee1c1f6eaa7bc34e1504661b14bb369d6ff530)
    #1 0x55b751a9ae9c in AcpiOsReleaseObject /lh/acpica/src/generate/unix/iasl/../../../source/components/utilities/utcache.c:199:9
    #2 0x55b751a893f7 in AcpiPsDeleteParseTree /lh/acpica/src/generate/unix/iasl/../../../source/components/parser/pswalk.c:95:9
SUMMARY: AddressSanitizer: heap-use-after-free /lh/acpica/src/generate/unix/iasl/../../../source/components/namespace/nsaccess.c:411:13 in AcpiNsLookup
```

![ASan stack](images/acpica-iasl-acpinslookup-use-after-free-03-asan-head.png)
![ASan summary](images/acpica-iasl-acpinslookup-use-after-free-04-asan-summary.png)

## Root cause

**Location:** `source/common/adisasm.c` `AdReparseOneTable()` / `source/components/namespace/nsaccess.c` `AcpiNsLookup()` (`AcpiNsLookup()` (reparse path))

Free path (`source/common/adisasm.c:496-502`):

```c
AcpiPsDeleteParseTree (AcpiGbl_ParseOpRoot);   /* frees the old parse tree */
AcpiGbl_ParseOpRoot = NULL;
AcpiNsDeleteNamespaceSubtree (AcpiGbl_RootNode);
...
AcpiDmAddExternalListToNamespace ();            /* adisasm.c:524, still uses old objects */
```

ASan's free stack is `AcpiOsReleaseObject (utcache.c:199)` <- `AcpiPsDeleteParseTree` (`pswalk.c:95`) <- `AdReparseOneTable` (`adisasm.c:502`); the read stack is `AcpiNsLookup` (`nsaccess.c:411`) <- `AcpiDmResolveExternal` (`dmextern.c:990`) <- `AcpiDmAddOneExternalToNamespace` (`dmextern.c:1096`) <- `AcpiDmAddExternalListToNamespace` (`dmextern.c:1130`) <- `AdReparseOneTable` (`adisasm.c:524`). `AcpiNsLookup()` reads a byte of the `Path` of a freed object while scanning the name path: the external name/path pointers held by `AcpiDmResolveExternal()` become stale when the reparse deletes the parse tree, and the caller neither rebinds nor skips them.

## Impact

Confidentiality: Low (path bytes of a freed object are read; no leak to the user was demonstrated). Integrity: None. Availability: High (ASan abort; crash without a sanitizer). Local file parsing requiring a crafted table with externals. CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:H = 6.1 (Medium).

## Workaround

Do not disassemble untrusted ACPI tables containing external references with iasl. Run iasl in an isolated process.

## Fix

In `AdReparseOneTable()`, after `AcpiPsDeleteParseTree()` either deep-copy the external names/paths into independent storage or clear and re-parse them from the table before calling `AcpiDmAddExternalListToNamespace()`. `AcpiDmResolveExternal()` must not hold raw pointers into the deleted parse tree.

## References

- Repository: https://github.com/open-acpica/acpica
- adisasm.c (pinned): https://github.com/open-acpica/acpica/blob/dee9a9e3c7979750d377995e6d58ffcc30c0d55d/source/common/adisasm.c
- CWE-416: https://cwe.mitre.org/data/definitions/416.html
