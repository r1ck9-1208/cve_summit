# acpica-iasl-mt-parameter-type-list-heap-write

| Field | Value |
|---|---|
| Vendor | Intel / ACPICA project |
| Product | ACPICA iasl |
| Affected version | commit `dee9a9e3c7979750d377995e6d58ffcc30c0d55d` (iasl 20260930, 2026-11-18) |
| Component | `source/compiler/aslmethod.c` — `MtProcessParameterTypeList()`, `MtMethodAnalysisWalkBegin()` |
| Vulnerability type | CWE-787: Out-of-bounds Write |
| Discovered | 2026-11-29 |
| Reported at | [pending: coordinated disclosure] |
| Fix commit | [unfixed] no upstream issue/PR/commit and no NVD entry |

## Summary

During method analysis, `MtMethodAnalysisWalkBegin()` allocates an `ASL_METHOD_INFO` object for every `Method` (`aslmethod.c:91`, 88 bytes) and calls `MtProcessParameterTypeList()` to fill its `ValidArgTypes` array. The function walks the `ParamTypeOp` list and writes `TypeList[ParameterCount]` with no check against `ACPI_METHOD_NUM_ARGS` (7) or the seven-element `ValidArgTypes` array. A malformed method declaration with more than seven parameter-type entries makes the eighth 4-byte write land past the 88-byte `ASL_METHOD_INFO` allocation (g26, `aslmethod.c:612`). This is the only explicit heap write in the BATCH3 ACPICA set.

## Affected versions

Affected: commit `dee9a9e3c7979750d377995e6d58ffcc30c0d55d` (2026-11-18, iasl 20260930). Searches for `MtProcessParameterTypeList`, `ValidArgTypes` and `aslmethod.c` found no upstream issue/PR/commit; NVD has no matching `iasl` CVE. This is a new root cause. Verified on Ubuntu 22.04.5 LTS x86_64 with AFL++ afl-clang-fast 14.0.0 and AddressSanitizer.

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

![Trigger terminal, ASan report visible](images/acpica-iasl-mt-parameter-type-list-heap-overflow-02-trigger.png)

### Sanitizer output

```text
==3903168==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x608000005978 at pc 0x564101ee430e bp 0x7ffe2e16f590 sp 0x7ffe2e16f588
WRITE of size 4 at 0x608000005978 thread T0
    #0 0x564101ee430d in MtProcessParameterTypeList /lh/acpica/src/generate/unix/iasl/../../../source/compiler/aslmethod.c:612:34
    #1 0x564101ee430d in MtMethodAnalysisWalkBegin /lh/acpica/src/generate/unix/iasl/../../../source/compiler/aslmethod.c:174:26
    #2 0x564101f2d1d6 in TrWalkParseTree /lh/acpica/src/generate/unix/iasl/../../../source/compiler/asltree.c:868:26
    #3 0x564101ebef37 in CmDoAslMiddleAndBackEnd /lh/acpica/src/generate/unix/iasl/../../../source/compiler/aslcompile.c:318:5
    #4 0x564101ede550 in main /lh/acpica/src/generate/unix/iasl/../../../source/compiler/aslmain.c:162:5
    #5 0x7fd582bdad8f in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16
    #6 0x7fd582bdae3f in __libc_start_main csu/../csu/libc-start.c:392:3
    #7 0x564101dac544 in _start (/opt/cnvd-mtptl/cnvd/iasl+0x158544) (BuildId: 72ee1c1f6eaa7bc34e1504661b14bb369d6ff530)

0x608000005978 is located 0 bytes to the right of 88-byte region [0x608000005920,0x608000005978)
allocated by thread T0 here:
    #0 0x564101e2f578 in __interceptor_calloc (/opt/cnvd-mtptl/cnvd/iasl+0x1db578) (BuildId: 72ee1c1f6eaa7bc34e1504661b14bb369d6ff530)
    #1 0x564101eb645d in UtLocalCalloc /lh/acpica/src/generate/unix/iasl/../../../source/compiler/aslallocate.c:47:17
    #2 0x564101ee2b43 in MtMethodAnalysisWalkBegin /lh/acpica/src/generate/unix/iasl/../../../source/compiler/aslmethod.c:91:22
    #3 0x564101f2d1d6 in TrWalkParseTree /lh/acpica/src/generate/unix/iasl/../../../source/compiler/asltree.c:868:26
    #4 0x564101ebef37 in CmDoAslMiddleAndBackEnd /lh/acpica/src/generate/unix/iasl/../../../source/compiler/aslcompile.c:318:5
    #5 0x564101ede550 in main /lh/acpica/src/generate/unix/iasl/../../../source/compiler/aslmain.c:162:5
    #6 0x7fd582bdad8f in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16
SUMMARY: AddressSanitizer: heap-buffer-overflow /lh/acpica/src/generate/unix/iasl/../../../source/compiler/aslmethod.c:612:34 in MtProcessParameterTypeList
```

![ASan stack](images/acpica-iasl-mt-parameter-type-list-heap-overflow-03-asan-head.png)
![ASan summary](images/acpica-iasl-mt-parameter-type-list-heap-overflow-04-asan-summary.png)

## Root cause

**Location:** `source/compiler/aslmethod.c` — `MtProcessParameterTypeList()`, `MtMethodAnalysisWalkBegin()` (`MtProcessParameterTypeList()`)

The parameter-type array in `ASL_METHOD_INFO` has only seven entries (`source/compiler/asltypes.h:59`):

```c
typedef struct asl_method_info
{
    ACPI_PARSE_OBJECT       *Op;
    ACPI_PARSE_OBJECT       *CurrentOp;
    struct asl_method_info  *Next;
    UINT32                  ValidArgTypes[ACPI_METHOD_NUM_ARGS];  /* 7 * 4 = 28 bytes */
    UINT32                  ValidReturnTypes;
    ...
} ASL_METHOD_INFO;   /* sizeof == 88 */
```

`MtProcessParameterTypeList()` (`aslmethod.c:596-621`) performs no bound check:

```c
while (ParamTypeOp)
{
    TypeList[ParameterCount] =
        MtProcessTypeOp (ParamTypeOp->Asl.Child);

    ParameterCount++;                     /* never compared with ACPI_METHOD_NUM_ARGS */
    ParamTypeOp = ParamTypeOp->Asl.Next;
}
```

With eight or more parameter-type entries, `TypeList` (pointing at `MethodInfo->ValidArgTypes`) writes past the 88-byte `ASL_METHOD_INFO` allocation. ASan reports `WRITE of size 4` immediately after the 88-byte region allocated by `MtMethodAnalysisWalkBegin()` at `aslmethod.c:91`. The written value comes from the parse tree and is controlled by the `.asl` source.

## Impact

Confidentiality: High (conservative upper bound for a heap write; adjacent heap data may be corrupted, no direct sensitive-data read was demonstrated). Integrity: High (conservative upper bound; adjacent heap data can be overwritten, no reliable exploitation was demonstrated). Availability: High (ASan abort; crash without a sanitizer). Local file parsing requiring a crafted `.asl` file. CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H = 8.3 (High).

## Workaround

Do not compile untrusted `.asl` files. Run iasl in an isolated process with memory limits, and pre-validate method declarations (ACPI allows at most seven arguments).

## Fix

In the `MtProcessParameterTypeList()` loop, check `ParameterCount < ACPI_METHOD_NUM_ARGS` and emit `ASL_MSG_INVALID_NUM_ARGS` instead of writing when the limit is exceeded. Also verify that the number of parameter-type entries matches the declared `NumArguments`.

## References

- Repository: https://github.com/open-acpica/acpica
- aslmethod.c (pinned): https://github.com/open-acpica/acpica/blob/dee9a9e3c7979750d377995e6d58ffcc30c0d55d/source/compiler/aslmethod.c
- CWE-787: https://cwe.mitre.org/data/definitions/787.html

