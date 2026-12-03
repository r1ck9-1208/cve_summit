# acpica-iasl-dtparse-dttrim-out-of-bounds

| Field | Value |
|---|---|
| Vendor | Intel / ACPICA project |
| Product | ACPICA iasl |
| Affected version | commit `dee9a9e3c7979750d377995e6d58ffcc30c0d55d` (iasl 20260930, 2026-11-18) |
| Component | `source/compiler/dtio.c` — `DtParseLine()`, `DtTrim()` |
| Vulnerability type | CWE-125: Out-of-bounds Read |
| Discovered | 2026-11-27 |
| Reported at | [pending: coordinated disclosure] |
| Fix commit | [unfixed] `0b40ea7c` (2026-01-14) only guards the value branch; the name branch and the `DtTrim()` boundary remain vulnerable |

## Summary

ACPICA is Intel's reference implementation of the ACPI Component Architecture. `iasl` is its ASL compiler/disassembler and is used to compile `.asl` sources and to disassemble binary ACPI tables. In the field-name branch of `DtParseLine()`, a name that contains `[` without a matching `]` before the colon pushes `Start` to `Colon`; the unconditional `Start++` then makes `Start = Colon + 1` while `End = Colon`, so the computed length is -1 and `memcpy()` reads 4294967295 bytes (g22). `DtTrim()` computes `End = String + strlen(String) - 1`; for an empty or newline-only string this points at `String - 1` and is dereferenced (g04), and for a single quote the pointer arithmetic after quote removal yields a negative length passed to `memcpy()` (g19). A crafted `.asl` file or table template crashes iasl.

## Affected versions

Affected: commit `dee9a9e3c7979750d377995e6d58ffcc30c0d55d` (2026-11-18, iasl 20260930). The parser logic is long-standing; the 2018 fixes #386/#421 and the 2026 fix #1091/`0b40ea7c` did not cover the name branch or the `DtTrim()` boundary. Verified on Ubuntu 22.04.5 LTS x86_64 with AFL++ afl-clang-fast 14.0.0 and AddressSanitizer. Older versions were not tested; no impact beyond denial of service was demonstrated.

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

![Trigger terminal, ASan report visible](images/acpica-iasl-dtparse-dttrim-heap-overflow-02-trigger.png)

### Sanitizer output

```text
==2834177==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x62d000008400 at pc 0x55e001a496b7 bp 0x7ffe573f01e0 sp 0x7ffe573ef9b0
READ of size 4294967295 at 0x62d000008400 thread T0
    #0 0x55e001a496b6 in __asan_memcpy (/opt/cnvd-dt/cnvd/iasl+0x1da6b6) (BuildId: 72ee1c1f6eaa7bc34e1504661b14bb369d6ff530)
    #1 0x55e001bc26fa in DtParseLine /lh/acpica/src/generate/unix/iasl/../../../source/compiler/dtio.c:242:5
    #2 0x55e001bc26fa in DtScanFile /lh/acpica/src/generate/unix/iasl/../../../source/compiler/dtio.c:714:18
    #3 0x55e001bbc6f0 in DtDoCompile /lh/acpica/src/generate/unix/iasl/../../../source/compiler/dtcompile.c:104:21
    #4 0x55e001b3c6a5 in AslDoOneFile /lh/acpica/src/generate/unix/iasl/../../../source/compiler/aslstartup.c:388:18
    #5 0x55e001af931b in main /lh/acpica/src/generate/unix/iasl/../../../source/compiler/aslmain.c:143:18
    #6 0x7fb81fe99d8f in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16
    #7 0x7fb81fe99e3f in __libc_start_main csu/../csu/libc-start.c:392:3
    #8 0x55e0019c7544 in _start (/opt/cnvd-dt/cnvd/iasl+0x158544) (BuildId: 72ee1c1f6eaa7bc34e1504661b14bb369d6ff530)

0x62d000008400 is located 0 bytes to the right of 32768-byte region [0x62d000000400,0x62d000008400)
allocated by thread T0 here:
    #0 0x55e001a4a7b6 in __interceptor_realloc (/opt/cnvd-dt/cnvd/iasl+0x1db7b6) (BuildId: 72ee1c1f6eaa7bc34e1504661b14bb369d6ff530)
    #1 0x55e001ad17a4 in UtReallocLineBuffers /lh/acpica/src/generate/unix/iasl/../../../source/compiler/aslallocate.c:129:15
    #2 0x55e001ad17a4 in UtExpandLineBuffers /lh/acpica/src/generate/unix/iasl/../../../source/compiler/aslallocate.c:98:5
    #3 0x55e001af9143 in main /lh/acpica/src/generate/unix/iasl/../../../source/compiler/aslmain.c:102:5
    #4 0x7fb81fe99d8f in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16

SUMMARY: AddressSanitizer: heap-buffer-overflow (/opt/cnvd-dt/cnvd/iasl+0x1da6b6) (BuildId: 72ee1c1f6eaa7bc34e1504661b14bb369d6ff530) in __asan_memcpy
```

![ASan stack](images/acpica-iasl-dtparse-dttrim-heap-overflow-03-asan-head.png)
![ASan summary](images/acpica-iasl-dtparse-dttrim-heap-overflow-04-asan-summary.png)

## Root cause

**Location:** `source/compiler/dtio.c` — `DtParseLine()`, `DtTrim()` (`DtParseLine()` / `DtTrim()`)

`DtParseLine()` (`source/compiler/dtio.c:203-242`) sets `Start = LineBuffer`, `End = Colon` and scans the field name:

```c
while (Start < Colon)
{
    if (*Start == '[')
    {
        while (Start < Colon && *Start != ']')
            Start++;
    }
    else if (*Start != ' ')
        break;

    Start++;          /* no matching ']': Start reaches Colon, then +1 */
}

Length = ACPI_PTR_DIFF (End, Start);   /* Colon - (Colon + 1) = -1 */
TmpName = UtLocalCalloc (Length + 1);
memcpy (TmpName, Start, Length);       /* dtio.c:242, size -1 -> 0xffffffff */
```

A field name such as `[abc` followed by a colon makes `Start = Colon + 1`, so the length is -1 and the `size_t` conversion turns `memcpy()` into a 4294967295-byte out-of-bounds read. `DtTrim()` (`dtio.c:85-155`) has two boundary bugs: `End = String + strlen(String) - 1` points before the allocation for empty/newline-only input, and quote removal can make `Start > End` for a single quote; the resulting negative `Length` is passed to `memcpy()` at `dtio.c:150`. The upstream #1091 fix only added `if (End <= Start) return AE_OK;` to the value branch, so all three PoCs still crash the pinned commit.

## Impact

Confidentiality: None (the over-read bytes are only used for length calculation/copy and are not returned to the user). Integrity: None. Availability: High (the iasl process aborts under ASan and crashes without a sanitizer). Attack vector is local file parsing and requires the victim to open a crafted `.asl` file/template. CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H = 5.5 (Medium).

## Workaround

Do not run iasl on untrusted `.asl` sources or ACPI table templates. In CI or services, restrict inputs with an allowlist and isolate the iasl process (resource limits, sandbox).

## Fix

After the bracket scan in the name branch of `DtParseLine()`, verify `Start <= Colon` and reject the line otherwise. In `DtTrim()`, handle `strlen(String) == 0` before computing `End`, and re-check `Start <= End` after quote removal; return an empty string when the length is negative. The #1091 fix should be extended to the name branch and `DtTrim()`, with these three PoCs as regression tests.

## References

- Issue #1091: https://github.com/open-acpica/acpica/issues/1091
- Issue #386: https://github.com/open-acpica/acpica/issues/386
- Issue #421: https://github.com/open-acpica/acpica/issues/421
- Fix commit 0b40ea7c: https://github.com/open-acpica/acpica/commit/0b40ea7c
- Repository: https://github.com/open-acpica/acpica
- CWE-125: https://cwe.mitre.org/data/definitions/125.html
