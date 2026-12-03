# rizin-utf8-codepoint-out-of-bounds-read

| Field | Value |
|---|---|
| Vendor | RizinOrg |
| Product | rizin |
| Affected version | commit `9935851e391ab4a5f14becccca1835b993012114` (rizin 0.10.0, 2026-11-26) |
| Component | `librz/util/str.c` — `rz_str_utf8_codepoint()`, `rz_str_char_fullwidth()`, `rz_str_utf8_cols()` |
| Vulnerability type | CWE-125: Out-of-bounds Read |
| Discovered | 2026-11-27 |
| Reported at | [pending: coordinated disclosure] |
| Fix commit | [unfixed] PR #1622 (2021-09-08) changed only the caller; the radare2 `e540f819` function-level fix was never ported |

## Summary

`rz-bin -I` prints binary information through `rz_table_tostring()`, which measures columns with `rz_str_utf8_cols()`. For each non-continuation byte that function calls `rz_str_char_fullwidth(s + i, 4)`, which calls `rz_str_utf8_codepoint(s, left)`. `left` is the number of bytes left in the buffer, but the 2/3/4-byte branches test `left >= 1`, `left >= 2` and `left >= 3` instead of `left > 1/2/3`. When `left` is exactly 1/2/3 and the first byte is the corresponding UTF-8 lead byte, the function reads `s+1`/`s+2`/`s+3` past the NUL-terminated string allocation (g02/g04). A crafted binary file triggers the over-read via `rz-bin -I`.

## Affected versions

Affected: commit `9935851e391ab4a5f14becccca1835b993012114` (2026-11-26, rizin 0.10.0). rizin PR #1622 (2021-09-08) only changed the caller from `rz_str_char_fullwidth(str + i, 4)` to `rz_str_char_fullwidth(str + i, chlen)`; it did not fix `rz_str_utf8_codepoint()`. radare2 `e540f819` (PR #20507, 2022-07-29) changed `left >= 1/2/3` to `left > 1/2/3`, but that fix was never ported to rizin. Verified on Ubuntu 22.04.5 LTS x86_64 with AFL++ afl-clang-fast 14.0.0 and AddressSanitizer.

## Reproduction

### Build

The analysis used the prebuilt AFL++/AddressSanitizer binary from the BATCH3 fuzzing
campaign (built at the pinned commit on Ubuntu 22.04.5 LTS x86_64 with AFL++ 5.04a `afl-clang-fast`
14.0.0, `-O1 -g -fno-omit-frame-pointer`, `AFL_USE_ASAN=1`). The delivered
`rz-bin.tar.xz` contains this exact binary; no rebuild is required. The recorded build
configuration and the binary hash are listed in `poc/meta.txt` and
`poc/SHA256SUMS.txt`.

### Run

```bash
cd cnvd
export ASAN_OPTIONS=abort_on_error=1:symbolize=1:detect_leaks=0:allocator_may_return_null=1
tar -xJf rz-bin.tar.xz
chmod +x rz-bin-pkg/bin/rz-bin
./rz-bin-pkg/bin/rz-bin -v
./rz-bin-pkg/bin/rz-bin -I poc.orig
./rz-bin-pkg/bin/rz-bin -I clean.elf
```

![Trigger terminal, ASan report visible](images/rizin-utf8-codepoint-heap-overflow-02-trigger.png)

### Sanitizer output

```text
==3341989==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6030000991ad at pc 0x7fc0bbfcba15 bp 0x7fffbff48e40 sp 0x7fffbff48e38
READ of size 1 at 0x6030000991ad thread T0
    #0 0x7fc0bbfcba14 in rz_str_utf8_codepoint /lh/rizin/src/build/../librz/util/str.c
    #1 0x7fc0bbfcba14 in rz_str_char_fullwidth /lh/rizin/src/build/../librz/util/str.c:2366:21
    #2 0x7fc0bbfcee7c in rz_str_utf8_cols /lh/rizin/src/build/../librz/util/str.c:2818:8
    #3 0x7fc0bc0079ec in table_strbuf_append_col_aligned /lh/rizin/src/build/../librz/util/table.c:748:13
    #4 0x7fc0bc006fa4 in rz_table_tosimplestring /lh/rizin/src/build/../librz/util/table.c:873:10
    #5 0x7fc0bc005073 in rz_table_tostring /lh/rizin/src/build/../librz/util/table.c:826:9
    #6 0x7fc0b85e800f in add_footer /lh/rizin/src/build/../librz/core/cbin.c:281:13
    #7 0x7fc0b85e114a in rz_core_bin_print /lh/rizin/src/build/../librz/core/cbin.c:338:4
    #8 0x7fc0bc477535 in rz_main_rz_bin /lh/rizin/src/build/../librz/main/rz-bin.c:1311:2
    #9 0x561c4a6db152 in main /lh/rizin/src/build/../binrz/rz-bin/rz-bin.c:8:12
    #10 0x7fc0bba32d8f in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16
    #11 0x7fc0bba32e3f in __libc_start_main csu/../csu/libc-start.c:392:3
    #12 0x561c4a61d584 in _start (/opt/cnvd-utf8/cnvd/rz-bin-pkg/bin/rz-bin+0x20584) (BuildId: b73136c38b001fc039346e3399dd646db529b8f9)

0x6030000991ad is located 0 bytes to the right of 29-byte region [0x603000099190,0x6030000991ad)
allocated by thread T0 here:
    #0 0x561c4a68add3 in __interceptor_strdup (/opt/cnvd-utf8/cnvd/rz-bin-pkg/bin/rz-bin+0x8ddd3) (BuildId: b73136c38b001fc039346e3399dd646db529b8f9)
    #1 0x7fc0bbfbc650 in rz_str_dup /lh/rizin/src/build/../librz/util/str.c:1003:15
SUMMARY: AddressSanitizer: heap-buffer-overflow /lh/rizin/src/build/../librz/util/str.c in rz_str_utf8_codepoint
```

![ASan stack](images/rizin-utf8-codepoint-heap-overflow-03-asan-head.png)
![ASan summary](images/rizin-utf8-codepoint-heap-overflow-04-asan-summary.png)

## Root cause

**Location:** `librz/util/str.c` — `rz_str_utf8_codepoint()`, `rz_str_char_fullwidth()`, `rz_str_utf8_cols()` (`rz_str_utf8_codepoint()`)

`librz/util/str.c:2358-2368`:

```c
RZ_API size_t rz_str_utf8_codepoint(const char *s, size_t left) {
    if ((*s & 0x80) != 0x80) {
        return 0;
    } else if ((*s & 0xe0) == 0xc0 && left >= 1) {   /* 2-byte needs left > 1 */
        return ((*s & 0x1f) << 6) + (*(s + 1) & 0x3f);
    } else if ((*s & 0xf0) == 0xe0 && left >= 2) {   /* 3-byte needs left > 2 */
        return ((*s & 0xf) << 12) + ((*(s + 1) & 0x3f) << 6) + (*(s + 2) & 0x3f);
    } else if ((*s & 0xf8) == 0xf0 && left >= 3) {   /* 4-byte needs left > 3 */
        return ((*s & 0x7) << 18) + ((*(s + 1) & 0x3f) << 12)
             + ((*(s + 2) & 0x3f) << 6) + (*(s + 3) & 0x3f);
    }
    return 0;
}
```

`rz_str_utf8_cols()` (`str.c:2812-2825`) calls `rz_str_char_fullwidth(s + i, 4)` for every non-continuation byte, so `left` is always 4 and every multi-byte branch believes there are enough bytes. Once the NUL-terminated string ends, `s+1`/`s+2`/`s+3` can be past the allocation. g02 takes the 2-byte branch and reads `s+1`; g04 takes the 3-byte branch and reads `s+2`; ASan reports a 1-byte read past a 29-byte allocation. PR #1622 replaced the constant 4 at the caller with `chlen`, but `rz_str_utf8_codepoint()` still over-reads when `left` is exactly 1/2/3, so the fix is incomplete.

## Impact

Confidentiality: None (the over-read bytes are only used for width calculation and are not returned directly). Integrity: None. Availability: High (ASan abort; crash without a sanitizer). Local file parsing requiring the victim to analyze a crafted binary with `rz-bin -I`. CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H = 5.5 (Medium).

## Workaround

Do not analyze untrusted binaries with `rz-bin -I`; run rizin tools in an isolated environment.

## Fix

Change the 2/3/4-byte branch conditions in `rz_str_utf8_codepoint()` to `left > 1`, `left > 2` and `left > 3`, and check for the NUL before reading `s+1`/`s+2`/`s+3`; port the radare2 `e540f819` change. The caller `rz_str_utf8_cols()` should pass the real remaining length rather than the constant 4.

## References

- rizin PR #1622: https://github.com/rizinorg/rizin/pull/1622
- radare2 PR #20507 / e540f819: https://github.com/radareorg/radare2/pull/20507
- Repository: https://github.com/rizinorg/rizin
- CWE-125: https://cwe.mitre.org/data/definitions/125.html

