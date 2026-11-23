# GNU LibreDWG 0.14.9126 (commit 00472304) — NULL Pointer Write in dwg_decode_TABLECONTENT_private

## Summary

GNU LibreDWG is affected by a NULL pointer write in the DWG parser. When decoding a TABLECONTENT object, `dwg_decode_TABLECONTENT_private` (src/dwg2.spec:484:3) allocates the per-row cell array through the unchecked `_REPEAT_C` macro family (src/dec_macros.h:1820-1824), which neither sanity-checks the attacker-controlled element count nor checks the result of `calloc()`. A row declaring `num_cells = 891311392` makes the decoder request 891311392 × sizeof(Dwg_TableCell) = 370785539072 bytes (~345.5 GiB); `calloc()` returns NULL and the first cell field (the `flag` field at offset 0 of the struct) is then written through that NULL pointer, producing a SIGSEGV on a WRITE access at address 0x0. The defect was found by AFL++ fuzzing and is reported here as a single, self-contained issue; no exploit beyond the crash input is provided.

## Affected Product & Version

| Field | Value |
|---|---|
| Vendor | LibreDWG project (GNU LibreDWG) |
| Product | libredwg (dwg2SVG program) |
| Repository | https://github.com/LibreDWG/libredwg |
| Affected versions | up to git commit 00472304a750fca4696bde31130a6924dc5f0624 (master, dated 2026-11-18), program reports `0.14.9126_dirty`; older releases not tested |
| Platform | x86_64 Linux (Debian bookworm container `r-hunter`), static AFL++/AddressSanitizer-instrumented build (gcc, -fsanitize=address) |

## Component

| Field | Value |
|---|---|
| File / function | `dwg_decode_TABLECONTENT_private` — src/dwg2.spec:484:3 (macro `TABLECONTENTs_fields`, expanded from src/dwg2.spec:306-478; allocation site src/dwg2.spec:344) |
| Crash site | SEGV (WRITE) on unknown address 0x000000000000 |
| Triggering program | `dwg2SVG <crafted.dwg>` |

## Vulnerability Type (CWE)

**CWE-476: NULL Pointer Dereference** (the concrete memory-safety defect: a write through a NULL pointer).

More precisely, the NULL pointer is the unchecked return value of `calloc()` (CWE-690 Unchecked Return Value to NULL Pointer Dereference), which is reached because the repeat count taken from the file is never validated against the remaining input (CWE-20 Improper Input Validation / CWE-400 Uncontrolled Resource Consumption). The reported class is CWE-476 because that is the memory-safety outcome observable in the crash; the checked repeat macros elsewhere in the same decoder exist precisely to prevent it.

## Root Cause

**Location:** `src/dwg2.spec:344` (`REPEAT2_C (row.num_cells, row.cells, Dwg_TableCell)`), expanded inside `TABLECONTENTs_fields` at `src/dwg2.spec:484` in `dwg_decode_TABLECONTENT_private`.

The TABLECONTENT fields macro allocates each row's cell array through the **unchecked** repeat variant:

```c
      FIELD_BL (row.num_cells, 90);                       /* src/dwg2.spec:343 — attacker-controlled count */
      REPEAT2_C (row.num_cells, row.cells, Dwg_TableCell) /* src/dwg2.spec:344 */
```

`REPEAT2_C` maps to `_REPEAT_C` (src/dec_macros.h:1854 -> 1820-1824):

```c
#define _REPEAT_C(times, name, type, idx)                                     \
  if (_obj->times > 0)                                                        \
    _obj->name = (type *)calloc (_obj->times, sizeof (type));                 \
  for (rcount##idx = 0; rcount##idx < (BITCODE_BL)_obj->times; rcount##idx++)
```

Unlike the checked variants (`_REPEAT`, which prepends `REPEAT_CHKCOUNT_LVAL`, src/dec_macros.h:1762), `_REPEAT_C` performs no count sanity check (the checked variants reject when `times * min(sizeof(type),32) > AVAIL_BITS(dat)` or `times > 0xc0000000/sizeof(type)`) and no NULL check on the calloc result (the checked variants `return DWG_ERR_OUTOFMEM`).

In the PoC, `row[0].num_cells = 891311392`, so the decoder requests `891311392 * sizeof(Dwg_TableCell) = 891311392 * 416 = 370785539072` bytes (~345.5 GiB). With `allocator_may_return_null=1` calloc returns NULL (with the option off, the same allocation instead aborts with `allocator is out of memory trying to allocate 0x56548a5400 bytes` — gdb resolves the failing call to dwg2.spec:484). The loop then writes the first cell field, `SUB_FIELD_BL (cell,flag, 90)`; `flag` sits at offset 0 of `Dwg_TableCell` (ptype/o confirmed; the struct has no parent member), so the store compiles to `mov %eax,(%rdi)` with `rdi = 0` and `eax = 82` (the flag value read from the file): a 4-byte WRITE to address 0x0. At the fault the outer row array itself is healthy (`num_rows = 160`, `rows = 0x62f000000400`); only the NULL `cells` pointer is dereferenced.

![Terminal screenshot: dwg2SVG on the crafted DWG, full ASan report — SEGV WRITE at 0x000000000000, stack dwg2.spec:484:3 dwg_decode_TABLECONTENT_private <- dwg2.spec:482 dwg_decode_TABLECONTENT <- classes.inc:426 dwg_decode_variable_type <- decode.c:6217 <- read_2004_section_handles <- decode_R2004 <- dwg_read_file <- main dwg2SVG.c](images/libredwg-tablecontent-02-crash-asan.png)

## Proof of Concept

### Prerequisites

- A libredwg build at (or near) commit 00472304a750fca4696bde31130a6924dc5f0624 with the program `dwg2SVG`.
- The victim (human or automated service) processes the crafted DWG file with that program; ASan is not required (a plain build crashes with the same NULL write, and with a hardened allocator the same input aborts the allocation).
- The crash input is attached as `crash-input.bin`; a clean file (`negative-control.bin`, upstream `test-data/2018/Spline.dwg`) is attached as the negative control.

### Steps to Reproduce

1. Show the tool version: `dwgread --version` reports `dwgread 0.14.9126_dirty` (same build as the `dwg2SVG` binary).

![Terminal screenshot: dwgread --version in the r-hunter container shows 0.14.9126_dirty](images/libredwg-tablecontent-01-env-version.png)

2. Trigger the crash with `dwg2SVG` on the attached crash input (ASAN_OPTIONS as below): the process dies with `SEGV on unknown address 0x000000000000` caused by a WRITE memory access in `dwg_decode_TABLECONTENT_private` (full ASan report shown in the screenshot above, right after the Root Cause section).

Verbatim ASan report of that run:

```
AddressSanitizer:DEADLYSIGNAL
=================================================================
==1814366==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x55896dd206f2 bp 0x7fff69059510 sp 0x7fff69059420 T0)
==1814366==The signal is caused by a WRITE memory access.
==1814366==Hint: address points to the zero page.
    #0 0x55896dd206f2 in dwg_decode_TABLECONTENT_private /lh/libredwg/src/src/./dwg2.spec:484:3
    #1 0x55896dd1a387 in dwg_decode_TABLECONTENT /lh/libredwg/src/src/./dwg2.spec:482:1
    #2 0x55896dc376f3 in dwg_decode_variable_type /lh/libredwg/src/src/./classes.inc:426:3
    #3 0x55896dc20986 in dwg_decode_add_object /lh/libredwg/src/src/decode.c:6217:25
    #4 0x55896dba040b in read_2004_section_handles /lh/libredwg/src/src/decode.c:2739:19
    #5 0x55896dba040b in decode_R2004 /lh/libredwg/src/src/decode.c:3852:12
    #6 0x55896db92e51 in dwg_decode /lh/libredwg/src/src/decode.c
    #7 0x55896db4065a in dwg_read_file /lh/libredwg/src/src/dwg.c:489:11
    #8 0x55896db25d25 in main /lh/libredwg/src/programs/dwg2SVG.c:1437:11
    #9 0x7f2bb5d4cd8f in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16
    #10 0x7f2bb5d4ce3f in __libc_start_main csu/../csu/libc-start.c:392:3
    #11 0x55896da67624 in _start (/lh/libredwg/src/programs/dwg2SVG+0x205624) (BuildId: b0a3318d2c9bef6f86374e5ee87c56e12a28f8ae)

AddressSanitizer can not provide additional info.
SUMMARY: AddressSanitizer: SEGV /lh/libredwg/src/src/./dwg2.spec:484:3 in dwg_decode_TABLECONTENT_private
==1814366==ABORTING
```

3. Negative control: the clean upstream test file `test-data/2018/Spline.dwg` (renamed `negative-control.bin`) is converted by the same `dwg2SVG` binary without any crash — the run completes and the SVG output is produced (741 bytes), which proves the crash is specific to the crafted input and not to the tool or the environment.

![Terminal screenshot: dwg2SVG on negative-control.bin completes and writes the SVG output, no crash](images/libredwg-tablecontent-03-negative-control.png)

### Commands (as run in the evidence container; ASAN_OPTIONS identical for all runs)

```
ASAN_OPTIONS=abort_on_error=0:symbolize=1:detect_leaks=0:allocator_may_return_null=1:print_legend=0:malloc_context_size=0
```

```
ssh patchHunter docker exec r-hunter /lh/libredwg/src/programs/dwgread --version
```

```
ssh patchHunter docker exec r-hunter env ASAN_OPTIONS=abort_on_error=0:symbolize=1:detect_leaks=0:allocator_may_return_null=1:print_legend=0:malloc_context_size=0 /lh/libredwg/src/programs/dwg2SVG /lh/tmp/poc-export4/lrw-tablecnt/crash-input.bin
```

```
ssh patchHunter "docker exec r-hunter env ASAN_OPTIONS=abort_on_error=0:symbolize=1:detect_leaks=0:allocator_may_return_null=1:print_legend=0:malloc_context_size=0 /lh/libredwg/src/programs/dwg2SVG /lh/tmp/poc-export4/lrw-strlen/negative-control.bin > /tmp/lrw_neg_tablecnt.svg"
```

```
ssh patchHunter ls -l /tmp/lrw_neg_tablecnt.svg
```

### Expected vs Actual

- Expected: libredwg parses the file, or rejects it with a non-critical error (`DWG_ERR_VALUEOUTOFBOUNDS` etc.) and exits gracefully.
- Actual: SIGSEGV WRITE at address 0x0 in `dwg_decode_TABLECONTENT_private` (src/dwg2.spec:484:3), reached from `dwg_decode_TABLECONTENT` (src/dwg2.spec:482) and `dwg_decode_variable_type` (src/classes.inc:426).

### PoC files (attachments, byte-identical to the files used for the screenshots)

| File | SHA-256 | Size | Source |
|---|---|---|---|
| crash-input.bin | 4b19357b8a068ddc2e8de6262200716dfdb173418fbba535d4c5cb68d224a740 | 187890 bytes | AFL crash id:000202, svg lane |
| negative-control.bin | 5b26288f75649b9fa6a4ec2346b0d3f0442009ef5bac867dcf460e940a372a15 | 27661 bytes | clean upstream test-data/2018/Spline.dwg |

## Impact

- Confidentiality: None — no data is disclosed.
- Integrity: None — the write targets the NULL page only, which faults immediately; no attacker-controlled data is written out of bounds.
- Availability: High — deterministic SIGSEGV of the parsing program on a single crafted file (in ASan and plain builds alike; with a hardened allocator the same input aborts on the ~345.5 GiB allocation attempt), i.e. a full denial of service for any service that parses untrusted DWG input with libredwg.
- Scope: memory corruption (write through a NULL pointer, driven by an unvalidated count and an unchecked allocation result). No code-execution primitive is demonstrated or claimed; memory-safety defects must conservatively be treated as potentially more than denial of service.


## References

- Source repository: https://github.com/LibreDWG/libredwg
- Upstream security policy (SECURITY.md, verified accessible 2026-11-23): report by email to the maintainer or, preferred, via https://github.com/LibreDWG/libredwg/security/advisories (can generate a CVE automatically)
- CWE-476 NULL Pointer Dereference: https://cwe.mitre.org/data/definitions/476.html
- CWE-690 Unchecked Return Value to NULL Pointer Dereference: https://cwe.mitre.org/data/definitions/690.html
- CVSS v3.1 calculator: https://www.first.org/cvss/calculator/3.1
- Upstream report: [pending publication] (private security advisory draft; no public issue exists for this code site as of 2026-11-23 — the GitHub issue search for `dwg_decode_TABLECONTENT` in repo:LibreDWG/libredwg returns 0 results)
- Vendor advisory: [none]

