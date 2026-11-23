# GNU LibreDWG 0.14.9126 (commit 00472304) — NULL Pointer Dereference in dwg_fixup_viewport_ids

## Summary

GNU LibreDWG is affected by a NULL pointer dereference in the DWG parser. In `dwg_fixup_viewport_ids` (src/dwg.c:395:60) the post-decode fixup pass dereferences `obj->tio.entity` for every object whose fixed type is `DWG_TYPE_VIEWPORT`, without checking that the pointer is non-NULL. The R2004 handle-section prescan registers such a VIEWPORT slot with `fixedtype`/`name` set but with `supertype` left at the zero value of its enum (which is `DWG_SUPERTYPE_ENTITY`) and with `tio.entity` never allocated; when the full decode of that slot aborts early with a non-critical error, `dwg_read_file()` still runs the fixup and the process dies with SIGSEGV on a READ access at address 0x8. The defect was found by AFL++ fuzzing and is reported here as a single, self-contained issue; no exploit beyond the crash input is provided.

## Affected Product & Version

| Field | Value |
|---|---|
| Vendor | LibreDWG project (GNU LibreDWG) |
| Product | libredwg (dwgread program) |
| Repository | https://github.com/LibreDWG/libredwg |
| Affected versions | up to git commit 00472304a750fca4696bde31130a6924dc5f0624 (master, dated 2026-11-18), program reports `0.14.9126_dirty`; older releases not tested |
| Platform | x86_64 Linux (Debian bookworm container `r-hunter`), static AFL++/AddressSanitizer-instrumented build (gcc, -fsanitize=address) |

## Component

| Field | Value |
|---|---|
| File / function | `dwg_fixup_viewport_ids` — src/dwg.c:395:60 (fixup pass called from `dwg_read_file`, src/dwg.c:502) |
| Crash site | SEGV (READ) on unknown address 0x000000000008 |
| Triggering program | `dwgread -v9 <crafted.dwg>` |

## Vulnerability Type (CWE)

**CWE-476: NULL Pointer Dereference** (the concrete memory-safety defect).

Secondary, contributing weaknesses: the slot reaches the fixup because the R2004 handle-section prescan leaves a half-registered object behind (CWE-20 Improper Input Validation on the object's MS size field, which makes the full decode abort with `DWG_ERR_VALUEOUTOFBOUNDS`), and the fixup ignores the presence of that abort (CWE-252 Unchecked Return Value style omission). The reported class is CWE-476 because that is what the program actually does at the crash site.

## Root Cause

**Location:** `src/dwg.c:395` in `dwg_fixup_viewport_ids`, called from `dwg_read_file` at `src/dwg.c:502`.

`dwg_fixup_viewport_ids()` walks every object in the decoded `dwg->object[]` array and, for any object with `obj->supertype == DWG_SUPERTYPE_ENTITY` and `obj->fixedtype == DWG_TYPE_VIEWPORT`, dereferences the entity pointer without a NULL check:

```c
static void
dwg_fixup_viewport_ids (Dwg_Data *restrict dwg)
{
  BITCODE_BL i;
  BITCODE_RS last_id = 0;
  for (i = 0; i < dwg->num_objects; i++)
    {
      Dwg_Object *obj = &dwg->object[i];
      if (obj->supertype == DWG_SUPERTYPE_ENTITY
          && obj->fixedtype == DWG_TYPE_VIEWPORT)
        {
          Dwg_Entity_VIEWPORT *_obj = obj->tio.entity->tio.VIEWPORT; /* dwg.c:395 — no NULL check */
```

The half-initialized object state is produced by the R2004 handle-section prescan. `read_2004_section_handles()` (src/decode.c:2739) calls `dwg_decode_add_object()` with `prescan_objects == 1`, and that branch (src/decode.c, the `if (prescan_objects == 1)` block) sets only `obj->fixedtype = (Dwg_Object_Type)obj->type;` and `obj->name = (char *)dwg_type_name (obj->fixedtype);` and returns before any `dwg_setup_*` call. Two facts make such a slot indistinguishable from a genuine VIEWPORT entity for the fixup loop:

1. `DWG_SUPERTYPE_ENTITY` is the **zero value** of the supertype enum (include/dwg.h: `typedef enum DWG_OBJECT_SUPERTYPE { DWG_SUPERTYPE_ENTITY, DWG_SUPERTYPE_OBJECT }`), so a freshly zeroed object slot satisfies `obj->supertype == DWG_SUPERTYPE_ENTITY` without anything ever setting it.
2. `obj->tio.entity` stays NULL because the prescan never runs `dwg_setup_VIEWPORT()`, which is the only place that allocates it.

When the subsequent full decode of that slot aborts early — in the PoC the crafted object carries a bogus MS size field (`obj->size = 760266103`, larger than the section), so `dwg_decode_add_object()` takes the "Invalid object size ... Would overflow" path, decrements `num_objects` and returns `DWG_ERR_VALUEOUTOFBOUNDS` (64) — the decode still finishes with a non-critical error (`DWG_ERR_CRITICAL` is 128), and `dwg_read_file()` proceeds to the fixup at dwg.c:502. The loop reaches object #1288 of 10751 and dereferences NULL.

Runtime confirmation (gdb, ASan build, crash input loaded):

- Faulting instruction: `mov 0x8(%rdx),%rsi` with `rdx = 0` — a load at NULL + 8; `ptype/o Dwg_Object_Entity` confirms `tio` sits at offset 8, so address 0x8 is `entity->tio` read from a NULL entity.
- Object #1288: `type = 34` (= `DWG_TYPE_VIEWPORT`, 0x22), `supertype = DWG_SUPERTYPE_ENTITY` (i.e. 0), `fixedtype = DWG_TYPE_VIEWPORT`, `tio.entity = 0x0`, `name = "VIEWPORT"` (the prescan-set static string), handle value 1821.
- Neighbor object #1287 (`DWG_TYPE_BODY`) is a normally decoded entity with a valid `tio.entity` (0x612000078c40), confirming the defect is isolated to the half-registered slot.
- Other passes over the object array already guard against exactly this state (decode.c:6599 and decode.c:6881 both check `|| !obj->tio.entity`); the fixup does not.

![Terminal screenshot: dwgread -v9 on the crafted DWG, full ASan report — SEGV READ at 0x000000000008, stack dwg.c:395:60 dwg_fixup_viewport_ids <- dwg.c:502 dwg_read_file <- main](images/libredwg-viewport-02-crash-asan.png)

## Proof of Concept

### Prerequisites

- A libredwg build at (or near) commit 00472304a750fca4696bde31130a6924dc5f0624 with the program `dwgread`.
- The victim (human or automated service) processes the crafted DWG file with that program; ASan is not required (a plain build crashes with the same NULL dereference).
- The crash input is attached as `crash-input.bin`; a clean file (`negative-control.bin`, upstream `test-data/2018/Spline.dwg`) is attached as the negative control.

### Steps to Reproduce

1. Show the tool version: `dwgread --version` reports `dwgread 0.14.9126_dirty`.

![Terminal screenshot: dwgread --version in the r-hunter container shows 0.14.9126_dirty](images/libredwg-viewport-01-env-version.png)

2. Trigger the crash with `dwgread -v9` on the attached crash input (ASAN_OPTIONS as below): the process dies with `SEGV on unknown address 0x000000000008` in `dwg_fixup_viewport_ids` (full ASan report shown in the screenshot above, right after the Root Cause section).

Verbatim ASan report of that run:

```
Reading DWG file /lh/tmp/poc-export4/lrw-viewport/crash-input.bin
AddressSanitizer:DEADLYSIGNAL
=================================================================
==1774945==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000008 (pc 0x561712a6925e bp 0x7ffd62045cd0 sp 0x7ffd62045ae0 T0)
==1774945==The signal is caused by a READ memory access.
==1774945==Hint: address points to the zero page.
    #0 0x561712a6925e in dwg_fixup_viewport_ids /lh/libredwg/src/src/dwg.c:395:60
    #1 0x561712a6925e in dwg_read_file /lh/libredwg/src/src/dwg.c:502:3
    #2 0x561712a6600c in main /lh/libredwg/src/programs/dwgread.c
    #3 0x7f2638712d8f in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16
    #4 0x7f2638712e3f in __libc_start_main csu/../csu/libc-start.c:392:3
    #5 0x5617129a7624 in _start (/lh/libredwg/src/programs/dwgread+0x283624) (BuildId: d473115ff4500834942fdba86e6702b4f34b7a55)

AddressSanitizer can not provide additional info.
SUMMARY: AddressSanitizer: SEGV /lh/libredwg/src/src/dwg.c:395:60 in dwg_fixup_viewport_ids
==1774945==ABORTING
```

3. Negative control: the clean upstream test file `test-data/2018/Spline.dwg` (renamed `negative-control.bin`) parses to completion under the identical ASAN_OPTIONS and the same command line; the run prints `SUCCESS 0x0` and exits normally.

![Terminal screenshot: dwgread -v9 on negative-control.bin parses cleanly, output ends with SUCCESS 0x0](images/libredwg-viewport-03-negative-control.png)

### Commands (as run in the evidence container; ASAN_OPTIONS identical for all runs)

```
ASAN_OPTIONS=abort_on_error=0:symbolize=1:detect_leaks=0:allocator_may_return_null=1:print_legend=0:malloc_context_size=0
```

```
ssh patchHunter docker exec r-hunter /lh/libredwg/src/programs/dwgread --version
```

```
ssh patchHunter docker exec r-hunter env ASAN_OPTIONS=abort_on_error=0:symbolize=1:detect_leaks=0:allocator_may_return_null=1:print_legend=0:malloc_context_size=0 /lh/libredwg/src/programs/dwgread -v9 /lh/tmp/poc-export4/lrw-viewport/crash-input.bin
```

```
ssh patchHunter docker exec r-hunter env ASAN_OPTIONS=abort_on_error=0:symbolize=1:detect_leaks=0:allocator_may_return_null=1:print_legend=0:malloc_context_size=0 /lh/libredwg/src/programs/dwgread -v9 /lh/tmp/poc-export4/lrw-strlen/negative-control.bin
```

### Expected vs Actual

- Expected: libredwg parses the file, or rejects it with a non-critical error (`DWG_ERR_VALUEOUTOFBOUNDS` etc.) and exits gracefully.
- Actual: SIGSEGV READ at address 0x8 in `dwg_fixup_viewport_ids` (src/dwg.c:395:60), reached from `dwg_read_file` (src/dwg.c:502).

### PoC files (attachments, byte-identical to the files used for the screenshots)

| File | SHA-256 | Size | Source |
|---|---|---|---|
| crash-input.bin | 48945366f40c1f300edba7ebd37a0b6b84064405d567bbd1b72e7d4490201f66 | 575488 bytes | AFL crash id:002142, verbose lane |
| negative-control.bin | 5b26288f75649b9fa6a4ec2346b0d3f0442009ef5bac867dcf460e940a372a15 | 27661 bytes | clean upstream test-data/2018/Spline.dwg |

## Impact

- Confidentiality: None — the program reads from the NULL page and faults; no data is disclosed.
- Integrity: None — no attacker-controlled data is written out of bounds; the process dies on the NULL page.
- Availability: High — deterministic SIGSEGV of the parsing program on a single crafted file, in ASan and plain builds alike (NULL dereference), i.e. a full denial of service for any service that parses untrusted DWG input with libredwg.
- Scope: memory corruption (NULL pointer dereference). No code-execution primitive is demonstrated or claimed; memory-safety defects must conservatively be treated as potentially more than denial of service.



## References

- Source repository: https://github.com/LibreDWG/libredwg
- Upstream security policy (SECURITY.md, verified accessible 2026-11-23): report by email to the maintainer or, preferred, via https://github.com/LibreDWG/libredwg/security/advisories (can generate a CVE automatically)
- CWE-476 NULL Pointer Dereference: https://cwe.mitre.org/data/definitions/476.html
- CVSS v3.1 calculator: https://www.first.org/cvss/calculator/3.1
- Upstream report: [pending publication] (private security advisory draft; no public issue exists for this code site as of 2026-11-23 — the GitHub issue search for `dwg_fixup_viewport_ids` in repo:LibreDWG/libredwg returns 0 results)
- Vendor advisory: [none]


