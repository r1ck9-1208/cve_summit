# LibreDWG 0.14.9126_dirty — Heap Use-After-Free in `read_2004_compressed_section`

## Summary

LibreDWG 0.14.9126_dirty (commit `00472304a750fca4696bde31130a6924dc5f0624`) is affected by a heap use-after-free (CWE-416) in the R2004 section-map decoder `read_2004_compressed_section()` (`src/decode.c:2215`). A crafted R2004-family DWG file makes the decoder read an 8-byte field of a `Dwg_Section` structure that has already been freed, because the shared `dwg->header.section` array is `realloc`'ed (and therefore moved) while `section_info[].sections[]` still holds interior pointers into it. Opening the file with any LibreDWG tool that decodes R2004+ files (`dwg2SVG`, `dwgread`, `dwg2dxf`, …) crashes the process; the value read from the freed memory is then used as a section offset.

This is an **incomplete fix of GHSA-6xx6-g44h-929j (and of the earlier GHSA-qg2f-8389-w95j) in the same function**: both of those advisories are already fixed in the tested build, yet the same function still contains this third, independent memory-safety defect.

## Affected Product

| Field | Value |
|---|---|
| Vendor | LibreDWG project (maintainer: Reini Urban) |
| Product | LibreDWG |
| Affected versions | all builds containing commit `b2b582f0bd5078e82d267b9f0a8ab0ee19973bbf` (2026-10-29): tags `0.14.9200`, `0.14.9211` (latest release) and `master` as of 2026-11-23; tested on `0.14.9126_dirty` @ `00472304a750fca4696bde31130a6924dc5f0624` |
| Component | `src/decode.c`, `read_2004_compressed_section()` (R2004+ section map decoder) |
| Platform | Linux x86_64, static build with AddressSanitizer; the defect itself is platform independent |
| Vulnerability type | CWE-416: Use After Free |

## Component

```text
src/decode.c
  add_section()                    decode.c:1443   (realloc of the shared section array)
  read_R2004_section_map()        decode.c:1510   (builds the array)
  read_R2004_section_info()        decode.c:1761   (stores interior pointers into it)
  read_2004_compressed_section()   decode.c:2057   (the use after free, decode.c:2215)
  read_2004_section_template()     decode.c:3432   (the call that moves the array, decode.c:2112)
  read_2004_section_acds()         decode.c:3496   (the call that reads the freed memory)
```

## Vulnerability Type (CWE)

CWE-416: Use After Free — heap-use-after-free, READ of size 8.

## Root Cause

**Location:** `src/decode.c:2215` (`read_2004_compressed_section`), reached from `read_2004_section_acds` (`src/decode.c:3503`) and `decode_R2004` (`src/decode.c:3866`).

The defect is an **object-lifetime** bug, not an arithmetic one. `dwg->header.section` is a *single* heap block that holds *all* `Dwg_Section` structs of an R2004 file, and `dwg->header.section_info[i].sections[j]` stores **interior pointers** into that block. Whenever the block is `realloc`'ed and relocated, every one of those interior pointers dangles.

The lifecycle, step by step (line numbers from the tested build):

1. `read_R2004_section_map()` (`decode.c:1510`) builds the section page map, calling `add_section()` (`decode.c:1443`) once per entry. `add_section()` grows the single array with `dwg->header.section = (Dwg_Section *)realloc (dwg->header.section, sizeof (Dwg_Section) * (dwg->header.num_sections + 1));` (`decode.c:1452`). This is the allocation site AddressSanitizer reports as "previously allocated by thread T0 here" (`decode.c:1573` → `decode.c:1452`).
2. `read_R2004_section_info()` (`decode.c:1761`) then decodes the section info and stores, for every page, a pointer *into* that array: `info->sections[j] = find_section (dwg, page.number);` (`decode.c:1966`), where `find_section()` (`decode.c:1430`) returns `&dwg->header.section[i]`.
3. `read_2004_section_template()` (`decode.c:3432`) → `read_2004_compressed_section(..., SECTION_TEMPLATE)` (`decode.c:3437`) takes the "Teigha bug" workaround branch (`decode.c:2100-2115`): when the AppInfo version string is "Teigha" (`is_teigha`, `decode.c:3003`/`decode.c:3009`) and the template section has `num_sections == 0`, `size >= 4` and `unknown == 1`, the code allocates a replacement section with `add_section (dwg)` at **`decode.c:2112`**. `add_section()` reallocs `dwg->header.section` one element larger; the allocator moves the block and **frees the old 1792-byte region** — exactly the region AddressSanitizer reports as "freed by thread T0 here" (`decode.c:2112` → `decode.c:1452` → `__interceptor_realloc`). Only the entry of this very section is re-based (`info->sections[0] = &dwg->header.section[sec_idx];`, `decode.c:2114`); the pointers held by the *other* `section_info` entries are not.
4. `read_2004_section_acds()` (`decode.c:3496`) → `read_2004_compressed_section(..., SECTION_ACDS)` (`decode.c:3503`) is the next section decoded (called at `decode.c:3866`, immediately after the template section at `decode.c:3862`). Its loop (`decode.c:2199`) still uses the pointers captured in step 2 and dereferences them:

```c
      if (!info->sections[i])
        {
          LOG_WARN ("Skip empty section %u %s", i, info->name);
          ...
        }
      address = info->sections[i]->address;   /* decode.c:2215 — use after free */
```

`info->sections[i]` still points into the freed block, so `info->sections[i]->address` reads 8 bytes of freed heap memory.

The numbers line up exactly:

- `sizeof (Dwg_Section)` is 128 bytes and `offsetof (Dwg_Section, address)` is 8 (verified by compiling a probe against the upstream headers).
- The freed region is 1792 bytes = 14 × 128 — it is the `dwg->header.section` array with 14 entries (15 after the template's `add_section()`).
- The faulting address is "392 bytes inside" that region: 392 = 3 × 128 + 8 → element 3 of the *old* array, field `address`. The read is `old_dwg->header.section[3].address`.

GDB on the live crash (breakpoint on `__asan_report_load8`, `dwg2SVG` 0.14.9126_dirty) confirms it; the transcript below is condensed to the relevant lines, the values are verbatim, and the comments are the reporter's annotations:

```text
#1  read_2004_compressed_section (dat=…, dwg=0x55c663558d20 <g_dwg>, …) at decode.c:2215
2215     address = info->sections[i]->address;
info = 0x61b000000f60
i = 0
$1 = "AcDb:AcDsPrototype_1b", '\000' <repeats 42 times>
$2 = SECTION_ACDS
$3 = 1                       # info->num_sections
$5 = (Dwg_Section *) 0x61c000000200    # info->sections[0]  -> stale, points into the freed block
$9 = 15                      # dwg->header.num_sections (after add_section)
$10 = (Dwg_Section *) 0x61c000000880   # dwg->header.section (new, moved block)
$11 = 1312                   # dwg->header.section[3].address
$12 = (Dwg_Section *) 0x61c000000a00   # &dwg->header.section[3]
```

The stale pointer `0x61c000000200` is `freed_region_base (0x61c000000080) + 3 × 128`, i.e. it points at the *old* `dwg->header.section[3]`, while the live array now starts at `0x61c000000880`.

### Trigger conditions

- an R2004-family file (R2004/R2007/R2010/R2013/R2018), i.e. a file that uses the section-page-map format;
- the AppInfo section version string is "Teigha", so that `is_teigha` becomes true;
- the `SECTION_TEMPLATE` section info has `num_sections == 0`, `size >= 4`, `unknown == 1`;
- the section page map is large enough that the `realloc` inside `add_section()` actually relocates the array (14 sections in the PoC);
- at least one later section (here `SECTION_ACDS`, "AcDb:AcDsPrototype_1b") has a `section_info` entry pointing into the moved array.

### Historical context — incomplete fix of GHSA-6xx6-g44h-929j and GHSA-qg2f-8389-w95j

`read_2004_compressed_section()` has been the subject of several security fixes, and both advisories named below are **already fixed in the tested build** — the build still crashes, because those fixes did not cover the lifetime of the section array:

| Advisory | Fix commit(s) | What it fixed | Present in tested build? |
|---|---|---|---|
| `GHSA-qg2f-8389-w95j` | `3d0f9fc2eddb` (2026-07-01) "decode: fix heap-buffer-overflow WRITE in decompress_R2004_section (GHSA-qg2f-8389-w95j)" | `dec.size` was overwritten with the smaller `dec.byte + info->max_decomp_size`, so `bit_chain_alloc_size()` reallocated a *smaller* live buffer while `dec.byte`/`dec.size` kept tracking the larger logical size → OOB **write** | yes — the 64-bit product and the 790 MB cap at `decode.c:2140-2155` are the fix |
| `GHSA-6xx6-g44h-929j` | `fe0f45fd501d` (2026-10-27) "decode: do the R2004 section header bounds check in size_t" ("Fixes GHSA-6xx6-g44h-929j") and `28131d678e41` (2026-10-28) "decode: keep the R2004 section address 64bit" ("Follow-up to GHSA-6xx6-g44h-929j") | the 64-bit section address was truncated to `uint32_t` and `address + 32 > dat->size` wrapped → OOB read of the 32-byte section header | yes — `uint64_t address;` at `decode.c:2201` and the wrap-free check at `decode.c:2216-2223` are the fix |

This report is therefore an **incomplete fix of GHSA-6xx6-g44h-929j (and of the earlier GHSA-qg2f-8389-w95j) in the same function**: the hardening of `read_2004_compressed_section()` against attacker-controlled section metadata was not complete, and a third, independent memory-safety defect — the lifetime of `dwg->header.section` — is still reachable in the very same function on the very same build.

To be precise: this is **not** a bypass of the two fixes above. The 64-bit address check and the decompression-size checks still work as intended, and the PoC does not rely on them. It is a **distinct defect in the same function**, on the same code path, that those fixes never addressed.

The defect was introduced by a *later* upstream commit that is itself a fix for something else: `b2b582f0bd5078e82d267b9f0a8ab0ee19973bbf` (2026-10-29) "free: fix leaks in section_info fixups, BLOCKSCALEACTION, unknown_bits" replaced the standalone `calloc`'ed `Dwg_Section` of the Teigha workaround with `add_section()`, so that the entry would be freed together with `dwg->header.section`. That commit message already notes the hazard: *"A range-based ownership check in dwg_free breaks when encode reallocs header.section first, leaving the old entries dangling."* — the dangling-entry problem was known for the free path, but the decode path (`section_info[].sections[]` → `info->sections[i]->address`) was not adjusted.

Both GHSAs referenced above are, as of 2026-11-23, not visible in the public GitHub advisory database; they are identified here from the upstream commit messages that cite them.

## Proof of Concept

### Prerequisites

- a Linux build of LibreDWG with AddressSanitizer (the reporter used the static ASan build `dwg2SVG 0.14.9126_dirty` @ `00472304a750fca4696bde31130a6924dc5f0624`, 2026-11-18);
- the PoC file `crash-input.bin` (SHA256 `1214dc9c199caee637f318e44824177250fdb6226a817ecafb418b9370c4a42c`, 28832 bytes), produced by AFL++ against `dwg2SVG` (`id:000292,sig:06,src:020990,time:238500143,execs:43334931,op:havoc,rep:2`).

### Steps to Reproduce

1. Check the build under test.

```sh
$ ssh patchHunter docker exec r-hunter /lh/libredwg/src/programs/dwg2SVG --version
dwg2SVG 0.14.9126_dirty
```

![Build under test: dwg2SVG 0.14.9126_dirty](images/libredwg-r2004-uaf-01-env-version.png)

2. Verify the hashes of the PoC input and of the negative control.

```sh
$ ssh patchHunter docker exec r-hunter sha256sum /lh/tmp/poc-export4/lrw-comprsec/crash-input.bin
1214dc9c199caee637f318e44824177250fdb6226a817ecafb418b9370c4a42c  /lh/tmp/poc-export4/lrw-comprsec/crash-input.bin
$ ssh patchHunter docker exec r-hunter sha256sum /lh/tmp/poc-export4/lrw-comprsec/negative-control.bin
3332aff86777e67148830999fe8dc1f98c2a671af988f302a381295cd52cb328  /lh/tmp/poc-export4/lrw-comprsec/negative-control.bin
```

![SHA256 of the PoC input and of the negative control](images/libredwg-r2004-uaf-02-poc-hash.png)

3. Run the decoder on the crafted file.

```sh
$ ssh patchHunter docker exec r-hunter env ASAN_OPTIONS=abort_on_error=0:symbolize=1:detect_leaks=0:allocator_may_return_null=1:print_legend=0:malloc_context_size=0 /lh/libredwg/src/programs/dwg2SVG /lh/tmp/poc-export4/lrw-comprsec/crash-input.bin
```

![AddressSanitizer heap-use-after-free report](images/libredwg-r2004-uaf-03-crash-asan.png)

The report above is the complete output of that command: `heap-use-after-free … READ of size 8`, the faulting frame `#0 read_2004_compressed_section /lh/libredwg/src/src/decode.c:2215:36`, the summary line `SUMMARY: AddressSanitizer: heap-use-after-free /lh/libredwg/src/src/decode.c:2215:36 in read_2004_compressed_section`, and the statement that the address is "392 bytes inside of 1792-byte region".

4. The same run with ASan's default malloc context size, so that the free and allocation stacks are printed in full — this is the stack that proves *who* freed the region.

```sh
$ ssh patchHunter docker exec r-hunter env ASAN_OPTIONS=abort_on_error=0:symbolize=1:detect_leaks=0:allocator_may_return_null=1:print_legend=0 /lh/libredwg/src/programs/dwg2SVG /lh/tmp/poc-export4/lrw-comprsec/crash-input.bin
```

![AddressSanitizer free and allocation stacks](images/libredwg-r2004-uaf-05-asan-free-stack.png)

The free stack reads `__interceptor_realloc` ← `add_section` (`decode.c:1452:44`) ← `read_2004_compressed_section` (`decode.c:2112:15`) ← `read_2004_section_template` (`decode.c:3437:11`) ← `decode_R2004` (`decode.c:3862:12`), and the allocation stack reads `__interceptor_realloc` ← `add_section` (`decode.c:1452:44`) ← `read_R2004_section_map` (`decode.c:1573:16`) ← `decode_R2004` (`decode.c:3809:12`) — exactly the lifecycle described above.

5. Negative control: an ordinary R2010 file decodes cleanly with the same binary and the same options.

```sh
$ ssh patchHunter docker exec r-hunter env ASAN_OPTIONS=abort_on_error=0:symbolize=1:detect_leaks=0:allocator_may_return_null=1:print_legend=0:malloc_context_size=0 /lh/libredwg/src/programs/dwg2SVG /lh/tmp/poc-export4/lrw-comprsec/negative-control.bin
```

![Negative control decodes cleanly, no sanitizer report](images/libredwg-r2004-uaf-04-negative-control.png)

### Expected vs Actual

- Expected: the decoder either parses the file or rejects it with a clean error; it must never read memory that has been freed.
- Actual: AddressSanitizer reports `heap-use-after-free … READ of size 8` in `read_2004_compressed_section` at `src/decode.c:2215`; the process aborts.

### Sanitized PoC input

The PoC is a binary DWG file; no text content, no hosts, no credentials. It is attached as `crash-input.bin` (SHA256 `1214dc9c199caee637f318e44824177250fdb6226a817ecafb418b9370c4a42c`). The negative control is the unmodified upstream file `test/test-data/2010/PolyLine3D.dwg` (SHA256 `3332aff86777e67148830999fe8dc1f98c2a671af988f302a381295cd52cb328`).

## Impact

- Confidentiality: Low — 8 bytes of freed heap memory are read back into `address`; the stale value then steers a bounds-checked read from the input buffer, so stale heap contents can influence later behaviour.
- Integrity: Low — no direct write primitive was demonstrated in this report, but the value read from freed memory is used as a file offset, and the same stale-pointer pattern is exactly what upstream hardened against elsewhere (`dwg_ref_object()` in commit `86c369a217b7`, `dwg_add_LAYOUT()` in commit `6f4408d06d41`).
- Availability: High — the process crashes (denial of service) for any user or service that decodes the file.
- Scope: Unchanged — memory corruption inside the decoding process.



## References

- Source repository: https://github.com/LibreDWG/libredwg
- Upstream report: private Security Advisory, https://github.com/LibreDWG/libredwg/security/advisories (drafted, not yet submitted)
- Upstream security policy: https://github.com/LibreDWG/libredwg/blob/master/SECURITY.md
- Prior advisory in the same function: `GHSA-6xx6-g44h-929j` — fixed by commits `fe0f45fd501d` ("decode: do the R2004 section header bounds check in size_t", *Fixes GHSA-6xx6-g44h-929j*) and `28131d678e41` ("decode: keep the R2004 section address 64bit", *Follow-up to GHSA-6xx6-g44h-929j*), both 2026-10-27/28
- Earlier advisory in the same function: `GHSA-qg2f-8389-w95j` — fixed by commit `3d0f9fc2eddb` ("decode: fix heap-buffer-overflow WRITE in decompress_R2004_section", 2026-07-01)
- Commit that introduced this defect: `b2b582f0bd5078e82d267b9f0a8ab0ee19973bbf` (2026-10-29) "free: fix leaks in section_info fixups, BLOCKSCALEACTION, unknown_bits"
- Analogous stale-pointer fixes elsewhere in the same project: commits `86c369a217b7` (`dwg_ref_object()`) and `6f4408d06d41` (`dwg_add_LAYOUT()`)
- CWE: https://cwe.mitre.org/data/definitions/416.html
- Vendor advisory: `[none published yet]`

