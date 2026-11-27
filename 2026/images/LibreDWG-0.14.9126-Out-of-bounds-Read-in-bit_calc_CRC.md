# LibreDWG 0.14.9126 — Out-of-bounds Read in bit_calc_CRC (src/bits.c:4666)

| Field | Value |
|---|---|
| Vendor | GNU LibreDWG project |
| Product | LibreDWG |
| Affected version | commit `00472304a750fca4696bde31130a6924dc5f0624` (2026-11-18), `dwgread 0.14.9126_dirty` |
| Component | `src/bits.c:4666` — `bit_calc_CRC()`; caller `src/decode.c:2757` `read_2004_section_handles()` |
| Platform | Ubuntu 22.04 x86_64, clang 14.0.0 (`afl-clang-fast`), AddressSanitizer (`AFL_USE_ASAN=1`) |
| Vulnerability type | CWE-125: Out-of-bounds Read |
| Discovered | 2026-11-25 |
| Status | `[unfixed]` |

## Summary

LibreDWG at commit `00472304` is affected by a heap-buffer-overflow (out-of-bounds read of
1 byte) in `bit_calc_CRC()` (`src/bits.c:4666`). A crafted R2004 DWG file advances the
handles-page cursor (`hdl_dat.byte`) past the decompressed handles-section buffer. The caller
`read_2004_section_handles()` (`src/decode.c:2757`) passes `hdl_dat.byte - secpos` as the CRC
length without validating it against the allocated section size, so the CRC loop reads past the
1,716-byte heap buffer and the process aborts under AddressSanitizer. The issue is
input-specific and reachable through ordinary DWG parsing (`dwgread`).

No prior report was found for this R2004 handles path. Issue #484 / CVE-2022-33026 covered the
pre-R13 path in the same function; see Historical issues below.

## Affected versions

- `00472304a750fca4696bde31130a6924dc5f0624` (2026-11-18) — verified, ASAN build
  (`afl-clang-fast`, clang 14.0.0, `AFL_USE_ASAN=1`).
- Upstream `master` `cad6020bd1f3ce57d8d0b9ec8f90b510f15197f5` (2026-11-27) — vulnerable code
  still present: `src/decode.c:2761` calls `bit_calc_CRC(0xC0C1, &hdl_dat.chain[secpos],
  hdl_dat.byte - secpos)`, and `src/bits.c:4608` still loops over the unchecked length.
  PoC not re-run on HEAD (source inspection only).

## Reproduction

### Build

```bash
git clone https://github.com/LibreDWG/libredwg.git
cd libredwg
git checkout 00472304a750fca4696bde31130a6924dc5f0624

sh autogen.sh
CC=/home/AFLplusplus/afl-clang-fast \
CXX=/home/AFLplusplus/afl-clang-fast++ \
CFLAGS="-O0 -g -fno-omit-frame-pointer -fsanitize=address -Wno-error" \
CXXFLAGS="-std=c++20 -O0 -g -fno-omit-frame-pointer -fsanitize=address -Wno-error" \
LDFLAGS="-fsanitize=address -no-pie -pthread -ldl -lm" \
AFL_USE_ASAN=1 ./configure --enable-debug --enable-trace --disable-shared --disable-bindings --disable-docs
make -j"$(nproc)"
```

### Run

```bash
dwgread -O GeoJSON -o /dev/null poc.dwg
```

- PoC: `poc.dwg` — 149,218 bytes — SHA-256
  `1fa6b79ff278092fa85d7416a59a45498c9da779ef1c440d9ea8dd1a9136645f`
  (see `poc/SHA256SUMS.txt`).
- Working directory: any; the crash happens during decoding, before output format handling.
- Negative control: `clean.dwg` — 173,717 bytes — SHA-256
  `02f62c8632b8e5a4af1c73d37226186d068a8733bdab74fc73bdfa23ba19e0a9`; the same command prints
  `SUCCESS` and exits 0.

### Sanitizer output

```text
=================================================================
==3074744==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x61c000001734 at pc 0x55f1ddcee6fb bp 0x7ffd5dc517a0 sp 0x7ffd5dc51798
READ of size 1 at 0x61c000001734 thread T0
    #0 0x55f1ddcee6fa in bit_calc_CRC /lh/libredwg/src/src/bits.c:4666:29
    #1 0x55f1ddd189b2 in read_2004_section_handles /lh/libredwg/src/src/decode.c:2757:14
    #2 0x55f1ddd189b2 in decode_R2004 /lh/libredwg/src/src/decode.c:3852:12
    #3 0x55f1ddd0b1c1 in dwg_decode /lh/libredwg/src/src/decode.c
    #4 0x55f1ddcba0fa in dwg_read_file /lh/libredwg/src/src/dwg.c:489:11
    #5 0x55f1ddcb700c in main /lh/libredwg/src/programs/dwgread.c
    #6 0x7f487e82cd8f in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16
    #7 0x7f487e82ce3f in __libc_start_main csu/../csu/libc-start.c:392:3
    #8 0x55f1ddbf8624 in _start (/lh/libredwg/src/programs/dwgread+0x283624) (BuildId: d473115ff4500834942fdba86e6702b4f34b7a55)

0x61c000001734 is located 0 bytes to the right of 1716-byte region [0x61c000001080,0x61c000001734)
allocated by thread T0 here:
    #0 0x55f1ddc7b658 in __interceptor_calloc (/lh/libredwg/src/programs/dwgread+0x306658) (BuildId: d473115ff4500834942fdba86e6702b4f34b7a55)
    #1 0x55f1dddeb51d in read_2004_compressed_section /lh/libredwg/src/src/decode.c:2183:29
    #2 0x55f1ddd183b8 in read_2004_section_handles /lh/libredwg/src/src/decode.c:2632:11
    #3 0x55f1ddd183b8 in decode_R2004 /lh/libredwg/src/src/decode.c:3852:12
    #4 0x55f1ddd0b1c1 in dwg_decode /lh/libredwg/src/src/decode.c
    #5 0x55f1ddcba0fa in dwg_read_file /lh/libredwg/src/src/dwg.c:489:11
    #6 0x55f1ddcb700c in main /lh/libredwg/src/programs/dwgread.c
    #7 0x7f487e82cd8f in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16

SUMMARY: AddressSanitizer: heap-buffer-overflow /lh/libredwg/src/src/bits.c:4666:29 in bit_calc_CRC
```

Full log: `poc/asan.txt`.


![Tested build: commit 00472304, AFL ASAN build, dwgread 0.14.9126_dirty](images/libredwg-heap-buffer-overflow-bit-calc-crc-01-version.png)

`01-version.png` shows the tested commit, build flags, BuildID, and `dwgread --version`.

![Trigger command and crash head](images/libredwg-heap-buffer-overflow-bit-calc-crc-02-trigger.png)

`02-trigger.png` shows the exact command, exit status 1, and the ASAN head (`READ of size 1`,
top frames).

![ASAN report: heap-buffer-overflow at src/bits.c:4666](images/libredwg-heap-buffer-overflow-bit-calc-crc-03-asan-report.png)

`03-asan-report.png` shows the crash frames and the 1,716-byte region allocation.

![ASAN classification and SUMMARY](images/libredwg-heap-buffer-overflow-bit-calc-crc-03b-asan-summary.png)

`03b-asan-summary.png` shows `ERROR`, `READ of size 1`, and the exact `SUMMARY` line.

![Negative control: same command on an unmodified DWG](images/libredwg-heap-buffer-overflow-bit-calc-crc-04-negative-control.png)

`04-negative-control.png` shows `SUCCESS` and `exit=0` for the unmodified `clean.dwg`.

Screenshots were captured on 2026-11-27 in a real terminal (Windows PowerShell → SSH →
`docker exec -it r-hunter bash`), against the same ASAN build used for the crash. The hostname and `/lh/...` paths in the images are lab-local identifiers, not production infrastructure.

## Root cause

**Location:** `src/decode.c:2757` (`read_2004_section_handles`) → `src/bits.c:4666` (`bit_calc_CRC`)

The handles-page CRC is computed over a length derived from the current cursor:

```c
/* src/decode.c (00472304), line 2757 */
crc1 = bit_calc_CRC (0xC0C1, &(hdl_dat.chain[secpos]),
                     hdl_dat.byte - secpos);
```

`hdl_dat.chain` points to the decompressed handles-section buffer allocated in
`read_2004_compressed_section()` (1,716 bytes for this input). Malformed object data can advance
`hdl_dat.byte` beyond the end of that allocation. The subtraction `hdl_dat.byte - secpos` is
neither bounded by `section_size` nor by the allocation size; `bit_calc_CRC()` then dereferences
`addr` for `len` iterations:

```c
/* src/bits.c, line 4664 */
for (; len > 0; len--)
  {
    al = (unsigned char)((*addr) ^ ((unsigned char)(dx & 0xFF)));
    dx = ((dx >> 8) & 0xFF) ^ crctable[al];
    addr++;
  }
```

The first iteration at the boundary reads 1 byte past the heap allocation.


## Impact

- Confidentiality: None. The over-read bytes are consumed by the CRC accumulator only; no data is emitted.
- Integrity: None.
- Availability: High. ASAN builds abort; non-ASAN builds perform an out-of-bounds read and may crash.
- Attack surface: any consumer parsing untrusted DWG files (CLI converters, batch pipelines,
  upload endpoints). LibreDWG's `SECURITY.md` explicitly warns against untrusted input in
  non-hardened environments.

CVSS v3.1: `AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H` — 5.5 (Medium).
Assumption: local CLI processing of a crafted file. A network-facing converter changes `AV` to
`N`; adjust the score for that deployment.


## Fix

`[unfixed]` — suggested:

- Validate `secpos <= hdl_dat.size` and `hdl_dat.byte <= hdl_dat.size` (or `section_size`) before
  computing the CRC;
- clamp the length to `MIN(hdl_dat.byte - secpos, hdl_dat.size - secpos)` and flag
  `DWG_ERR_WRONGCRC`/`DWG_ERR_INVALDWG` when the page is truncated;
- leave the well-formed path unchanged.



## References

- Source repository: https://github.com/LibreDWG/libredwg
- Upstream report: `[pending publication]` (private advisory draft in `01-issue.md`)
- PoC archive: `[not published]`
- CWE: https://cwe.mitre.org/data/definitions/125.html
- Fix commit: `[none]`
- Vendor advisory: `[none]`
- Related: https://github.com/LibreDWG/libredwg/issues/484 (CVE-2022-33026, pre-R13 path)

