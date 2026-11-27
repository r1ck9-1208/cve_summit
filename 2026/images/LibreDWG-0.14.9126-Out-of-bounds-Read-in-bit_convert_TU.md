# LibreDWG 0.14.9126 — Out-of-bounds Read in bit_convert_TU (src/bits.c:2956)

| Field | Value |
|---|---|
| Vendor | GNU LibreDWG project |
| Product | LibreDWG |
| Affected version | commit `00472304a750fca4696bde31130a6924dc5f0624` (2026-11-18), `dwgread 0.14.9126_dirty` |
| Component | `src/bits.c:2956` — `bit_convert_TU()`; callers `src/out_dxfb.c:71` `dxfb_convert_TU()`, `src/out_dxf.c:1637` `dxf_fixup_TU()` |
| Platform | Ubuntu 22.04 x86_64, clang 14.0.0 (`afl-clang-fast`), AddressSanitizer (`AFL_USE_ASAN=1`) |
| Vulnerability type | CWE-125: Out-of-bounds Read |
| Discovered | 2026-11-25 |
| Status | `[unfixed]` |

## Summary

LibreDWG at commit `00472304` is affected by a heap-buffer-overflow (out-of-bounds read of
2 bytes) in `bit_convert_TU()` (`src/bits.c:2956`). A crafted DWG provides an LTYPE string that
`bit_read_TF()` copies into a 513-byte heap buffer without a guaranteed wide NUL terminator.
The DXF/DXFB writers call the unbounded `bit_convert_TU()`, which scans UCS-2 words until NUL and
reads one word past the allocation. The same input crashes both the binary DXF writer
(`dxfb_convert_TU`, `src/out_dxfb.c:71`) and the ASCII DXF writer (`dxf_fixup_TU`,
`src/out_dxf.c:1637`).

This is an **incomplete fix of #1246** (commit `c26f6f7c`): that fix added the bounded
`bit_convert_TU_len()` helper and switched only `dwggrep`; the DXFB and DXF writer call sites were
left on the unbounded converter. The PoC is verified on `00472304`, which contains `c26f6f7c`.

## Affected versions

- `00472304a750fca4696bde31130a6924dc5f0624` (2026-11-18) — verified, ASAN build
  (`afl-clang-fast`, clang 14.0.0, `AFL_USE_ASAN=1`).
- Upstream `master` `cad6020bd1f3ce57d8d0b9ec8f90b510f15197f5` (2026-11-27) — vulnerable code
  still present: `bit_convert_TU()` still scans without a bound (`src/bits.c:2903+`), and
  `dxfb_convert_TU()` still calls it (`src/out_dxfb.c:117`). PoC not re-run on HEAD
  (source inspection only).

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
dwgread -O DXFB -o /dev/null poc.dwg
```

- PoC: `poc.dwg` — 575,488 bytes — SHA-256
  `f22ffe2a7a2c948f82c6a5266cf16f5ffacd56a862fbfd8b89ef1ab10b6ca71d`
  (see `poc/SHA256SUMS.txt`).
- Negative control: `clean.dwg` — 173,717 bytes — SHA-256
  `02f62c8632b8e5a4af1c73d37226186d068a8733bdab74fc73bdfa23ba19e0a9`; the same command prints
  `SUCCESS` and exits 0.
- Variant: `dwgread -O DXF -o /dev/null poc.dwg` crashes through `dxf_fixup_TU` /
  `dwg_dxf_LTYPE_private`.

### Sanitizer output

```text
=================================================================
==3076710==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x616000000580 at pc 0x562d44c37db0 bp 0x7fffdb04bb60 sp 0x7fffdb04bb58
READ of size 2 at 0x616000000580 thread T0
    #0 0x562d44c37daf in bit_convert_TU /lh/libredwg/src/src/bits.c:2956:17
    #1 0x562d45478c48 in dxfb_convert_TU /lh/libredwg/src/src/out_dxfb.c:71:14
    #2 0x562d45550f2a in dwg_dxfb_LTYPE_private /lh/libredwg/src/src/./dwg.spec:3606:17
    #3 0x562d45550f2a in dwg_dxfb_LTYPE /lh/libredwg/src/src/./dwg.spec:3558:1
    #4 0x562d45506e08 in dxfb_tables_write /lh/libredwg/src/src/out_dxfb.c:2148:26
    #5 0x562d4547b00b in dwg_write_dxfb /lh/libredwg/src/src/out_dxfb.c:2820:11
    #6 0x562d44bf250b in main /lh/libredwg/src/programs/dwgread.c:311:19
    #7 0x7f6a3e368d8f in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16
    #8 0x7f6a3e368e3f in __libc_start_main csu/../csu/libc-start.c:392:3
    #9 0x562d44b33624 in _start (/lh/libredwg/src/programs/dwgread+0x283624) (BuildId: d473115ff4500834942fdba86e6702b4f34b7a55)

0x616000000581 is located 0 bytes to the right of 513-byte region [0x616000000380,0x616000000581)
allocated by thread T0 here:
    #0 0x562d44bb646e in __interceptor_malloc (/lh/libredwg/src/programs/dwgread+0x30646e) (BuildId: d473115ff4500834942fdba86e6702b4f34b7a55)
    #1 0x562d44c2b213 in bit_read_TF /lh/libredwg/src/src/bits.c:1666:25
    #2 0x562d44cb0b27 in dwg_decode_LTYPE_private /lh/libredwg/src/src/./dwg.spec:3672:9
    #3 0x562d44cae70b in dwg_decode_LTYPE /lh/libredwg/src/src/./dwg.spec:3558:1
    #4 0x562d44cd26dd in dwg_decode_add_object /lh/libredwg/src/src/decode.c:6131:15
    #5 0x562d44c5377b in read_2004_section_handles /lh/libredwg/src/src/decode.c:2739:19
    #6 0x562d44c5377b in decode_R2004 /lh/libredwg/src/src/decode.c:3852:12
    #7 0x562d44c461c1 in dwg_decode /lh/libredwg/src/src/decode.c
    #8 0x562d44bf50fa in dwg_read_file /lh/libredwg/src/src/dwg.c:489:11
    #9 0x562d44bf200c in main /lh/libredwg/src/programs/dwgread.c
    #10 0x7f6a3e368d8f in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16

SUMMARY: AddressSanitizer: heap-buffer-overflow /lh/libredwg/src/src/bits.c:2956:17 in bit_convert_TU
```

Full log: `poc/asan.txt`. The `-O DXF` variant reaches the same function via
`dxf_fixup_TU` (`src/out_dxf.c:1637`) → `dwg_dxf_LTYPE_private`.


![Tested build: commit 00472304, AFL ASAN build, dwgread 0.14.9126_dirty](images/libredwg-heap-buffer-overflow-bit-convert-tu-01-version.png)

`01-version.png` shows the tested commit, build flags, BuildID, and `dwgread --version`.

![Trigger command and crash head](images/libredwg-heap-buffer-overflow-bit-convert-tu-02-trigger.png)

`02-trigger.png` shows the exact DXFB command, exit status 1, and the ASAN head (`READ of size 2`,
`bit_convert_TU` / `dxfb_convert_TU`).

![ASAN report: heap-buffer-overflow at src/bits.c:2956](images/libredwg-heap-buffer-overflow-bit-convert-tu-03-asan-report.png)

`03-asan-report.png` shows the full call chain from `bit_convert_TU` to `dwgread`.

![ASAN classification and SUMMARY](images/libredwg-heap-buffer-overflow-bit-convert-tu-03b-asan-summary.png)

`03b-asan-summary.png` shows `ERROR`, `READ of size 2`, and the exact `SUMMARY` line.

![Negative control: same command on an unmodified DWG](images/libredwg-heap-buffer-overflow-bit-convert-tu-04-negative-control.png)

`04-negative-control.png` shows `SUCCESS` and `exit=0` for the unmodified `clean.dwg`.

Screenshots were captured on 2026-11-27 in a real terminal (Windows PowerShell → SSH →
`docker exec -it r-hunter bash`), against the same ASAN build used for the crash. The hostname and `/lh/...` paths in the images are lab-local identifiers, not production infrastructure.

## Root cause

**Location:** `src/bits.c:2956` (`bit_convert_TU`), reached from `src/out_dxfb.c:71`
(`dxfb_convert_TU`) and `src/out_dxf.c:1637` (`dxf_fixup_TU`)

`bit_convert_TU()` determines the UCS-2 string length by scanning for a wide NUL with no bound:

```c
/* src/bits.c (00472304), line 2956 */
while ((c = *tmp++))
  {
    len++;
    if (c >= 0x80)
      {
        len++;
        if (c >= 0x800)
          len++;
      }
  }
```

The LTYPE string buffer was allocated with 513 bytes in `bit_read_TF()` (`src/bits.c:1666`), and
the crafted input does not contain a wide NUL inside that allocation. The writers pass the raw
pointer to the unbounded converter:

```c
/* src/out_dxfb.c, line 71 */
char *u8 = bit_convert_TU (wstr);
```

The first pass reads the next `uint16_t` past the 513-byte allocation. The tree already has a
bounded helper, `bit_convert_TU_len()` (added by `c26f6f7c` for #1246), but these call sites were
not migrated.


## Impact

- Confidentiality: Low. The converted string is written into the DXF output; a service that returns
  the converted file to an attacker may expose adjacent heap bytes read past the buffer.
- Integrity: None.
- Availability: High. ASAN builds abort; non-ASAN builds read out of bounds and may crash.
- Attack surface: DWG-to-DXF/DXFB conversion of untrusted files (CLI tools, batch pipelines,
  network converters).

CVSS v3.1: `AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:H` — 6.1 (Medium).
Assumption: local CLI processing. A network-facing converter changes `AV` to `N` and raises the score.


## References

- Source repository: https://github.com/LibreDWG/libredwg
- Upstream report: `[pending publication]` (private advisory draft in `01-issue.md`)
- PoC archive: `[not published]`
- CWE: https://cwe.mitre.org/data/definitions/125.html
- Fix commit: `[none]` for these call sites; related scope-limited fix `c26f6f7c`
- Vendor advisory: `[none]`
- Related: https://github.com/LibreDWG/libredwg/issues/374,
  https://github.com/LibreDWG/libredwg/issues/1246

