# GNU LibreDWG 0.14.9126 (commit 00472304) — Heap Buffer Overflow (Out-of-Bounds Read) in json_write_TF

## Summary

GNU LibreDWG is affected by a heap out-of-bounds read in the JSON output writer. `json_write_TF()` (src/out_json.c:1438:29) begins with an unbounded `strlen()` scan of the buffer it is given. For the PROXY_ENTITY `proxy_graphics` field, the decoder allocates that field as a raw binary buffer of exactly `preview_size` bytes (src/dwg.spec:5836) and never NUL-terminates it, so the JSON export path scans past the end of the allocation: with `preview_size == 1` holding a non-zero byte, AddressSanitizer reports a heap-buffer-overflow, READ of size 2, "0 bytes to the right of 1-byte region", in `strlen` called from `json_write_TF` via `dwg_json_PROXY_ENTITY_private` (src/dwg.spec:5848). The over-read bytes are written verbatim into the produced JSON document, so adjacent heap memory can end up in the output file. The defect was found by AFL++ fuzzing and is reported here as a single, self-contained issue; no exploit beyond the crash input is provided.

## Affected Product & Version

| Field | Value |
|---|---|
| Vendor | LibreDWG project (GNU LibreDWG) |
| Product | libredwg (dwgread program, JSON output) |
| Repository | https://github.com/LibreDWG/libredwg |
| Affected versions | up to git commit 00472304a750fca4696bde31130a6924dc5f0624 (master, dated 2026-11-18), program reports `0.14.9126_dirty`; older releases not tested |
| Platform | x86_64 Linux (Debian bookworm container `r-hunter`), static AFL++/AddressSanitizer-instrumented build (gcc, -fsanitize=address) |

## Component

| Field | Value |
|---|---|
| File / function | `json_write_TF` — src/out_json.c:1438:29, reached from `dwg_json_PROXY_ENTITY_private` (src/dwg.spec:5848) |
| Allocation site | `malloc (preview_size)` in `dwg_decode_PROXY_ENTITY_private` — src/dwg.spec:5836:46 |
| Crash site | AddressSanitizer heap-buffer-overflow, READ of size 2 (strlen terminator probe) |
| Triggering program | `dwgread -O JSON -o out.json <crafted.dwg>` |

## Vulnerability Type (CWE)

**CWE-125: Out-of-bounds Read** (heap out-of-bounds read via `strlen()` on a buffer that is not NUL-terminated).

Contributing weakness: the decoder creates the buffer with the exact attacker-controlled size and no terminator (CWE-170 Improper Null Termination), and the JSON writer assumes a terminated buffer (CWE-20 family, unchecked precondition). The reported class is CWE-125 because that is the concrete memory-safety violation observed.

## Root Cause

**Location:** `src/out_json.c:1438` in `json_write_TF`, reached from `dwg_json_PROXY_ENTITY_private` at `src/dwg.spec:5848`; buffer allocated in the decoder at `src/dwg.spec:5836`.

The PROXY_ENTITY decoder allocates the proxy graphics as a raw byte buffer of exactly `preview_size` bytes and stores that size:

```c
	    _obj->proxy_graphics = (BITCODE_RC *)malloc (_ent->preview_size);   /* src/dwg.spec:5836 — no terminator */
	    if (_obj->proxy_graphics)
	      {
	        memcpy (_obj->proxy_graphics, _ent->preview, _ent->preview_size);
	        FIELD_VALUE (proxy_graphics_size) = (BITCODE_BL)_ent->preview_size;
	      }
```

The JSON export path (`src/dwg.spec:5847-5849`, guarded by `#if !defined IS_DECODER && !defined IS_ENCODER`) emits it via `FIELD_TF (proxy_graphics, _obj->proxy_graphics_size, 310)` (src/dwg.spec:5848), which becomes (src/out_json.c:299-302):

```c
#define FIELD_TF(nam, len, dxf)                                               \
    json_write_TF (dat, (const BITCODE_TF)_obj->nam, len);
```

and `json_write_TF()` starts with an unbounded scan of the buffer:

```c
void
json_write_TF (Bit_Chain *restrict dat, const BITCODE_TF restrict src,
               const size_t len)
{
  const size_t slen = src ? strlen ((char *)src) : 0;   /* src/out_json.c:1438 — OOB read */
```

The function's own comment ("Write even past the \0, to keep existing slack") shows the design assumes TF buffers are NUL-terminated with slack; the decoder-allocated `proxy_graphics` violates that assumption because it is exactly `preview_size` bytes long and its content is binary proxy data that may contain no NUL at all. In the PoC `preview_size == 1` and the single byte is non-zero, so `strlen()` must read past the end of the 1-byte allocation to look for a terminator. A gdb breakpoint at src/out_json.c:1438 confirms the call parameters: `TF call len=1 src=0x602000001110 byte_after=0`. ASan flags the terminator probe as a READ of size 2 located 0 bytes to the right of the 1-byte region `[0x602000001110,0x602000001111)`, with the allocation stack resolving to the malloc at src/dwg.spec:5836:46 in `dwg_decode_PROXY_ENTITY_private`. In a non-ASan build, if adjacent heap bytes contain no NUL byte, `strlen` can continue scanning through adjacent heap memory, so the exposure is not limited to a 2-byte over-read.

![Terminal screenshot: dwgread -O JSON on the crafted DWG, full ASan report — heap-buffer-overflow READ of size 2 at 0x602000001111, 0 bytes to the right of the 1-byte region, strlen <- json_write_TF out_json.c:1438 <- dwg_json_PROXY_ENTITY_private dwg.spec:5848](images/libredwg-json-write-tf-02-crash-asan.png)

## Proof of Concept

### Prerequisites

- A libredwg build at (or near) commit 00472304a750fca4696bde31130a6924dc5f0624 with the program `dwgread`.
- The victim (human or automated service) converts the crafted DWG file to JSON with that program; the over-read happens in any build, but only ASan makes it visible as a heap-buffer-overflow report.
- The crash input is attached as `crash-input.bin`; a clean file (`negative-control.bin`, upstream `test-data/2018/Spline.dwg`) is attached as the negative control.

### Steps to Reproduce

1. Show the tool version: `dwgread --version` reports `dwgread 0.14.9126_dirty`.

![Terminal screenshot: dwgread --version in the r-hunter container shows 0.14.9126_dirty](images/libredwg-json-write-tf-01-env-version.png)

2. Trigger the crash with `dwgread -O JSON -o <out>.json` on the attached crash input (ASAN_OPTIONS as below): the process dies with `heap-buffer-overflow ... READ of size 2 ... in strlen` called from `json_write_TF` (full ASan report shown in the screenshot above, right after the Root Cause section).

Verbatim ASan report of that run:

```
==1943260==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000001111 at pc 0x559f41c13766 bp 0x7fffe3e2a930 sp 0x7fffe3e2a0f8
READ of size 2 at 0x602000001111 thread T0
    #0 0x559f41c13765 in strlen (/lh/libredwg/src/programs/dwgread+0x299765) (BuildId: d473115ff4500834942fdba86e6702b4f34b7a55)
    #1 0x559f42ff4a8a in json_write_TF /lh/libredwg/src/src/out_json.c:1438:29
    #2 0x559f4309054f in dwg_json_PROXY_ENTITY_private /lh/libredwg/src/src/./dwg.spec:5848:3
    #3 0x559f4309054f in dwg_json_PROXY_ENTITY /lh/libredwg/src/src/./dwg.spec:5782:1
    #4 0x559f4309054f in dwg_json_object /lh/libredwg/src/src/out_json.c:1851:14
    #5 0x559f4309054f in json_objects_write /lh/libredwg/src/src/out_json.c:2277:15
    #6 0x559f42ffe1be in dwg_write_json /lh/libredwg/src/src/out_json.c:2646:7
    #7 0x559f41cbc33b in main /lh/libredwg/src/programs/dwgread.c:303:19
    #8 0x7ff1e5e8cd8f in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16
    #9 0x7ff1e5e8ce3f in __libc_start_main csu/../csu/libc-start.c:392:3
    #10 0x559f41bfd624 in _start (/lh/libredwg/src/programs/dwgread+0x283624) (BuildId: d473115ff4500834942fdba86e6702b4f34b7a55)

0x602000001111 is located 0 bytes to the right of 1-byte region [0x602000001110,0x602000001111)
allocated by thread T0 here:
    #0 0x559f41c8044b in __interceptor_malloc (/lh/libredwg/src/programs/dwgread+0x30644b) (BuildId: d473115ff4500834942fdba86e6702b4f34b7a55)

SUMMARY: AddressSanitizer: heap-buffer-overflow (/lh/libredwg/src/programs/dwgread+0x299765) (BuildId: d473115ff4500834942fdba86e6702b4f34b7a55) in strlen
==1943260==ABORTING
```

3. Negative control: the clean upstream test file `test-data/2018/Spline.dwg` (renamed `negative-control.bin`) is converted to JSON under the identical ASAN_OPTIONS; the run prints `SUCCESS` and exits normally, so the JSON export path itself is not broken.

![Terminal screenshot: dwgread -O JSON on negative-control.bin converts cleanly, output ends with SUCCESS](images/libredwg-json-write-tf-03-negative-control.png)

### Commands (as run in the evidence container; ASAN_OPTIONS identical for all runs)

```
ASAN_OPTIONS=abort_on_error=0:symbolize=1:detect_leaks=0:allocator_may_return_null=1:print_legend=0:malloc_context_size=0
```

```
ssh patchHunter docker exec r-hunter /lh/libredwg/src/programs/dwgread --version
```

```
ssh patchHunter docker exec r-hunter env ASAN_OPTIONS=abort_on_error=0:symbolize=1:detect_leaks=0:allocator_may_return_null=1:print_legend=0:malloc_context_size=0 /lh/libredwg/src/programs/dwgread -O JSON -o /lh/tmp/lrw_split_json.json /lh/tmp/poc-export4/lrw-strlen/crash-input.bin
```

```
ssh patchHunter docker exec r-hunter env ASAN_OPTIONS=abort_on_error=0:symbolize=1:detect_leaks=0:allocator_may_return_null=1:print_legend=0:malloc_context_size=0 /lh/libredwg/src/programs/dwgread -O JSON -o /lh/tmp/lrw_split_json_neg.json /lh/tmp/poc-export4/lrw-strlen/negative-control.bin
```

### Expected vs Actual

- Expected: libredwg converts the file to JSON and writes exactly `preview_size` bytes of proxy data, or rejects the file with a non-critical error and exits gracefully.
- Actual: AddressSanitizer heap-buffer-overflow, READ of size 2, in `strlen` called from `json_write_TF` (src/out_json.c:1438) via `dwg_json_PROXY_ENTITY_private` (src/dwg.spec:5848), 0 bytes to the right of the 1-byte region allocated at src/dwg.spec:5836.

### PoC files (attachments, byte-identical to the files used for the screenshots)

| File | SHA-256 | Size | Source |
|---|---|---|---|
| crash-input.bin | 0995aed7590a1d83cfd753226b6682d6186aef721f79791df679a3b190863230 | 102144 bytes | AFL crash id:000044, json-full lane |
| negative-control.bin | 5b26288f75649b9fa6a4ec2346b0d3f0442009ef5bac867dcf460e940a372a15 | 27661 bytes | clean upstream test-data/2018/Spline.dwg |

## Impact

- Confidentiality: Low — the out-of-bounds read lets `strlen()` scan past the end of a heap buffer; the scanned bytes are then written verbatim into the JSON output, which can leak adjacent heap memory into output files that an attacker may be able to read.
- Integrity: None — no attacker-controlled data is written out of bounds; only the length of the emitted field changes.
- Availability: High under a sanitizer build (the export aborts); in a production build the export usually completes but the scan can walk arbitrarily far through the heap, so the denial of service is real but not deterministic.
- Scope: memory-safety defect (heap out-of-bounds read, potential information leak). No code-execution primitive is demonstrated or claimed; memory-safety defects must conservatively be treated as potentially more than denial of service.


## References

- Source repository: https://github.com/LibreDWG/libredwg
- Upstream security policy (SECURITY.md, verified accessible 2026-11-23): report by email to the maintainer or, preferred, via https://github.com/LibreDWG/libredwg/security/advisories (can generate a CVE automatically)
- CWE-125 Out-of-bounds Read: https://cwe.mitre.org/data/definitions/125.html
- CWE-170 Improper Null Termination: https://cwe.mitre.org/data/definitions/170.html
- CVSS v3.1 calculator: https://www.first.org/cvss/calculator/3.1
- Upstream report: [pending publication] (private security advisory draft; no public issue reports a memory-safety problem at this code site as of 2026-11-23 — the GitHub issue search for `json_write_TF` in repo:LibreDWG/libredwg returns exactly one hit, closed issue #756 "Wrong conversion to JSON for MENU header variable" from June 2023, which is a JSON string-escaping correctness bug in header variable output and is unrelated to this memory-safety defect)
- Vendor advisory: [none]

