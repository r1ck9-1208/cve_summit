# LibreDWG 0.14.x — Heap Buffer Overflow (Out-of-bounds Read) in dwg_validate_entity_links

## Summary

The LibreDWG project is affected by a heap out-of-bounds read in the `dwg_validate_entity_links()` function of the r13–r2000 DWG decoder (`src/decode.c`). The function is the post-decode cycle detector that was added to the project in June 2026 by PR #1273 in order to fix the cyclic-link problem reported in upstream issue #1226; the crash occurs inside that fix code itself, so this is an incomplete fix of #1226 / #1273 rather than a pre-existing defect. A crafted DWG file makes the function treat an entity payload as a `BLOCK_HEADER` payload through the `Dwg_Object.tio` union and then reads the `first_entity` member of that payload out of bounds, producing an AddressSanitizer `heap-buffer-overflow` (`READ of size 8`) and aborting the process. Any application that parses untrusted DWG files with LibreDWG (the `dwgread` CLI, converters, upload endpoints) is affected.

## Affected Product and Version

| Field | Value |
|---|---|
| Vendor | The LibreDWG project (GNU LibreDWG, maintained by Reini Urban) |
| Product | LibreDWG (C library and `dwgread` CLI for DWG files) |
| Affected versions | All `0.14.x` builds containing PR #1273, i.e. from the merge of #1273 on 2026-06-07 (merge commit `57e4fd0969532e585b966d15cbbf60ca6e868b32`) through the latest release `0.14.9206` (2026-11-22) and current `master`. Verified vulnerable: `0.14.9126_dirty` @ `00472304a750fca4696bde31130a6924dc5f0624`; verified present in tags `0.14.8363`, `0.14.9200`, `0.14.9206` and in `master` (2026-11-23) |
| Component | `src/decode.c`, function `dwg_validate_entity_links()` (called from `decode_R13_R2000()` at `decode.c:1028`) |
| Platform | Any platform on which LibreDWG is built; reproduced on x86-64 Linux (container) with the ASan-instrumented `dwgread`; the defect is platform independent because it is a logic/type-confusion issue in the decoder |
| Vulnerability type | CWE-125 Out-of-bounds Read (root cause: CWE-843 Type Confusion on `Dwg_Object.tio`, plus CWE-704 Incorrect Type Conversion) |
| Fix status | Not fixed as of 2026-11-23 |

## Root Cause

**Location:** `src/decode.c:6637:31` (`dwg_validate_entity_links`), reached from `src/decode.c:1028` (`decode_R13_R2000`) and `src/decode.c:259` (`dwg_decode`).

The vulnerable function is the cycle detector introduced by PR #1273:

```c
static int
dwg_validate_entity_links (Dwg_Data *restrict dwg)
{
  int changes = 0;
  loglevel = dwg->opts & DWG_OPTS_LOGLEVEL;
  if (dwg->header.version > R_2000 || dwg->header.version < R_13b1)
    return 0;
  LOG_TRACE ("\ndwg_validate_entity_links:\n");
  for (BITCODE_BL i = 0; i < dwg->num_objects; i++)
    {
      Dwg_Object *hdr_obj = &dwg->object[i];
      if (hdr_obj->fixedtype == DWG_TYPE_BLOCK_HEADER && hdr_obj->tio.object
          && hdr_obj->tio.object->tio.BLOCK_HEADER)
        {
          Dwg_Object_BLOCK_HEADER *_hdr
              = hdr_obj->tio.object->tio.BLOCK_HEADER;
          Dwg_Object *cur, *prev;
          BITCODE_BL steps = 0;
          const BITCODE_BL max_steps = dwg->num_objects;
          uint8_t *visited;
          size_t visited_size;

          if (!_hdr || !_hdr->first_entity || !_hdr->first_entity->obj)
            continue;

          visited_size = ((size_t)max_steps + 7) / 8;
          visited = calloc (visited_size, 1);
          if (!visited)
            continue;

          prev = NULL;
          cur = _hdr->first_entity->obj;
          while (cur && steps < max_steps)
            {
              Dwg_Object_Entity *ent;
              BITCODE_BL idx = cur->index;

              if (idx >= max_steps)
                {
                  if (prev && prev->tio.entity)
                    prev->tio.entity->next_entity = NULL;
                  changes++;
                  break;
                }
              if ((visited[idx / 8] >> (idx % 8)) & 1)
                {
                  ...
                }
              visited[idx / 8] |= (uint8_t)(1 << (idx % 8));
              ...
```

Three defects combine into the out-of-bounds read.

**1 — The admission test is a type tag, not a type check.** An object enters the "BLOCK_HEADER" branch solely because `hdr_obj->fixedtype == DWG_TYPE_BLOCK_HEADER`. `fixedtype` is a tag stored in the `Dwg_Object` header, not a guarantee about the payload. It is pre-populated during the r13–r2000 *prescan* pass (`src/decode.c:5908`, inside `dwg_decode_add_object()`):

```c
      obj->fixedtype = (Dwg_Object_Type)obj->type;
      obj->name = (char *)dwg_type_name (obj->fixedtype);
```

and it is never re-derived or checked against the payload that is really decoded. The `DWG_ENTITY(token)` setup macro in `src/dec_macros.h` deliberately does not overwrite an already-set tag:

```c
    obj->supertype = DWG_SUPERTYPE_ENTITY;
    if (!(int)obj->fixedtype)
      obj->fixedtype = DWG_TYPE_##token;
    if (!(int)obj->type && obj->fixedtype <= DWG_TYPE_LAYOUT)
      obj->type = DWG_TYPE_##token;
```

In a malformed file the prescan tag and the decoded payload can therefore disagree, and the stale prescan value survives.

**2 — `Dwg_Object.tio` is a union, so the payload pointer is aliased.** `include/dwg.h`:

```c
  Dwg_Object_Supertype supertype;
  union
  {
    Dwg_Object_Entity *entity;
    Dwg_Object_Object *object;
  } tio;
```

The function reads `hdr_obj->tio.object` without checking `hdr_obj->supertype == DWG_SUPERTYPE_OBJECT`. When the admitted object is actually an entity, `tio.object` and `tio.entity` are the same pointer, and `hdr_obj->tio.object->tio.BLOCK_HEADER` then reads the *entity* union slot (both `Dwg_Object_Object.tio` and `Dwg_Object_Entity.tio` are at offset 8), yielding the pointer to the entity-specific payload struct instead of a `Dwg_Object_BLOCK_HEADER`.

**3 — The first dereference of the mis-typed payload is unchecked.** `offsetof(Dwg_Object_BLOCK_HEADER, first_entity)` is 136 and `sizeof(Dwg_Entity_LINE)` is 112, so the statement `!_hdr->first_entity` reads 8 bytes at `_hdr + 136`, i.e. 24 bytes past the end of the 112-byte entity payload. ASan reports exactly that: `0x60b000001358 is located 24 bytes to the right of 112-byte region`, with the allocation attributed to `dwg_setup_LINE` (`src/dwg.spec:1372`), the `calloc()` of `Dwg_Entity_LINE` performed by the `DWG_ENTITY(LINE)` macro.

**About the visited bitset.** The bitset arithmetic itself is internally consistent: `visited_size = ((size_t)max_steps + 7) / 8` with `max_steps = dwg->num_objects`, and the bit index `idx = cur->index` is rejected by `if (idx >= max_steps)` before `visited[idx / 8]` is used, so the array access itself cannot go out of bounds. The crash happens *before* the bitset is allocated: the payload is dereferenced first and the mis-typed payload is what makes the read out of bounds. The bitset logic nevertheless repeats the same weakness — the bit index is taken from the attacker-influenced `cur->index` field instead of from the object's slot in `dwg->object[]`, so a wrong index silently yields false cycle detections.

**State of the faulting object, read from the crashing process with gdb** (`dwg->num_objects == 390`):

```text
idx=226 type=19 fixedtype=49 supertype=0 name=LINE tio.entity=0x612000008ec0 ent_union=0x60b0000012d0
```

`obj->type == 19` (`DWG_TYPE_LINE`), `obj->fixedtype == 49` (`DWG_TYPE_BLOCK_HEADER`), `obj->supertype == 0` (`DWG_SUPERTYPE_ENTITY`), `obj->name == "LINE"`, and the entity union slot holds the `Dwg_Entity_LINE *` at `0x60b0000012d0`, the 112-byte region ASan reports. A second object with the same tag/payload mismatch exists at index 366.

## Proof of Concept

### Prerequisites

- A build of LibreDWG with AddressSanitizer (the reproducer uses the upstream container build, `dwgread` at `/lh/libredwg/src/programs/dwgread`).
- The PoC file `crash-input.bin` (attached; SHA-256 `b281ffb91c091c5aaf08b76d6f128d3abae734a5826fcdcbbb3d667ddfad4f29`). It is byte-identical to the upstream AFL++ crash artefact `id:001740,sig:06,src:009518,time:20283359,execs:1818241,op:havoc,rep:2`.
- The PoC is a malformed AutoCAD R14 DWG (`AC1014` magic); no special privileges are required, only the ability to make the parser read the file.

### Steps to Reproduce

1. Check the build under test:

```bash
ssh patchHunter docker exec r-hunter /lh/libredwg/src/programs/dwgread --version
```

![Terminal screenshot: dwgread --version of the tested build](images/libredwg-entity-links-01-env-version.png)

2. Confirm the identity of the PoC file in the container:

```bash
ssh patchHunter docker exec r-hunter sha256sum /lh/tmp/poc-export4/lrw-vallinks/crash-input.bin
```

![Terminal screenshot: sha256sum of the PoC file](images/libredwg-entity-links-02-poc-hash.png)

3. Run the parser on the PoC (this is the command that triggers the defect):

```bash
ssh patchHunter docker exec r-hunter env ASAN_OPTIONS=abort_on_error=0:symbolize=1:detect_leaks=0:allocator_may_return_null=1:print_legend=0:malloc_context_size=0 /lh/libredwg/src/programs/dwgread -v9 /lh/tmp/poc-export4/lrw-vallinks/crash-input.bin
```

![Terminal screenshot: AddressSanitizer heap-buffer-overflow report](images/libredwg-entity-links-03-crash-asan.png)

4. Negative control — the same binary on a benign DWG:

```bash
ssh patchHunter docker exec r-hunter env ASAN_OPTIONS=abort_on_error=0:symbolize=1:detect_leaks=0:allocator_may_return_null=1:print_legend=0:malloc_context_size=0 /lh/libredwg/src/programs/dwgread -v9 /lh/tmp/poc-export4/lrw-vallinks/negative-control.bin
```

![Terminal screenshot: benign file parses cleanly](images/libredwg-entity-links-04-negative-control.png)

### Expected vs Actual

- Expected: `dwgread` parses the file and either reports a decoding error or exits successfully; no out-of-bounds access.
- Actual: AddressSanitizer reports `heap-buffer-overflow`, `READ of size 8`, in `dwg_validate_entity_links` at `src/decode.c:6637:31`, and aborts the process.

### Actual output (full sanitizer report)

```text
==1257090==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60b000001358 at pc 0x559fc5f6f5f7 bp 0x7ffdd71bad10 sp 0x7ffdd71bad08
READ of size 8 at 0x60b000001358 thread T0
    #0 0x559fc5f6f5f6 in dwg_validate_entity_links /lh/libredwg/src/src/decode.c:6637:31
    #1 0x559fc5ea2045 in decode_R13_R2000 /lh/libredwg/src/src/decode.c:1028:3
    #2 0x559fc5ea2045 in dwg_decode /lh/libredwg/src/src/decode.c:259:17
    #3 0x559fc5e4d0fa in dwg_read_file /lh/libredwg/src/src/dwg.c:489:11
    #4 0x559fc5e4a00c in main /lh/libredwg/src/programs/dwgread.c
    #5 0x7fc7b8afbd8f in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16
    #6 0x7fc7b8afbe3f in __libc_start_main csu/../csu/libc-start.c:392:3
    #7 0x559fc5d8b624 in _start (/lh/libredwg/src/programs/dwgread+0x283624) (BuildId: d473115ff4500834942fdba86e6702b4f34b7a55)
0x60b000001358 is located 24 bytes to the right of 112-byte region [0x60b0000012d0,0x60b000001340)
allocated by thread T0 here:
    #0 0x559fc5e0e658 in __interceptor_calloc (/lh/libredwg/src/programs/dwgread+0x306658) (BuildId: d473115ff4500834942fdba86e6702b4f34b7a55)
    #1 0x559fc5eeed18 in dwg_setup_LINE /lh/libredwg/src/src/./dwg.spec:1372:1
    #2 0x559fc5f31b2a in dwg_decode_LINE /lh/libredwg/src/src/./dwg.spec:1372:1
    #3 0x559fc5f2b2d6 in dwg_decode_add_object /lh/libredwg/src/src/decode.c:6010:15
    #4 0x559fc5ea0eb4 in decode_R13_R2000 /lh/libredwg/src/src/decode.c:886:19
    #5 0x559fc5ea0eb4 in dwg_decode /lh/libredwg/src/src/decode.c:259:17
    #6 0x559fc5e4d0fa in dwg_read_file /lh/libredwg/src/src/dwg.c:489:11
    #7 0x559fc5e4a00c in main /lh/libredwg/src/programs/dwgread.c
    #8 0x7fc7b8afbd8f in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16
SUMMARY: AddressSanitizer: heap-buffer-overflow /lh/libredwg/src/src/decode.c:6637:31 in dwg_validate_entity_links
Shadow bytes around the buggy address:
  0x0c167fff8210: fa fa fa fa fa fa fa fa 00 00 00 00 00 00 00 00
  0x0c167fff8220: 00 00 00 00 00 00 fa fa fa fa fa fa fa fa 00 00
  0x0c167fff8230: 00 00 00 00 00 00 00 00 00 00 00 00 fa fa fa fa
  0x0c167fff8240: fa fa fa fa 00 00 00 00 00 00 00 00 00 00 00 00
  0x0c167fff8250: 00 00 fa fa fa fa fa fa fa fa 00 00 00 00 00 00
=>0x0c167fff8260: 00 00 00 00 00 00 00 00 fa fa fa[fa]fa fa fa fa
  0x0c167fff8270: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 fa fa
```

### Sanitized PoC input

The PoC is a binary DWG file and is therefore attached as a binary rather than pasted here.

```text
File:       crash-input.bin
Size:       439877 bytes
Magic:      AC1014 (AutoCAD R14 / R_2000-family r13-r2000 path)
SHA-256:    b281ffb91c091c5aaf08b76d6f128d3abae734a5826fcdcbbb3d667ddfad4f29
Provenance: byte-identical to upstream AFL++ artefact id:001740,sig:06,src:009518,time:20283359,execs:1818241,op:havoc,rep:2
```

Negative control:

```text
File:       negative-control.bin
Size:       63178 bytes
Magic:      AC1024
SHA-256:    307e4b4752b444004951a5c076feecd00c316d373facfbd89c3d0f32765e6831
Provenance: byte-identical to upstream corpus file corpus/test-data__2010__ConstructionLine.dwg
```

## Impact

- Confidentiality: Low — the out-of-bounds read exposes 8 bytes of adjacent heap memory at a fixed offset from a decoded entity payload; in a long-running converter this may leak a small amount of heap content.
- Integrity: None — the defect is a read; no out-of-bounds write was observed.
- Availability: High — the process aborts on every parse of the crafted file, i.e. a reliable denial of service. Upstream's own `SECURITY.md` names WASM converters and JSON upload endpoints as realistic exposure scenarios for untrusted DWG input.
- Scope: Unchanged — impact stays within the parsing process.
- Attack vector note: the vulnerable function is called unconditionally at the end of `decode_R13_R2000()`, so every consumer that parses an untrusted DWG reaches it.


## References

- Source repository: https://github.com/LibreDWG/libredwg
- Upstream report: private GitHub Security Advisory — https://github.com/LibreDWG/libredwg/security/advisories (draft, not yet published); `[pending publication]`
- Upstream issue that this is an incomplete fix of: https://github.com/LibreDWG/libredwg/issues/1226 — "Add cycle checks in links" (untrusted input can create cycles in traversing link chains on r13-r2000)
- Upstream pull request that introduced the vulnerable function: https://github.com/LibreDWG/libredwg/pull/1273 — "Add cycle checks in entity link chains (GH #1226)", merged 2026-06-07, merge commit `57e4fd0969532e585b966d15cbbf60ca6e868b32`, containing "Add dwg_validate_entity_links(dwg): post-decode bitset-based cycle detector for r13-r2000 entity chains. Called after resolve_objectref_vector in decode_R13_R2000. Clears cyclic next_entity links."
- Upstream security policy: https://github.com/LibreDWG/libredwg/blob/master/SECURITY.md
- Vulnerable code: `src/decode.c:6616` (`dwg_validate_entity_links`), faulting statement `src/decode.c:6637`, call site `src/decode.c:1028`
- CWE: https://cwe.mitre.org/data/definitions/125.html (and https://cwe.mitre.org/data/definitions/843.html)
- Vendor advisory: `[none]` — the private advisory referenced above is the vendor advisory.

