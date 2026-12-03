# acpica-iasl-acpidmdumpdtpr-out-of-bounds-read

| Field | Value |
|---|---|
| Vendor | Intel / ACPICA project |
| Product | ACPICA iasl |
| Affected version | commit `dee9a9e3c7979750d377995e6d58ffcc30c0d55d` (iasl 20260930, 2026-11-18) |
| Component | `source/common/dmtbdump1.c` — `AcpiDmDumpDtpr()` |
| Vulnerability type | CWE-125: Out-of-bounds Read |
| Discovered | 2026-11-30 |
| Reported at | [pending: coordinated disclosure] |
| Fix commit | [unfixed] `f75850bc`, `bdec5b61`, `cc480264`, `57beb312`, `3988f5b7` are already in the pinned commit, yet the PoCs still crash |

## Summary

While disassembling ACPI tables, iasl calls `AcpiDmDumpDtpr()` to walk the DTPR table. The function iterates over sub-structures using the table-provided `InsCnt`/`TprCnt`/`SrlCnt` counts, but it reads `TprInstance->TprCnt` (g24, `dmtbdump1.c:1593`) and `TprAuxSr->SrlCnt` (g28, `dmtbdump1.c:1636`) without clamping `Offset` to `Table->Length`; the `Status` returned by the preceding `AcpiDmDumpTable()` call is not checked either. A malformed 49/98-byte DTPR table therefore causes a 4-byte read past the table buffer.

## Affected versions

Affected: commit `dee9a9e3c7979750d377995e6d58ffcc30c0d55d` (2026-11-18, iasl 20260930). `f75850bc` (2025-12-05) and `bdec5b61`/`cc480264`/`57beb312`/`3988f5b7` (2025-12-10/12) are already in the pinned commit, but g24/g28 still go out of bounds. Verified on Ubuntu 22.04.5 LTS x86_64 with AFL++ afl-clang-fast 14.0.0 and AddressSanitizer. No information leak or code execution was demonstrated.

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

![Trigger terminal, ASan report visible](images/acpica-iasl-acpidmdumpdtpr-heap-overflow-02-trigger.png)

### Sanitizer output

```text
==3292132==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x606000000053 at pc 0x55580c0a4bc1 bp 0x7fffe4df3450 sp 0x7fffe4df3448
READ of size 4 at 0x606000000053 thread T0
    #0 0x55580c0a4bc0 in AcpiDmDumpDtpr /lh/acpica/src/generate/unix/iasl/../../../source/common/dmtbdump1.c:1593:38
    #1 0x55580c0972cd in AcpiDmDumpDataTable /lh/acpica/src/generate/unix/iasl/../../../source/common/dmtable.c:814:13
    #2 0x55580bfe880c in AdDisassembleOneTable /lh/acpica/src/generate/unix/iasl/../../../source/common/adisasm.c:345:9
    #3 0x55580bfe880c in AdAmlDisassemble /lh/acpica/src/generate/unix/iasl/../../../source/common/adisasm.c:253:18
    #4 0x55580c057948 in AslDoDisassembly /lh/acpica/src/generate/unix/iasl/../../../source/compiler/aslstartup.c:230:14
    #5 0x55580c01531b in main /lh/acpica/src/generate/unix/iasl/../../../source/compiler/aslmain.c:143:18
    #6 0x7f206e7f5d8f in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16
    #7 0x7f206e7f5e3f in __libc_start_main csu/../csu/libc-start.c:392:3
    #8 0x55580bee3544 in _start (/opt/cnvd-dtpr/cnvd/iasl+0x158544) (BuildId: 72ee1c1f6eaa7bc34e1504661b14bb369d6ff530)

0x606000000053 is located 2 bytes to the right of 49-byte region [0x606000000020,0x606000000051)
allocated by thread T0 here:
    #0 0x55580bf6638e in __interceptor_malloc (/opt/cnvd-dtpr/cnvd/iasl+0x1db38e) (BuildId: 72ee1c1f6eaa7bc34e1504661b14bb369d6ff530)
    #1 0x55580bfe4b53 in AcGetOneTableFromFile /lh/acpica/src/generate/unix/iasl/../../../source/common/acfileio.c:328:13
    #2 0x55580bfe4b53 in AcGetAllTablesFromFile /lh/acpica/src/generate/unix/iasl/../../../source/common/acfileio.c:147:18
    #3 0x55580bfe7586 in AdAmlDisassemble /lh/acpica/src/generate/unix/iasl/../../../source/common/adisasm.c:176:18
    #4 0x55580c057948 in AslDoDisassembly /lh/acpica/src/generate/unix/iasl/../../../source/compiler/aslstartup.c:230:14
    #5 0x55580c01531b in main /lh/acpica/src/generate/unix/iasl/../../../source/compiler/aslmain.c:143:18
SUMMARY: AddressSanitizer: heap-buffer-overflow /lh/acpica/src/generate/unix/iasl/../../../source/common/dmtbdump1.c:1593:38 in AcpiDmDumpDtpr
```

![ASan stack](images/acpica-iasl-acpidmdumpdtpr-heap-overflow-03-asan-head.png)
![ASan summary](images/acpica-iasl-acpidmdumpdtpr-heap-overflow-04-asan-summary.png)

## Root cause

**Location:** `source/common/dmtbdump1.c` — `AcpiDmDumpDtpr()` (`AcpiDmDumpDtpr()`)

The relevant loop in `AcpiDmDumpDtpr()` is:

```c
InsCnt = ((ACPI_TABLE_DTPR*) Table)->InsCnt;
for (i = 0; i < InsCnt; i++)
{
    TprInstance = ACPI_ADD_PTR(ACPI_TPR_INSTANCE, Table, Offset);
    Status = AcpiDmDumpTable(Table->Length, Offset, TprInstance,
                             sizeof(ACPI_TPR_INSTANCE), AcpiDmTableInfoDtprInstance);
    if (ACPI_FAILURE (Status)) return;

    TprRefCnt = TprInstance->TprCnt;      /* 1593: no Offset+size check before read */
    ...
}

TprAuxSr = ACPI_ADD_PTR(ACPI_TPR_AUX_SR, Table, Offset);
Status = AcpiDmDumpTable(Table->Length, Offset, TprAuxSr,
                         sizeof(ACPI_TPR_AUX_SR), AcpiDmTableInfoDtprSerializeReq0);
Offset += sizeof(ACPI_TPR_AUX_SR);

for (i = 0; i < TprAuxSr->SrlCnt; i++)   /* 1636: Status / bounds not checked */
```

`AcpiDmDumpTable()` fails when `Offset` is past the table length, but the `Status` from the call at line 1631 is ignored and `TprAuxSr->SrlCnt` is dereferenced at line 1636; line 1593 reads `TprCnt` before any length validation. The 49-byte g24 table trips line 1593 and the 98-byte g28 table trips line 1636; ASan reports 4-byte reads 2 bytes and 1 byte past the respective allocations.

## Impact

Confidentiality: None (the over-read value is only used as a loop count / for printing; no leak to the user was demonstrated). Integrity: None. Availability: High (the iasl process aborts under ASan). Local file parsing requiring the victim to open a crafted table. CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H = 5.5 (Medium).

## Workaround

Do not disassemble untrusted DTPR tables with iasl. Validate table length against the internal counts before parsing, or run iasl in an isolated process.

## Fix

Before reading `TprInstance->TprCnt`, check `Offset + sizeof(ACPI_TPR_INSTANCE) <= Table->Length`. Check the `Status` returned by the line-1631 `AcpiDmDumpTable()` call, and before reading `TprAuxSr->SrlCnt` verify `Offset + sizeof(ACPI_TPR_AUX_SR) <= Table->Length`. Cap the `InsCnt`/`TprCnt`/`SrlCnt` loops by the remaining table length.

## References

- Fix commit f75850bc: https://github.com/open-acpica/acpica/commit/f75850bc
- Follow-up bdec5b61: https://github.com/open-acpica/acpica/commit/bdec5b61
- Follow-up cc480264: https://github.com/open-acpica/acpica/commit/cc480264
- Follow-up 57beb312: https://github.com/open-acpica/acpica/commit/57beb312
- Repository: https://github.com/open-acpica/acpica
- CWE-125: https://cwe.mitre.org/data/definitions/125.html

