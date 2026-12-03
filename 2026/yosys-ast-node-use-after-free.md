# yosys-ast-node-use-after-free

| Field | Value |
|---|---|
| Vendor | YosysHQ |
| Product | Yosys |
| Affected version | commit `f960e97296c3cc4c292687bd6f40a91fb310b3f1` (Yosys 0.71+, 2026-11-26) |
| Component | `frontends/ast/simplify.cc`, `genrtlil.cc`, `ast.cc` — AstNode lifetime management |
| Vulnerability type | CWE-416: Use After Free |
| Discovered | 2026-11-27 |
| Reported at | [pending: coordinated disclosure] |
| Fix commit | [unfixed] no GitHub Security Advisory/issue/fix; #3999 is an error-message issue, not a UAF fix |

## Summary

Yosys AST nodes are owned by `std::vector<std::unique_ptr<AstNode>>`, but maps such as `current_scope`/`backup_scope` in `simplify()` store raw `AstNode*` pointers. After `simplify()` rewrites, erases or reallocates child vectors, or `delete_children()` destroys nodes, those raw pointers are still dereferenced: g01/g06 read fields such as `current_scope[str]->type` at `simplify.cc:1257/1696`; g02/g07 access `unique_ptr` objects that were invalidated by vector reallocation/erase (`unique_ptr.h:173`); g04 obtains `id_ast` from `current_scope` in `detectSignWidthWorker()`, but the node was already freed by a `unique_ptr` assignment/erase, and the code reads `id_ast->type` (`genrtlil.cc:1034`). A crafted Verilog/SystemVerilog file triggers this through `read_verilog` + `proc`/`opt`.

## Affected versions

Affected: commit `f960e97296c3cc4c292687bd6f40a91fb310b3f1` (2026-11-26, Yosys 0.71+). Yosys has no GitHub Security Advisory; searches for `AstNode::simplify`, `unique_ptr` and `detectSignWidthWorker` found no matching UAF issue/fix. Note that #3999 is an error-message issue for unnamed block local declarations, and `bc628001`/`0db79c9e` are PR #6468 error message improvements, not memory-safety fixes; g04 is a new UAF. Verified on Ubuntu 22.04.5 LTS x86_64 with AFL++ afl-clang-fast 14.0.0 and AddressSanitizer.

## Reproduction

### Build

The analysis used the prebuilt AFL++/AddressSanitizer binary from the BATCH3 fuzzing
campaign (built at the pinned commit on Ubuntu 22.04.5 LTS x86_64 with AFL++ 5.04a `afl-clang-fast`
14.0.0, `-O1 -g -fno-omit-frame-pointer`, `AFL_USE_ASAN=1`). The delivered
`yosys.tar.xz` contains this exact binary; no rebuild is required. The recorded build
configuration and the binary hash are listed in `poc/meta.txt` and
`poc/SHA256SUMS.txt`.

### Run

```bash
cd cnvd
export ASAN_OPTIONS=abort_on_error=1:symbolize=1:detect_leaks=0:allocator_may_return_null=1
tar -xJf yosys.tar.xz
chmod +x yosys
./yosys -V
./yosys -q -p "read_verilog -sv poc.orig; hierarchy -check; proc; opt"
./yosys -q -p "read_verilog -sv clean.sv; hierarchy -check; proc; opt"
```

![Trigger terminal, ASan report visible](images/yosys-ast-node-use-after-free-02-trigger.png)

### Sanitizer output

```text
==2694472==ERROR: AddressSanitizer: heap-use-after-free on address 0x61200002d944 at pc 0x561080cd7d1b bp 0x7ffc73869b50 sp 0x7ffc73869b48
READ of size 4 at 0x61200002d944 thread T0
    #0 0x561080cd7d1a in Yosys::AST::AstNode::simplify(bool, int, int, bool) /lh/yosys/src/frontends/ast/simplify.cc:1257:85
    #1 0x561080c8f6b2 in Yosys::AST::AstNode::simplify(bool, int, int, bool) /lh/yosys/src/frontends/ast/simplify.cc:1605:51
    #2 0x561080c95a82 in Yosys::AST::AstNode::simplify(bool, int, int, bool) /lh/yosys/src/frontends/ast/simplify.cc:2067:38
    #3 0x561080c95a82 in Yosys::AST::AstNode::simplify(bool, int, int, bool) /lh/yosys/src/frontends/ast/simplify.cc:2067:38
    #4 0x561080c95a82 in Yosys::AST::AstNode::simplify(bool, int, int, bool) /lh/yosys/src/frontends/ast/simplify.cc:2067:38
    #5 0x561080c7d432 in Yosys::AST::AstNode::simplify(bool, int, int, bool) /lh/yosys/src/frontends/ast/simplify.cc:1106:10
    #6 0x561080b84af9 in Yosys::process_module(Yosys::RTLIL::Design*, Yosys::AST::AstNode*, bool, std::unique_ptr<Yosys::AST::AstNode, std::default_delete<Yosys::AST::AstNode> >, bool) /lh/yosys/src/frontends/ast/ast.cc:1250:15
    #7 0x561080b92727 in Yosys::AST::process(Yosys::RTLIL::Design*, Yosys::AST::AstNode*, bool, bool, bool, bool, bool, bool, bool, bool, bool, bool, bool, bool, bool, bool, bool, bool, bool, bool, bool, bool, bool, int) /lh/yosys/src/frontends/ast/ast.cc:1544:4
    #8 0x561080e25d02 in Yosys::VerilogFrontend::execute(std::istream*&, std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >, std::vector<std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >, std::allocator<std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> > > >, Yosys::RTLIL::Design*) /lh/yosys/src/frontends/verilog/verilog_frontend.cc:576:3
    #9 0x561080667da6 in Yosys::Frontend::execute(std::vector<std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >, std::allocator<std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> > > >, Yosys::RTLIL::Design*) /lh/yosys/src/kernel/register.cc:454:3
    #10 0x561080660b16 in Yosys::Pass::call(Yosys::RTLIL::Design*, std::vector<std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >, std::allocator<std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> > > >) /lh/yosys/src/kernel/register.cc:304:8
    #11 0x56108065c09b in Yosys::Pass::call(Yosys::RTLIL::Design*, std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >) /lh/yosys/src/kernel/register.cc:252:4
    #12 0x561080a5ed0e in Yosys::run_pass(std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >, Yosys::RTLIL::Design*) /lh/yosys/src/kernel/yosys.cc:857:2
    #13 0x561081034903 in main /lh/yosys/src/kernel/driver.cc:654:3
    #14 0x7f5f26c87d8f in __libc_start_call_main csu/../sysdeps/nptl/libc_start_call_main.h:58:16
    #15 0x7f5f26c87e3f in __libc_start_main csu/../csu/libc-start.c:392:3
    #16 0x56108003d804 in _start (/opt/cnvd-ast/cnvd/yosys+0x969804) (BuildId: 0e2e3da916626ce1cc860cef7f36920bece44569)

0x61200002d944 is located 4 bytes inside of 288-byte region [0x61200002d940,0x61200002da60)
SUMMARY: AddressSanitizer: heap-use-after-free /lh/yosys/src/frontends/ast/simplify.cc:1257:85 in Yosys::AST::AstNode::simplify(bool, int, int, bool)
```

![ASan stack](images/yosys-ast-node-use-after-free-03-asan-head.png)
![ASan summary](images/yosys-ast-node-use-after-free-04-asan-summary.png)

## Root cause

**Location:** `frontends/ast/simplify.cc`, `genrtlil.cc`, `ast.cc` — AstNode lifetime management (`AstNode::simplify()` / `detectSignWidthWorker()`)

All three sub-families share the same "raw pointer / `unique_ptr` lifetime mismatch" root cause:

1. **g01/g06 (dangling raw pointers in `simplify`)** — `current_scope` is a `std::map<std::string, AstNode*>`, while nodes are owned by the `std::vector<std::unique_ptr<AstNode>>` in `children`. `simplify()` calls `children.erase(...)` (`simplify.cc:1376`), `children.push_back(...)` (`simplify.cc:2573`, which can reallocate the vector) or destroys nodes, but the raw pointers in `current_scope`/`backup_scope` are not invalidated; `current_scope[str]->type` at `simplify.cc:1257` (g01) and line 1696 (g06) then read freed nodes.

2. **g02/g07 (dangling `unique_ptr` objects)** — the storage of `std::vector<std::unique_ptr<AstNode>>` is freed by `_M_realloc_insert` during `push_back`, but the old `unique_ptr` objects themselves are still accessed (`unique_ptr.h:173` reads `_M_ptr`); g07 hits the same location as a SEGV.

3. **g04 (`id2ast` in `detectSignWidthWorker`)** — `genrtlil.cc:1034` obtains `id_ast` from `current_scope` and reads `id_ast->type`; the node was destroyed by `children.erase()` at `simplify.cc:1376`, and the free stack shows `std::vector<unique_ptr<AstNode>>::erase` -> `operator delete`.

ASan summaries: g01/g06 `heap-use-after-free` at `simplify.cc:1257:85`/`1696:19`; g02/g07 `unique_ptr.h:173` (g07 is a SEGV); g04 `genrtlil.cc:1034:15`.

## Impact

Confidentiality: High (conservative upper bound for a UAF; freed AST node fields are read, no leak to the user was demonstrated). Integrity: High (conservative upper bound; a UAF in an EDA synthesis flow may be further exploited for memory corruption). Availability: High (ASan abort; crash without a sanitizer). Yosys `read_verilog` often processes untrusted HDL (CI, EDA services, IP delivery). CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H = 8.3 (High).

## Workaround

Do not synthesize untrusted Verilog/SystemVerilog with Yosys. Run it in an isolated CI/container with limited privileges and resources, and structurally pre-validate input HDL.

## Fix

Unify AST node ownership and indexing: store stable identifiers (e.g., node IDs) or `std::weak_ptr` observers in `current_scope`/`backup_scope`, and invalidate them after `children.erase()`/`push_back()`. `detectSignWidthWorker()` should re-resolve `id_ast` from the current scope before use, or hold a `shared_ptr` to extend its lifetime. Avoid using references/pointers to old elements after `std::vector<std::unique_ptr<AstNode>>` reallocates.

## References

- Repository: https://github.com/YosysHQ/yosys
- simplify.cc (pinned): https://github.com/YosysHQ/yosys/blob/f960e97296c3cc4c292687bd6f40a91fb310b3f1/frontends/ast/simplify.cc
- CWE-416: https://cwe.mitre.org/data/definitions/416.html
- issue #3999 (not this bug): https://github.com/YosysHQ/yosys/issues/3999

