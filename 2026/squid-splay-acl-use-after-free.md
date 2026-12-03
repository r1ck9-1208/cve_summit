# squid-splay-acl-use-after-free

| Field | Value |
|---|---|
| Vendor | Squid Software Foundation / squid-cache project |
| Product | Squid |
| Affected version | commit `76d813169215a82dea60b8a0820d0b100120263e` (Squid 8.0.0-VCS, 2026-11-07) |
| Component | `src/acl/SplayInserter.h` `Acl::SplayInserter::Merge()`; `src/acl/HttpStatus.cc`; `src/acl/DomainData.cc` |
| Vulnerability type | CWE-416: Use After Free |
| Discovered | 2026-11-27 |
| Reported at | [pending: coordinated disclosure] |
| Fix commit | [unfixed] the UAF is in the PR #1632 fix code itself (`0898d0f4`); the pinned commit contains it and no later fix exists |

## Summary

When Squid parses named ACLs from `squid.conf` it merges duplicate/overlapping values with `Acl::SplayInserter<Value>::Merge()`. The function was introduced by PR #1632 (commit `0898d0f4`, 2024-01-11); in the merge branch it calls `storage.remove(oldItem, comparator)` or `storage.insert(newItem, comparator)` and then `DestroyValue(oldItem)`, but the splay `remove`/`insert` traversal calls the comparator on the same item again. For `http_status` (g02) the comparator reads the status-code field of the freed `acl_httpstatus_data`; for `dstdomain` (g05) `matchDomainName()` reads the freed domain string. A `squid.conf` with duplicate/overlapping `http_status` or `dstdomain` entries triggers it via `squid -k parse`.

## Affected versions

Affected: commit `76d813169215a82dea60b8a0820d0b100120263e` (2026-11-07, Squid 8.0.0-VCS). The `Merge()` from PR #1632 is the vulnerable code; the pinned commit contains it and no later fix exists. The attack surface is local `squid.conf` parsing, not remote HTTP requests; the attacker must be able to supply/modify the configuration. Verified on Ubuntu 22.04.5 LTS x86_64 with AFL++ afl-clang-fast 14.0.0 and AddressSanitizer. The UAF depends on the working directory: 5/5 crashes from `/`, 0/5 from `/tmp`; the delivered commands therefore `cd /`.

## Reproduction

### Build

The analysis used the prebuilt AFL++/AddressSanitizer binary from the BATCH3 fuzzing
campaign (built at the pinned commit on Ubuntu 22.04.5 LTS x86_64 with AFL++ 5.04a `afl-clang-fast`
14.0.0, `-O1 -g -fno-omit-frame-pointer`, `AFL_USE_ASAN=1`). The delivered
`squid.tar.xz` contains this exact binary; no rebuild is required. The recorded build
configuration and the binary hash are listed in `poc/meta.txt` and
`poc/SHA256SUMS.txt`.

### Run

```bash
cd cnvd
export ASAN_OPTIONS=abort_on_error=1:symbolize=1:detect_leaks=0:allocator_may_return_null=1
tar -xJf squid.tar.xz
chmod +x squid
./squid -v
SQUIDDIR=$PWD
cd /
$SQUIDDIR/squid -k parse -f $SQUIDDIR/poc.orig
$SQUIDDIR/squid -k parse -f $SQUIDDIR/clean.conf
```

![Trigger terminal, ASan report visible](images/squid-splay-acl-use-after-free-02-trigger.png)

### Sanitizer output

```text
==862478==ERROR: AddressSanitizer: heap-use-after-free on address 0x602000003590 at pc 0x559c5ac3a4b0 bp 0x7ffc73b17e50 sp 0x7ffc73b17e48
READ of size 4 at 0x602000003590 thread T0
    #0 0x559c5ac3a4af in aclHTTPStatusCompare(acl_httpstatus_data* const&, acl_httpstatus_data* const&) /lh/squid/src/src/acl/HttpStatus.cc:150:25
    #1 0x559c5ac3a4af in Acl::SplayInserter<acl_httpstatus_data*>::Compare(acl_httpstatus_data* const&, acl_httpstatus_data* const&) /lh/squid/src/src/acl/HttpStatus.cc:46:12
    #2 0x559c5ac3a4af in SplayNode<acl_httpstatus_data*>* SplayNode<acl_httpstatus_data*>::splay<acl_httpstatus_data*>(acl_httpstatus_data* const&, int (*)(acl_httpstatus_data* const&, acl_httpstatus_data* const&)) const /lh/squid/src/src/acl/../../include/splay.h:186:27
    #3 0x559c5ac3a4af in SplayNode<acl_httpstatus_data*>::remove(acl_httpstatus_data*, int (*)(acl_httpstatus_data* const&, acl_httpstatus_data* const&)) /lh/squid/src/src/acl/../../include/splay.h:132:36
    #4 0x559c5ac3a4af in Splay<acl_httpstatus_data*>::remove(acl_httpstatus_data* const&, int (*)(acl_httpstatus_data* const&, acl_httpstatus_data* const&)) /lh/squid/src/src/acl/../../include/splay.h:342:18
    #5 0x559c5ac3a4af in Acl::SplayInserter<acl_httpstatus_data*>::Merge(Splay<acl_httpstatus_data*>&, acl_httpstatus_data*&&) /lh/squid/src/src/acl/../../src/acl/SplayInserter.h:84:21
    #6 0x559c5ac3343b in aclParseHTTPStatusList(Splay<acl_httpstatus_data*>**) /lh/squid/src/src/acl/HttpStatus.cc:127:13
    #7 0x559c5ac3343b in ACLHTTPStatus::parse() /lh/squid/src/src/acl/HttpStatus.cc:119:5
    #8 0x559c5ad22d45 in Acl::Node::ParseNamed(ConfigParser&, Acl::NamedAcls&, SBuf const&) /lh/squid/src/src/acl/Acl.cc:316:8
    #9 0x559c5ad1f275 in Acl::Node::ParseNamedAcl(ConfigParser&, Acl::NamedAcls*&)::$_0::operator()() const /lh/squid/src/src/acl/Acl.cc:247:9
    #10 0x559c5ad1f275 in void CallAndRestore_<Acl::Node::ParseNamedAcl(ConfigParser&, Acl::NamedAcls*&)::$_0&>(RefCount<CodeContext> const&, Acl::Node::ParseNamedAcl(ConfigParser&, Acl::NamedAcls*&)::$_0&) /lh/squid/src/src/acl/../../src/base/CodeContext.h:118:5
    #11 0x559c5ad1f275 in void CallParser<Acl::Node::ParseNamedAcl(ConfigParser&, Acl::NamedAcls*&)::$_0>(RefCount<CodeContext> const&, Acl::Node::ParseNamedAcl(ConfigParser&, Acl::NamedAcls*&)::$_0&&) /lh/squid/src/src/acl/../../src/base/CodeContext.h:140:5
    #12 0x559c5ad1f275 in Acl::Node::ParseNamedAcl(ConfigParser&, Acl::NamedAcls*&) /lh/squid/src/src/acl/Acl.cc:246:5
    #13 0x559c5a887f55 in parse_acl(Acl::NamedAcls**) /lh/squid/src/src/cache_cf.cc:1481:5
    #14 0x559c5a887f55 in parse_line(char*) /lh/squid/src/src/../src/cf_parser.cci:1105:9
    #15 0x559c5a8672ce in parseOneConfigFile(char const*, unsigned int) /lh/squid/src/src/cache_cf.cc:572:26
    #16 0x559c5a8583ec in Configuration::Parse() /lh/squid/src/src/cache_cf.cc:618:41
    #17 0x559c5aaab88f in SquidMain(int, char**) /lh/squid/src/src/main.cc:1530:13
0x602000003590 is located 0 bytes inside of 8-byte region [0x602000003590,0x602000003598)
SUMMARY: AddressSanitizer: heap-use-after-free /lh/squid/src/src/acl/HttpStatus.cc:150:25 in aclHTTPStatusCompare(acl_httpstatus_data* const&, acl_httpstatus_data* const&)
```

![ASan stack](images/squid-splay-acl-use-after-free-03-asan-head.png)
![ASan summary](images/squid-splay-acl-use-after-free-04-asan-summary.png)

## Root cause

**Location:** `src/acl/SplayInserter.h` `Acl::SplayInserter::Merge()`; `src/acl/HttpStatus.cc`; `src/acl/DomainData.cc` (`Acl::SplayInserter::Merge()`)

`Merge()` in `src/acl/SplayInserter.h`:

```cpp
while (const auto oldItemPointer = storage.insert(newItem, comparator)) {
    const auto oldItem = *oldItemPointer;
    if (IsSubset(newItem, oldItem)) { DestroyValue(newItem); return; }
    if (IsSubset(oldItem, newItem)) {
        storage.remove(oldItem, comparator);   /* comparator touches oldItem again */
        DestroyValue(oldItem);                 /* may be read by later remove/insert */
        continue;
    }
    const auto combinedItem = MakeCombinedValue(oldItem, newItem);
    DestroyValue(newItem);
    newItem = combinedItem;
    storage.remove(oldItem, comparator);
    DestroyValue(oldItem);
    continue;
}
```

g02 read stack: `aclHTTPStatusCompare` (`HttpStatus.cc:150`) <- `SplayInserter::Compare` <- `SplayNode::splay` <- `SplayNode::remove` <- `SplayInserter::Merge` (`SplayInserter.h:84`) <- `aclParseHTTPStatusList` (`HttpStatus.cc:127`); the free stack is also in `SplayInserter::Merge`. g05 read stack: `matchDomainName` (`Uri.cc:913`) <- `SplayInserter<char*>::Compare` (`DomainData.cc:102`) <- `Splay::insert` <- `SplayInserter::Merge` (`SplayInserter.h:71`); the free stack is `SplayInserter<char*>::DestroyValue` (`DomainData.cc:152`) <- `Merge` (`SplayInserter.h:85`). Both are the same `Merge()` lifetime bug with different comparators.

## Impact

Confidentiality: None (freed ACL values are read during config parsing; no leak to the user was demonstrated). Integrity: None. Availability: High (the config-parsing process aborts under ASan; crash without a sanitizer). Local configuration parsing requiring permission to modify/supply `squid.conf`. CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H = 5.5 (Medium). This is not a remote HTTP vulnerability.

## Workaround

Avoid duplicate/overlapping `http_status`/`dstdomain` entries in `squid.conf` until fixed; restrict who can modify Squid configuration. Parse configs in an isolated environment.

## Fix

In `Merge()`, do not `DestroyValue(oldItem)` while the same splay node can still be visited. Detach the node structurally (or locate and save it with the comparator first) and only then destroy it; re-run find/insert after the merge. A safer fix is to have the comparator use a standalone comparison key (status range/domain copy) rather than the value pointer stored in the splay node.

## References

- PR #1632: https://github.com/squid-cache/squid/pull/1632
- commit 0898d0f4: https://github.com/squid-cache/squid/commit/0898d0f4
- Repository: https://github.com/squid-cache/squid
- CWE-416: https://cwe.mitre.org/data/definitions/416.html

