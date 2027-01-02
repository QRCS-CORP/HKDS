# HKDS implementation assurance

**QRCS accepted the tested transaction behavior on 27 December 2026.** The terminal and server recovered the same message, the terminal rejected a damaged token and the client stopped when it exhausted its key counter. The recorded results support the public native library in the configurations below. Full qualification remains open.

The Hierarchical Key Derivation System (HKDS) lets a payment terminal prepare transaction keys in batches. A server can process a request without storing a copy of every terminal’s batch. The central test is whether the two sides select the same keys, including when one batch ends and another begins.

[Protocol and tests](#what-the-qualification-establishes) · [Recorded runs](#execution-evidence) · [Coverage](#coverage-interpretation) · [Decision](#acceptance-boundary) · [Evidence integrity](#reproducibility-and-integrity)

## Assessment record

| Record | Scope |
|---|---|
| Acceptance | HKDS-FINAL-03 · QRCS-PSAAS-1.1 · Scoped functional acceptance |
| Assessment basis | QRCS Assurance Project Template, adopted 30 December 2026 as a companion to PSAAS 1.1. The evidence review preserves the original decision. |
| Authority | John Underhill, QRCS |
| Original acceptance · 26 December 2026 | [c7ce3a3](https://github.com/QRCS-CORP/HKDS/tree/c7ce3a386617c84c13f06a2b2c35b33c193fe66f) |
| Consolidated source | [Public native implementation](../Source/HKDS) · [Pinned tree](https://github.com/QRCS-CORP/HKDS/tree/9ba18bfb4ee54dd222ad5b6f8d7c2788c65c7476/Source/HKDS) |
| Evidence | [Campaign index](index.json) · [Property register](claims.json) · [Coverage](coverage.json) · [SHA-256 manifest](SHA256SUMS) |

## What the qualification establishes

The [client](../Source/HKDS/hkds_client.h) starts with a device identity and an embedded device key. It verifies a server token and uses it to prepare a cache of transaction keys. Each request carries a key serial number (KSN) identifying the device and its starting counter. The [server](../Source/HKDS/hkds_server.h) uses that number and its master key material to reconstruct the keys.

Encryption uses one cache entry. Authenticated encryption uses two adjacent entries, one to encrypt the message and one to authenticate it. The client clears entries after use. The tests therefore check the contents of the recovered message and the state left behind for the next transaction.

| Question | Method and observed result |
|---|---|
| Can the server recover the terminal’s message? | [Native tests](Results/51890585041.json) compared fixed inputs with expected bytes, repeated transactions and checked message recovery. The known answers, cycle and stress checks passed. Scalar and vector operations agreed where exercised. |
| What happens if the token changes? | The [contract fixture](Tests/hkds_contracts.c) altered the authentication tag. The client rejected the token, zeroed the output and kept the cache empty. The server declined an authenticated request starting at the last slot, where two keys would be required. [All three profiles passed.](Results/52054577132.json) |
| Do keys stay synchronized at rollover? | The [lifecycle fixture](Tests/hkds_lifecycle.c) used the last two entries of a cache, renewed it and sent a second authenticated message. Both messages arrived intact and the counter advanced by two entries each time. [All three profiles passed.](Results/52014128637.json) |
| Can a counter wrap and repeat a key? | A separate [encryption check](Results/52014128637.json) started at the maximum 32-bit counter. The message decrypted correctly. The client retained its exhausted state and refused a further encryption after a refill attempt. |
| Does the queue preserve records? | [Interface checks](Results/51902317096.json) exercised six packet types and first-in, first-out delivery. The [capacity cases](Results/52054577132.json) checked partial batches, reads from an empty queue and output bytes. The checks passed. |
| What happens when a resource is unavailable? | [Injected failures](Results/52146908483.json) preserved the destination on entropy failure, left the state empty when initial allocation failed and allowed disposal after partial queue allocation. |

### Optimized implementations

The [unrolled build](Results/52009269646.json) ran the same seven native checks in each profile. The [vector builds](Results/52014143385.json) extended the [SHAKE-256 comparisons](Results/51902331656.json) to SHAKE-128 and SHAKE-512. The [primitive comparisons](Results/52026400137.json) checked cSHAKE, incremental processing and parallel lanes where available. The [utility cases](Results/52009288672.json) checked encoding, carry, memory, comparison and text operations. Each recorded job in these series passed.

### Trust and deployment

The [specification](../docs/pdf/hkds_specification.pdf) considers client and server compromise in section 11.1. The [formal analysis](../docs/pdf/hkds_formal.pdf) generally assumes secret server roots in section 4.1 and conditions client compromise on freshness. The design conclusions retain those assumptions. Message integrity applies to authenticated operation.

The application protects provisioning and server roots, preserves the terminal counter, frames messages and erases caller-owned sensitive buffers. The receiver must reject reused KSNs using per-device acceptance state that survives restarts. Authentication of a request alone does not establish freshness.

### Profiles and interoperability

Linux exercised SHAKE-128, SHAKE-256 and SHAKE-512. Windows x64 and macOS ARM64 exercised SHAKE-256 in the native matrix. The retained builds identify GCC, MSVC and Apple Clang versions. Additional Linux jobs compared scalar, AVX2, AVX-512 and OpenMP operation in the configurations recorded below.

The [endpoint fixtures](Results/52054602001.json) paired independently compiled compact and unrolled builds in separate processes connected by pipes. Each build served once per profile. The server issued a token and verified the client's authenticated request and recovered payload. Token and request digests agreed across both assignments. This establishes compatibility between two builds of HKDS. A separate [SHAKE-256 fixture](Results/52146908483.json) exercised IPv4 TCP loopback across three processes. It verified token issuance, authenticated request recovery, half-close and end of stream. Both exercises used the same HKDS implementation.

Seven jobs used sanitizers to check selected paths for memory errors, undefined behavior and leaks. The [synchronized queue job](https://github.com/QRCS-CORP/HKDS/actions/runs/52146908483/job/161248584128) ran two participants under ThreadSanitizer with an application mutex. Each completed 4,096 queue exchanges. These jobs reported no sanitizer diagnostics. The [OpenMP token job](#openmp-token-ownership) used a different runtime and workload.

## Execution evidence

**49 successful jobs produced HKDS observations.** One additional [job](https://github.com/QRCS-CORP/HKDS/actions/runs/52146908483/job/161248584253) checked whether the coverage tool could distinguish executed and unexecuted code. Together these account for **50 successful jobs across 17 qualification runs**. Two runs also contained a failed job. The [superseded header fixture](#additional-qualification-results) and [unresolved OpenMP diagnostic](#openmp-token-ownership) are recorded separately.

### Named checks

The first 14 runs comprised the original 42 jobs and four supplemental jobs. The checks column counts each execution, including the same behavior on different configurations. **39 distinct product checks produced 277 passing executions.** The 21 internal self-checks, coverage calibration and synchronization control have separate counts.

| Qualification | Jobs | Checks | GitHub run |
|---|---:|---:|---|
| [Native platforms and OpenMP](Results/51890585041.json) | 6 | 44 | [51890585041](https://github.com/QRCS-CORP/HKDS/actions/runs/51890585041) |
| [ASan, UBSan and leak detection](Results/51898410338.json) | 3 | 21 | [51898410338](https://github.com/QRCS-CORP/HKDS/actions/runs/51898410338) |
| [Default coverage](Results/51898423316.json) | 3 | 21 | [51898423316](https://github.com/QRCS-CORP/HKDS/actions/runs/51898423316) |
| [Packet formats and FIFO](Results/51902317096.json) | 3 | 21 | [51902317096](https://github.com/QRCS-CORP/HKDS/actions/runs/51902317096) |
| [AVX2 and AVX-512](Results/51902331656.json) | 2 | 18 | [51902331656](https://github.com/QRCS-CORP/HKDS/actions/runs/51902331656) |
| [Utility operations](Results/52009288672.json) | 3 | 15 | [52009288672](https://github.com/QRCS-CORP/HKDS/actions/runs/52009288672) |
| [Unrolled permutation](Results/52009269646.json) | 3 | 21 | [52009269646](https://github.com/QRCS-CORP/HKDS/actions/runs/52009269646) |
| [Counter, cache and device lifecycle](Results/52014128637.json) | 3 | 9 | [52014128637](https://github.com/QRCS-CORP/HKDS/actions/runs/52014128637) |
| [Extended vector profiles](Results/52014143385.json) | 4 | 36 | [52014143385](https://github.com/QRCS-CORP/HKDS/actions/runs/52014143385) |
| [cSHAKE and KMAC comparisons](Results/52026400137.json) | 3 | 8 | [52026400137](https://github.com/QRCS-CORP/HKDS/actions/runs/52026400137) |
| [Instrumented interface and lifecycle checks](Results/52026414982.json) | 3 | 37 | [52026414982](https://github.com/QRCS-CORP/HKDS/actions/runs/52026414982) |
| [Cross-build endpoints](Results/52054602001.json) | 3 | 9 | [52054602001](https://github.com/QRCS-CORP/HKDS/actions/runs/52054602001) |
| [API contracts](Results/52054577132.json) | 3 | 12 | [52054577132](https://github.com/QRCS-CORP/HKDS/actions/runs/52054577132) |
| [Supplemental public qualification](Results/52146908483.json) | 4 | 5 | [52146908483](https://github.com/QRCS-CORP/HKDS/actions/runs/52146908483) |
| **Named-check series** | **46** | **277** | **14 runs** |

### Additional qualification results

Four further jobs established distinct properties. The campaign counts each job once, regardless of the number of records or assertions it processed.

| Evidence | Result |
|---|---|
| [Independent callers](Results/52170512488.json) · [Job](https://github.com/QRCS-CORP/HKDS/actions/runs/52170512488/job/161324324856) | Two callers each completed 128 batches with independent state. ThreadSanitizer covered x8 initialization. A separate OpenMP executable checked x64 state mapping with two threads per team. |
| [AVX header exchange](Results/52170512488.json) · [Job](https://github.com/QRCS-CORP/HKDS/actions/runs/52170512488/job/161324324513) | A GCC writer and Clang reader agreed on 4,608 headers spanning six packet types, three profile codes and 256 sequence values. This exercise measured header representation. |
| [Bounded header identity](Results/52170623745.json) · [Job](https://github.com/QRCS-CORP/HKDS/actions/runs/52170623745/job/161324689208) | The C Bounded Model Checker (CBMC) 6.6.0 verified type, protocol, sequence and length preservation over 1,179,648 combinations of type, profile, sequence and length. All 76 checks passed for the selected serialization and extraction functions. |
| [Queue status proof](Results/52198651532.json) · [Job](https://github.com/QRCS-CORP/HKDS/actions/runs/52198651532/job/161415063466) | CBMC 6.6.0 passed all 26 checks, including five assertions on the extracted queue functions. For all 2,144 valid count and depth pairs, the functions returned the expected count, empty and full indicators and preserved both fields. The proof covers read-only metadata at depths 1 through 64. Mutation, storage and ownership lie outside its bounds. |

The [first header fixture](https://github.com/QRCS-CORP/HKDS/actions/runs/52170512488/job/161324324742) used a symbolic input declaration the tool did not recognize. The corrected fixture preserved the domain, bounds, functions and assertions. Only the successful result above counts.

### OpenMP token ownership

**HKDS-OMP-01 · No comparison verdict.** In the [OpenMP job](https://github.com/QRCS-CORP/HKDS/actions/runs/52198651532/job/161415063676), ThreadSanitizer reported a conflict between `pthread_mutex_init` and `pthread_mutex_lock` in `libomp.so.5` after Archer loaded. The process exited with code 66. The trace contains no HKDS source frame. Attribution remains unresolved under E3.

The [run record](Results/52198651532.json) preserves the diagnostic alongside the successful queue proof. Archer warned about false positives in uninstrumented runtime modules. **Zero of 128 planned token comparisons receive credit.** The independent-caller and state-mapping observations above retain their original scope.

### Tool controls

The [tool qualification record](Results/52167139929.json) documents four accepted controls for HKDS. [Hosted results](https://github.com/QRCS-CORP/HKDS/actions/runs/52167139929) confirm GCC race detection, a designated CodeQL diagnostic, a CBMC counterexample trace and six predeclared timing trials. These results establish detector behavior on synthetic inputs.

## Coverage interpretation

The [coverage record](coverage.json) combines line observations across 27 jobs. Branches depend on compiler and build settings, so the report keeps their counts separate.

| Measure | Observed | Target | Decision |
|---|---:|---:|---|
| Executable C lines reached across the combined builds | 5,622 of 5,890 (95.45%) | 95% | Met |
| Branch outcomes reached in each default GCC 14 profile | 451 of 1,154 (39.08%) | 90% | Below target |

The client, server, packet factory and queue reached every measured line in the combined builds. The 268 lines outside that union comprise 204 in self-tests, 37 in Keccak and 27 in utilities. Reaching a line leaves open whether every decision on that line took both paths.

Of the 703 uncovered branch outcomes per default profile, 486 occur on assertion lines in the unoptimized build. All remain in the denominator under E2. The H-05 calibration confirmed line and branch counting for the GCC and gcov versions used by the 27 jobs. The separate AVX writer recorded no taken branches in the two measured production files. Its counters stay separate from the historical union.

## Acceptance boundary

**QRCS closed the functional review for the measured configurations.** The evidence supports correct recovery, rejection and key progression in these cases. The branch coverage gap and the unresolved parallel token check limit wider conclusions.

The [register](claims.json) records **27 scoped acceptances, 40 pending properties and three inapplicable properties** across 70 distinct IDs. The two AT-15 records support one compatibility disposition. The application owns transport framing and partial I/O (AT-09). The loopback fixture exercised one transport arrangement. Epoch token renewal uses the device and server keys without a ratchet, so ratchet synchronization (AT-08) and ratchet security (FP-15) do not apply.

HKDS compiles its own [Keccak](../Source/HKDS/keccak.h) and [utility](../Source/HKDS/utils.h) code. The campaign credits the recorded local checks. Shared controls and upstream QSC results add no HKDS executions. Commercial application assurance has its own evidence.

The register groups nine remaining requirements for full qualification under four review decisions. Pending properties identify gaps in evidence. They do not represent 40 failed tests.

| Decision | Scope for full qualification |
| --- | --- |
| E1 · Design and implementation | Source and design correspondence, independent challenge review and the deployment responsibilities described above. |
| E2 · Coverage | Branch feasibility and the 90% target, with the measured denominators preserved. |
| E3 · Runtime and platforms | Production static analysis, parallel execution including HKDS-OMP-01, stateful input corpus, remaining functional and platform coverage. |
| E4 · Analytical evidence | State transitions and ownership, timing, compiled-code assessment and formal correspondence for 19 applicable objectives. |

## Reproducibility and integrity

The [index](index.json) links each run to an extract with workflow revision, job ID, artifact ID and original ZIP digest. Match the artifact ID to the byte count in `archive_verification.bytes_by_artifact_id`. The 30 December 2026 archive review confirmed that all **56 original archives** matched their recorded SHA-256 digests and sizes. All 125 entries in the 14 internal `SHA256SUMS` inventories also matched.

| Archive disposition | Count |
| --- | ---: |
| Successful jobs with HKDS observations | 49 |
| Coverage calibration only | 1 |
| Separate synthetic control jobs | 4 |
| Superseded header fixture | 1 |
| OpenMP token job without a verdict | 1 |

The 18 hosted runs include the separate control run. The [campaign fixtures](Tests) supplement the [native suite](../Source/HKDSTest). Use the workflow pinned in each extract for its build procedure and flags. The original archives and logs remain part of the campaign record. GitHub applies its own artifact retention periods.

### Findings and source correspondence

- **HKDS-MAC-01.** The [native record](Results/51890585041.json) retains five Linux and Windows results from attempt 1 and only the corrected macOS result from attempt 2.
- **HKDS-BUILD-01.** The six native results used [fd8aac8](https://github.com/QRCS-CORP/HKDS/tree/fd8aac8ca137bc8ebe132ad169998d8e531bb823). The [three-platform release build](https://github.com/QRCS-CORP/HKDS/actions/runs/51894122961) verified removal of three unused utility functions and adds no qualification jobs. The other 40 jobs in the named-check series used the production sources of the accepted baseline.
- **HKDS-NOTICE-01.** [Revision fa9e067](https://github.com/QRCS-CORP/HKDS/commit/fa9e0672448dccfce415e3b4a427aa329ec403c3) aligned QRCS-PREL notices in seven C files and one header. All eight implementation bodies were preserved byte for byte. Add 51 to historical C line numbers for this revision. The [source record](claims.json) preserves the before and after hashes. The [reviewed checkout](https://github.com/QRCS-CORP/HKDS/tree/ad6fac98e06da5fee8167340e68dfce886f76b48/Source/HKDS) retains the same production tree (`31e54d2579c0`).

From the Assurance directory of a checkout with repository line endings, verify the published records and fixtures with the following command.

```sh
sha256sum -c SHA256SUMS
```

The manifest covers the public assurance files and excludes itself. Original artifact digests apply to the downloaded ZIP files. The public JSON files contain selected evidence fields and have their own manifest entries.
