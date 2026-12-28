# HKDS implementation assurance

**QRCS closed the public native campaign with scoped functional acceptance on 27 December 2026.** The record contains 50 successful qualification jobs across 17 GitHub-hosted runs. One OpenMP job remains unresolved and is excluded from that total. Four additional synthetic jobs established tool behaviour. The acceptance covers the functions, revisions and configurations identified below.

| Record | Scope |
|---|---|
| Acceptance | HKDS-FINAL-03 · QRCS-PSAAS-1.1 · Scoped functional acceptance |
| Authority | John Underhill, QRCS |
| Original acceptance · 26 December 2026 | [c7ce3a3](https://github.com/QRCS-CORP/HKDS/tree/c7ce3a386617c84c13f06a2b2c35b33c193fe66f) |
| Consolidated source | [Public native implementation](../Source/HKDS) · [Pinned tree](https://github.com/QRCS-CORP/HKDS/tree/9ba18bfb4ee54dd222ad5b6f8d7c2788c65c7476/Source/HKDS) |
| Evidence | [Campaign index](index.json) · [Accepted claims](claims.json) · [Coverage](coverage.json) · [SHA-256 manifest](SHA256SUMS) |

## What the qualification establishes

An HKDS client receives an embedded device key and a device identifier through provisioning. The client processes a server token, builds a local transaction-key cache and advances its counter as it consumes keys. The server uses the key serial number to reconstruct the transaction context. The [native library](../Source/HKDS) implements these operations and the packet and queue interfaces.

The campaign followed the transaction from token processing through message recovery. Known-answer checks compared generated values with expected bytes. Lifecycle checks observed cache renewal, the final counter value and refusal to resume after exhaustion. The token rejection fixture confirmed that the output was cleared and the cache remained empty. Queue checks verified capacity, FIFO order and incomplete batch handling.

The application controls provisioning, framing and durable acceptance state. Message authentication establishes the result for the supplied transaction context. Replay handling across restarts depends on the application's acceptance record. E1 covers those deployment responsibilities.

### Profiles and interoperability

Linux exercised SHAKE-128, SHAKE-256 and SHAKE-512. Windows x64 and macOS ARM64 exercised SHAKE-256 in the native matrix. The retained builds identify GCC, MSVC and Apple Clang versions. Additional Linux jobs compared scalar, AVX2, AVX-512 and OpenMP operation in the configurations recorded below.

The endpoint fixtures paired independently compiled compact and unrolled builds in separate processes connected by pipes. Each build served once per profile. The server issued a token and verified the client's authenticated request and recovered payload. Token and request digests agreed across both assignments. This establishes compatibility between two builds of HKDS. A separate SHAKE-256 fixture exercised IPv4 TCP loopback across three processes. It verified token issuance, authenticated request recovery, half-close and end of stream. Both exercises used the same HKDS implementation.

Seven jobs exercised selected paths with address, undefined-behaviour and leak checks. The supplemental job verified entropy refusal, initial allocation failure and disposal of a partially allocated queue. Another job ran two participants under ThreadSanitizer with an application mutex. Each completed 4,096 queue exchanges. These earlier jobs reported no sanitizer diagnostics.

## Execution evidence

The first 14 runs recorded 277 executions of 39 named product checks, plus 21 internal self-checks. The table counts executions across configurations. The supplemental row includes a calibration-only job and a queue job with a separate synchronization control. Both tool controls are counted separately from product executions.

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
| [Independent callers](Results/52170512488.json) · [Run](https://github.com/QRCS-CORP/HKDS/actions/runs/52170512488) | Two callers each completed 128 batches with independent state. ThreadSanitizer covered x8 initialization. A separate OpenMP executable checked x64 state mapping with two threads per team. |
| [AVX header exchange](Results/52170512488.json) · [Run](https://github.com/QRCS-CORP/HKDS/actions/runs/52170512488) | A GCC writer and Clang reader agreed on 4,608 headers spanning six packet types, three profile codes and 256 sequence values. This exercise measured header representation. |
| [Bounded header identity](Results/52170623745.json) · [Run](https://github.com/QRCS-CORP/HKDS/actions/runs/52170623745) | CBMC verified the four field identities over 1,179,648 combinations of type, profile, sequence and length. All 76 checks passed for the selected serialization and extraction functions. |
| [Queue status proof](Results/52198651532.json) · [Job](https://github.com/QRCS-CORP/HKDS/actions/runs/52198651532/job/161415063466) | CBMC 6.6.0 passed all 26 checks, including five assertions on the extracted queue functions. For all 2,144 valid count and depth pairs, the functions returned the expected count, empty and full indicators and preserved both fields. The proof covers depths 1 through 64. |

### OpenMP token ownership

The [final run](https://github.com/QRCS-CORP/HKDS/actions/runs/52198651532) recorded the successful queue proof and a [failed OpenMP job](https://github.com/QRCS-CORP/HKDS/actions/runs/52198651532/job/161415063676). **HKDS-OMP-01 remains open.** ThreadSanitizer reported a conflict between pthread_mutex_init and pthread_mutex_lock in libomp.so.5 after Archer loaded. The process stopped with exit code 66 before the token comparison verdict. The trace contains no HKDS source frame. Attribution remains unresolved.

Archer warned that uninstrumented runtime modules can produce false positives. The [evidence record](Results/52198651532.json) preserves the diagnostic. The planned 128 comparisons receive no qualification credit. The earlier independent-caller and state-mapping results retain their original scope.

The [tool qualification record](Results/52167139929.json) documents four accepted controls for HKDS. [Hosted results](https://github.com/QRCS-CORP/HKDS/actions/runs/52167139929) confirm GCC race detection, a designated CodeQL diagnostic, a CBMC counterexample trace and six predeclared timing trials. These results establish detector behaviour on synthetic inputs.

## Coverage interpretation

Across the original 27 coverage jobs, the union of executable C source lines reached **5,622 of 5,890 lines (95.45%)**. The client, server, packet factory and queue each reached every measured line across the combined configurations. The remaining 268 lines comprise 204 in self-tests, 37 in Keccak and 27 in utilities.

The combined measurement exceeds the 95% line target. Each default GCC 14 profile recorded **451 of 1,154 branch outcomes (39.08%)** against a 90% target. Of 703 uncovered outcomes per profile, 486 occur on assertion lines in the unoptimized build. All outcomes remain in the denominator. The [coverage record](coverage.json) separates compiler and flag groups because their branch identities differ. E2 governs coverage acceptance. The H-05 calibration confirmed executed and unexecuted lines and branch outcomes with the GCC and gcov versions recorded for all 27 coverage jobs. The separate AVX writer recorded no taken branches in the two measured production files. Its counters remain separate from the historical union.

## Acceptance boundary

The [property register](claims.json) records **27 scoped dispositions, 40 pending properties and three inapplicable properties**. Scoped acceptance preserves the original functional decision and the limits of each subsequent observation. Full qualification remains open across nine requirements and the associated engineering reviews.

| Area | Remaining scope |
|---|---|
| E1 · Design and implementation | Complete source and design correspondence, the challenge review and deployment responsibilities for provisioning, framing and durable state. |
| E2 · Coverage | Resolve branch feasibility and the 90% branch target. HKDS accepted the four corrective tool controls. |
| E3 · Runtime and platforms | Resolve HKDS-OMP-01 and complete production static analysis, parallel concurrency assessment, stateful input corpus qualification and remaining functional and platform obligations. |
| E4 · Analytical evidence | Complete bounded verification of state transitions and ownership, product timing and binary assessment, and formal correspondence for 19 applicable objectives. |

The [specification](../docs/pdf/hkds_specification.pdf) describes client and server compromise in §11.1. The [formal analysis](../docs/pdf/hkds_formal.pdf) generally assumes that server root keys remain secret in §4.1. Its conditional results apply within those assumptions. The application must preserve per-device acceptance state across restarts and reject reused key serial numbers. Integrity claims apply to authenticated operation.

HKDS compiles local Keccak and utility code. The campaign credits the recorded HKDS checks directly and counts no shared tool controls or upstream QSC results as HKDS executions. Commercial SDK qualification is separate.

## Reproducibility and integrity

The [index](index.json) links the run extracts to their workflow revisions, job identifiers and original artifact digests. The evidence history retains one superseded proof fixture attempt. The 56 verified archives cover 50 successful qualification jobs, four synthetic controls, the superseded attempt and the unresolved OpenMP job. The pinned workflow supplies the complete build procedure, including the Windows compiler invocation. The [campaign fixtures](Tests) supplement the [native suite](../Source/HKDSTest). Original archives and logs remain in the retained campaign record. GitHub artifact availability follows hosted retention periods.

The six original native jobs used [fd8aac8](https://github.com/QRCS-CORP/HKDS/tree/fd8aac8ca137bc8ebe132ad169998d8e531bb823). The [three-platform build](https://github.com/QRCS-CORP/HKDS/actions/runs/51894122961) verified removal of three unused utility functions. The other 40 jobs in the named-check series used checkouts with the same production sources as the accepted baseline.

[Revision fa9e067](https://github.com/QRCS-CORP/HKDS/commit/fa9e0672448dccfce415e3b4a427aa329ec403c3) aligned QRCS-PREL notices in seven C files and one header. All eight implementation bodies were preserved byte for byte. Historical coverage uses the original line numbers. Add 51 lines to locate a C statement in this notice revision. The [source correspondence record](claims.json) preserves the before and after hashes.

From the Assurance directory of a checkout with repository line endings, verify the published records and fixtures with the following command.

```sh
sha256sum -c SHA256SUMS
```

The manifest covers the public assurance files and excludes itself. Original artifact digests apply to the downloaded ZIP files. The public JSON files contain selected evidence fields and have their own manifest entries.
