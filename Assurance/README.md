# HKDS implementation assurance

**QRCS accepted the public native HKDS implementation for the functional scope documented here on 26 December 2026.** All 42 GitHub-hosted jobs passed across 13 runs. The campaign recorded 272 executions of 34 named checks and 21 additional internal self-checks. Each job contributes once to the result.

| Record | Scope |
|---|---|
| Acceptance | HKDS-PA-05 · QRCS-PSAAS-1.1 · Scoped functional acceptance |
| Authority | John Underhill, QRCS |
| Publication baseline | [c7ce3a3](https://github.com/QRCS-CORP/HKDS/tree/c7ce3a386617c84c13f06a2b2c35b33c193fe66f) |
| Evidence | [Campaign index](index.json) · [Accepted claims](claims.json) · [Coverage](coverage.json) · [SHA-256 manifest](SHA256SUMS) |

## What the qualification establishes

An HKDS client receives an embedded device key and a device identifier through provisioning. The client processes a server token, builds a local transaction-key cache and advances its counter as it consumes keys. The server uses the key serial number to reconstruct the transaction context. The [native library](../Source/HKDS) implements these operations and the packet and queue interfaces.

The campaign followed the transaction from token processing through message recovery. Known-answer checks compared generated values with expected bytes. Lifecycle checks observed cache renewal, the final counter value and refusal to resume after exhaustion. The token rejection fixture confirmed that the output was cleared and the cache remained empty. Queue checks verified capacity, FIFO order and incomplete batch handling.

The application controls provisioning, framing and durable acceptance state. Message authentication establishes the result for the supplied transaction context. Replay handling across restarts depends on the application's acceptance record. E1 covers those deployment responsibilities.

### Profiles and interoperability

Linux exercised SHAKE-128, SHAKE-256 and SHAKE-512. Windows x64 and macOS ARM64 exercised SHAKE-256 in the native matrix. The retained builds identify GCC, MSVC and Apple Clang versions. Additional Linux jobs compared scalar, AVX2, AVX-512 and OpenMP operation in the configurations recorded below.

The endpoint fixtures paired independently compiled compact and unrolled builds in separate processes connected by pipes. Each build served once per profile. The server issued a token and verified the client's authenticated request and recovered payload. Token and request digests agreed across both assignments. This establishes compatibility between two builds of HKDS. Network transport and independently implemented peers remain outside this result.

Six instrumented jobs exercised selected native and supplemental paths with address, undefined-behaviour and leak checks. The retained logs contained no sanitizer diagnostics. The contract and endpoint jobs used separate build configurations.

## Execution evidence

Select a qualification name for the durable result extract or a run number for the primary GitHub record. Check counts include repeated execution across distinct configurations. Internal self-checks are counted separately.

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
| **Total** | **42** | **272** | **13 runs** |

## Coverage interpretation

Across 27 coverage jobs, the union of executable C source lines reached **5,622 of 5,890 lines (95.45%)**. The client, server, packet factory and queue each reached every measured line across the combined configurations. The remaining 268 lines comprise 204 in self-tests, 37 in Keccak and 27 in utilities.

The combined measurement exceeds the 95% line target. Each default GCC 14 profile recorded **451 of 1,154 branch outcomes (39.08%)** against a 90% target. Of 703 uncovered outcomes per profile, 486 occur on assertion lines in the unoptimized build. All outcomes remain in the denominator. The [coverage record](coverage.json) separates compiler and flag groups because their branch identities differ. E2 governs coverage acceptance.

## Acceptance boundary

The [property register](claims.json) identifies 11 properties with accepted functional evidence, 56 pending properties and three inapplicable properties. The two build findings have verified resolutions. The following engineering decisions remain open for full assurance.

| Decision | Evidence required |
|---|---|
| **E1 · Design and implementation** | Complete specification and source correspondence for the 16 production files, the challenge review and the deployment contract for provisioning, framing and persistent state. |
| **E2 · Toolchain and coverage** | Resolve shared control records H-03, H-04, H-05, H-07 and H-08. Confirm GCC coverage measurement and branch feasibility. |
| **E3 · Runtime and platforms** | Reconcile current analyzer and concurrency evidence, failure handling, input corpus results, remaining functional postconditions and hosted transport coverage. |
| **E4 · Formal and analytical evidence** | Establish model correspondence and applicable formal, bounded, timing and compiled-code results for the production scope. |

The [formal analysis](../docs/pdf/hkds_formal.pdf) supplies design context. Formal lemmas remain under E4. HKDS compiles local Keccak and utility code. The campaign credits the recorded HKDS checks directly and counts no shared tool controls or upstream QSC results as HKDS executions. Commercial SDK qualification is separate.

## Reproducibility and integrity

Each extract identifies the workflow revision, source revision, job and attempt, configuration digest, toolchain, named verdicts and original artifact SHA-256. The pinned workflow supplies the complete build procedure, including the Windows compiler invocation. The [campaign fixtures](Tests) supplement the [native suite](../Source/HKDSTest). Original archives and logs remain in the retained campaign record. GitHub artifact availability follows hosted retention periods.

The six native jobs used [fd8aac8](https://github.com/QRCS-CORP/HKDS/tree/fd8aac8ca137bc8ebe132ad169998d8e531bb823). The only subsequent production change removed three unused static functions from utilities. The [three-platform build](https://github.com/QRCS-CORP/HKDS/actions/runs/51894122961) verified that change separately. The other 36 jobs used the same 16 production files as the publication baseline.

From the Assurance directory of a checkout with repository line endings, verify the published records and fixtures with the following command.

```sh
sha256sum -c SHA256SUMS
```

The manifest covers the public assurance files and excludes itself. Original artifact digests apply to the downloaded ZIP files. The public JSON files contain selected evidence fields and have their own manifest entries.
