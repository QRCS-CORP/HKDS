# HKDS · Hierarchical Key Derivation System

HKDS is a C library for point-of-sale terminals and transaction servers. A terminal obtains an authenticated token and derives a batch of transaction keys locally. The server reconstructs the keys for each request from its master key material and the key serial number. It does not need a copy of the terminal’s key cache.

**The native transaction checks passed on Linux, Windows x64 and macOS ARM64.** Linux covered all three HKDS profiles. Windows and macOS covered SHAKE-256. QRCS closed the public campaign with **scoped functional acceptance on 27 December 2026**.

[Assurance assessment](Assurance/README.md) · [Protocol specification](docs/pdf/hkds_specification.pdf) · [API reference](https://qrcs-corp.github.io/HKDS/) · [Build the library](#build-the-library) · [License](License.txt)

## Assurance

Can a terminal protect a payment, change keys when its cache runs out and stop safely at its final counter? QRCS tested each step with a terminal and server that started from matching provisioning data. The checks included incorrect inputs and boundary conditions as well as ordinary transactions.

| Test | What QRCS did and observed |
|---|---|
| [Transaction recovery](Assurance/Results/51890585041.json) | Compared output with known answers, then encrypted and recovered messages. The recorded results matched on Linux, Windows x64 and macOS ARM64 in the profiles listed above. |
| [Invalid token and short key window](Assurance/Results/52054577132.json) | Changed the token tag. The terminal rejected the token, cleared the output and kept the cache empty. The server also rejected an authenticated request with only one key left in the cache. |
| [Key renewal and exhaustion](Assurance/Results/52014128637.json) | Sent authenticated messages on either side of a cache change. Both arrived intact. In a separate check the terminal used its last key once, then refused another encryption even after a refill attempt. |
| [Compatibility](Assurance/Results/52054602001.json) | Ran separately compiled compact and unrolled builds in opposite roles, then reversed the roles. Both assignments produced matching token and request digests in all three profiles. |

**Results.** The [campaign](Assurance/README.md#execution-evidence) recorded 49 successful jobs with HKDS observations and one successful coverage calibration. The first 14 runs account for **277 executions of 39 distinct checks**. Separate [bounded checks](Assurance/README.md#additional-qualification-results) verified packet header fields and queue status within stated limits.

**Conclusion.** QRCS accepted the tested transaction behavior. Combined line coverage reached 95.45%. Each of the three default GCC 14 builds reached 39.08% branch coverage, below the 90% target. A separate [OpenMP token job](Assurance/README.md#openmp-token-ownership) stopped before a comparison verdict. [Full qualification](Assurance/README.md#acceptance-boundary) remains open. Applications must still track accepted requests to reject replays.

[Read the assessment](Assurance/README.md) · [Inspect the job records](Assurance/index.json) · [Review the property decisions](Assurance/claims.json)

## How a transaction works

1. **Provision the terminal.** The server derives an embedded device key from the base derivation key and the 12-byte device identity. The provisioning system installs the device key and identity on the terminal. Server root keys stay with the server.
2. **Obtain a token.** The 16-byte key serial number (KSN) combines the device identity with a four-byte big-endian key counter. The server uses the device and counter epoch to generate a token, then protects it for that terminal.
3. **Prepare the cache.** The terminal verifies the token’s authentication tag before recovering the token. It derives the transaction-key cache from the token and embedded device key.
4. **Protect the message.** The terminal supplies the starting KSN with the request. It clears each used cache entry and advances the counter until the last representable key. At that point it marks the counter exhausted. The server uses the KSN to derive the corresponding keys and process the request.

| [Client operation](Source/HKDS/hkds_client.h) | Cache entries per successful call | Output for a 16-byte message |
| --- | ---: | --- |
| `hkds_client_encrypt_message` | 1 | 16-byte ciphertext |
| `hkds_client_encrypt_authenticate_message` | 2 | 16-byte ciphertext and 16-byte KMAC tag |

The authenticated operation requires two entries in the same cache. Tokens renew at cache boundaries. The counter measures keys consumed, so the number of messages per token depends on the operation.

**Application responsibilities.** Protect provisioning and key storage, preserve counter and exhaustion state across restarts, and frame each request with its KSN. Use authenticated operation when message integrity is required. The receiving application must retain per-device acceptance state across restarts and reject reused KSNs.

## Implementation

| Component | Purpose |
| --- | --- |
| [Client](Source/HKDS/hkds_client.h) and [server](Source/HKDS/hkds_server.h) | Device initialization, token exchange, key derivation and message processing |
| [Packet factory](Source/HKDS/hkds_factory.h) and [queue](Source/HKDS/hkds_queue.h) | Packet representation and FIFO batch processing |
| [Configuration](Source/HKDS/hkds_config.h) and [Keccak](Source/HKDS/keccak.h) | Profile selection, sizes and local SHAKE and KMAC operations |
| [Native suite](Source/HKDSTest) and [assurance fixtures](Assurance/Tests) | Known answers, protocol cycles, stress, vector equivalence and targeted checks |

The default profile is `HKDS_SHAKE_256`. The other configurations are `HKDS_SHAKE_128` and `HKDS_SHAKE_512`. The 512 profile is an HKDS extension. Use the same profile on both endpoints.

## Build the library

The [CMake project](CMakeLists.txt) specifies C11 and a minimum CMake version of 3.12. With CMake 3.13 or later and a C compiler, run these commands from the repository root.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --target hkds
```

The static library goes under `build/lib`. Multi-configuration generators may add a configuration subdirectory. The native test program is a separate project.

### Windows

Open [Source/HKDSTest.sln](Source/HKDSTest.sln) in Visual Studio 2022 with the C++ desktop tools. Select Release and x64. Match the instruction set for the library and test project to the host processor. Build the solution and select `HKDSTest` as the startup project for interactive use.

### Linux and macOS

The [hosted build](.github/workflows/build.yml) uses Ninja. Add `-G Ninja` to the configure command to use it in a fresh build directory. Eclipse settings are available for [Ubuntu](Eclipse/Ubuntu) and [macOS](Eclipse/MacOS). Keep compiler and processor options consistent between the library and its caller.

### Native suite

The [console program](Source/HKDSTest/hkds_main.c) starts with self-checks and offers separate prompts for operational tests and benchmarks. The [execution evidence](Assurance/README.md#execution-evidence) links the exact hosted configurations and retained results. Benchmark output measures performance separately from those results.

## Documentation and commercial use

- [Protocol summary](docs/pdf/hkds_summary.pdf) and [specification](docs/pdf/hkds_specification.pdf) describe the roles, data formats and key hierarchy.
- [Formal analysis](docs/pdf/hkds_formal.pdf) gives the design assumptions and analytical results. The [acceptance boundary](Assurance/README.md#acceptance-boundary) explains how they apply to this implementation.
- [HKDS Enterprise](https://qrcscorp.ca/technology/hkds.html) provides managed provisioning, persistent replay protection, key storage, administration, payment integration and DUKPT migration tools. Contact QRCS for a commercial evaluation.

This repository supplies the protocol implementation and test suite for research and evaluation under the terms below.

## License

### Investment and Licensing Inquiries

QRCS is currently seeking a corporate investor for this technology.  
Parties interested in licensing or investment should contact us at **contact@qrcscorp.ca**  
For a full inventory of our products and services, visit [qrcscorp.ca](https://www.qrcscorp.ca).

---

### Patent Notice

One or more patent applications (provisional and/or non-provisional) covering aspects of this software have been filed with the United States Patent and Trademark Office (USPTO). Unauthorized use may result in patent infringement liability.

---

### QRCS Public Research and Evaluation License (QRCS-PREL), 2025–2026

This repository contains cryptographic reference implementations, test code, and supporting materials published by **Quantum Resistant Cryptographic Solutions Corporation (QRCS)** for the purposes of public review, cryptographic analysis, interoperability testing, and evaluation.

All source code and materials in this repository are provided under the **Quantum Resistant Cryptographic Solutions Public Research and Evaluation License (QRCS-PREL), 2025–2026**, unless explicitly stated otherwise.

**Permitted use:**
- Public access, non-commercial research, evaluation, and testing

**Not permitted without a separate written commercial agreement:**
- Production deployment or operational use
- Incorporation into any commercial product or service
- Certified or supported builds

The public availability of this repository is intentional and is provided to support cryptographic transparency, independent security assessment, and compliance with applicable cryptographic publication and export regulations.

For commercial licensing, supported implementations, or integration inquiries, contact: **licensing@qrcscorp.ca**

---

*Quantum Resistant Cryptographic Solutions Corporation — All rights reserved, 2026.*
