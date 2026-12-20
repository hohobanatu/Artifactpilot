# ArtifactPilot audit and enhancement plan

## Scope and baseline

Audit scope: strict TypeScript source, CLI and JSONL request handling, binary parsers, evidence gates, executor interface, tests, oracle, benchmarks, documentation, dependencies, and release process. Baseline verification on Node v22.24.0 (Linux x64): 54/54 tests, 75/75 independent oracle checks, zero npm audit vulnerabilities, and no runtime dependencies or network calls in `src`.

Enhanced verification on the same platform: 67/67 tests, 81/81 independent oracle checks, 500/500 seeded fuzz cases with zero unexpected exceptions, and zero survived evidence-gate mutations. Exact current values are recorded in `release/results.json`.

## Findings and remediation

| Severity | Finding | Remediation |
| --- | --- | --- |
| High | Runtime acceptance must never trust imported JSON, fake hosts, or embedded trusted-looking events. | Preserved host-owned bindings and added regression/mutation coverage for forged runtime passes, embedded trusted events, replay, conflicts, stale events, and digest/target mismatches. |
| High | Malformed binary input could cause parser exceptions or denial of service. | Wrapped ELF parsing safely, removed quadratic section-name lookup, fixed canonical serialization of undefined values, and added a deterministic 500-case mutation suite. |
| Medium | Reports and release evidence had avoidable timestamp variability. | Added `SOURCE_DATE_EPOCH` support to inspection, SBOM, oracle, benchmark, fuzz, and release metadata. Benchmark measurements remain real and are not normalized. |
| Medium | Dependency and provenance information was difficult to consume externally. | Added offline CycloneDX 1.6 SBOM output and DSSE/in-toto/SLSA provenance verification with explicit Ed25519 trust anchors. |
| Medium | Executor grants did not express resource/action policy as clearly as required. | Added policy validation for byte, entry, step, CPU, memory, timeout, action, and network constraints. The trusted executor remains responsible for enforcing CPU, memory, filesystem, and network isolation. |
| Low | Documentation did not explain the enhanced integration surface. | Added this audit, SBOM and attestation commands, reproducibility instructions, policy guidance, and limitation notes. |

## Top five enhancements, prioritized by impact / effort / risk

| Priority | Enhancement | Impact | Effort | Risk | Implementation status |
| --- | --- | --- | --- | --- | --- |
| 1 | Deterministic parser fuzzing and malformed-input hardening | High | Low | Low | Implemented: 500 seeded mutations, zero unexpected exceptions; regression tests added. |
| 2 | Offline signed provenance with DSSE, in-toto, and SLSA | Very high | High | High | Implemented: Ed25519 PAE verification, explicit trust anchors, subject digest and predicate allowlists. Provenance does not independently bless runtime checks. |
| 3 | CycloneDX SBOM generation | High | Medium | Medium | Implemented: root artifact, files, dependencies, ABI/import metadata, and deterministic timestamps. |
| 4 | Reproducible reports and release metadata | Medium-high | Medium | Low-medium | Implemented: `SOURCE_DATE_EPOCH`; source/dist archives remain deterministic, while benchmark evidence intentionally contains measurements. |
| 5 | Stronger executor policy and sandbox reference guidance | High | Medium | High | Policy enforcement added to the typed grant. A real disposable sandbox lifecycle remains blocked until a trusted executor is configured. |

The order favors immediate parser safety, then supply-chain evidence, inventory, reproducibility, and finally the highest-risk execution boundary.

## Web references consulted

- [SLSA provenance specification](https://slsa.dev/spec/v1.0/provenance): artifact subjects, builder identity, build definition, and verification responsibilities. The page notes that newer minor versions exist; the implemented predicate URI remains the stable `https://slsa.dev/provenance/v1` identifier.
- [DSSE JSON envelope specification](https://github.com/secure-systems-lab/dsse/blob/v1.0.0/envelope.md): payload, payload type, signatures, and PAE signing model.
- [Node.js crypto documentation](https://nodejs.org/api/crypto.html): built-in Ed25519 key import and one-shot signature verification, avoiding a new runtime dependency.
- [OWASP CycloneDX specification](https://github.com/CycloneDX/specification): ECMA-424 SBOM formats, components, dependencies, and media types.
- [Android Zip Path Traversal guidance](https://developer.android.com/privacy-and-security/risks/zip-path-traversal): canonical path validation, traversal, and extraction risks.
- [Reproducible Builds: SOURCE_DATE_EPOCH](https://reproducible-builds.org/docs/source-date-epoch/): standardized timestamps for reproducible output.
- [gVisor documentation](https://gvisor.dev/): user-space kernel isolation and least-privilege sandbox guidance. No gVisor deployment is claimed by this repository.
- [GitHub Actions Node.js CI documentation](https://docs.github.com/en/actions/automating-builds-and-tests/building-and-testing-nodejs) and [setup-node](https://github.com/actions/setup-node): version-matrix CI pattern used by the new workflow.

## Additional scoped enhancements

Only two further changes were justified after the first enhancement round:

1. **CI across Node 22 and 24 with release verification.** The workflow runs build, tests, independent oracle, fuzzing, dependency audit, release construction, and hash verification. This uses the official GitHub Actions Node setup pattern and does not add application dependencies.
2. **Cooperative inspection deadlines.** `InspectOptions.timeoutMs` and `artifactpilot inspect --timeout-ms` bound parser work and return exit code 2 with a structured timeout error. Synchronous decompression remains bounded by output limits; hard CPU, memory, filesystem, and network isolation still requires the trusted executor.

Additional provenance systems, keyless signing, network vulnerability matching, more archive decoders, browser/device executors, lint/coverage dependencies, and a real sandbox without an available trusted executor were deliberately rejected as redundant, risky, or outside the offline trust boundary.

## Remaining technical debt

- A real disposable sandbox executor and one synthetic benign DEB lifecycle are not demonstrated.
- XZ, Zstandard, and bzip2 decoding require a trusted host decoder.
- Binary Android manifest handling is metadata-focused, not a complete Android package verifier.
- Node 24 execution and non-Linux platform performance remain unverified.
- CPU, memory, filesystem, and network isolation must be enforced by the trusted executor; the library does not claim to provide them.
