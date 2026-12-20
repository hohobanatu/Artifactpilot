# Limitations

## Platform and format limits

- Core inspection is offline and uses Node built-ins only. XZ, Zstandard, and bzip2 DEB compression is reported as blocked unless a trusted host supplies a decoder.
- Android binary XML support is intentionally limited to package, version, SDK, and permission metadata. Signature presence is not signature verification.
- No Android device or emulator is attached or controlled. Installation and startup require a disposable emulator observed by a trusted host.
- PE certificate-table presence is not Authenticode verification. Wine smoke testing is not native Windows proof.
- AppImage filesystem indicators do not prove payload safety or runtime readiness. ArtifactPilot never executes `--appimage-extract`; FUSE and extracted execution are separate scopes.
- ZIP legacy non-UTF-8 name encodings are decoded lossily. Encrypted entries and expansion beyond configured limits remain blocked.
- Web inspection does not execute project JavaScript, follow remote URLs, or prove browser behavior without a separate offline loopback host.
- Likely glibc versions are informational. They do not prove Ubuntu 22.04, 24.04, or 26.04 compatibility and do not replace an exact target dependency check.
- Unknown formats are reported explicitly and are not assigned a runtime plan.
- Inspection deadlines are cooperative checks between parser operations. They do not replace hard CPU, memory, filesystem, or network isolation in a trusted executor.

## Execution boundary

No real sandbox lifecycle is demonstrated in this repository. A trusted host must provide an executor, an explicit per-target/digest grant, bounded stages, cleanup, and observations. Execution policy fields are validated and passed to that executor, but CPU, memory, filesystem, process, and network isolation are not implemented by the in-process library. The included fake host tests orchestration only and never counts as real evidence. No host sudo, Docker socket exposure, arbitrary mounts, privileged containers, external uploads, or maintainer-script execution is provided.

## Provenance and reproducibility

DSSE verification supports Ed25519 keys and the in-toto Statement v1/SLSA provenance predicate allowlist. It does not verify every possible signer, builder, key-management, or predicate profile. A valid attestation is not a runtime PASS. `SOURCE_DATE_EPOCH` makes metadata reproducible; benchmark durations and RSS remain measured values and therefore are not bit-reproducible evidence.

## Reporting boundaries

Reports contain normalized relative subject names and metadata, not absolute host paths, secrets, or raw artifact contents. Imported reports and evidence remain untrusted. Agent summaries are serialized JSON within a configurable UTF-8 byte budget and prioritize blockers without truncating invalid JSON.

## Verification limits

The oracle and benchmarks use synthetic fixtures on the recorded Node/OS platform. They do not fabricate unavailable platforms or performance. See `oracle/results.json`, `oracle/verification.log`, and `scripts/benchmark-results.json` for actual outcomes and unknowns.
