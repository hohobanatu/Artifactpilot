# Threat model

## Trust boundary

ArtifactPilot inspects bytes supplied by a caller. The inspector does not execute inspected projects, maintainer scripts, project JavaScript, AppImage payloads, EXEs, APKs, or archive entries. Optional tools are not resolved from a project-controlled `PATH`.

There are three evidence sources:

1. `local_inspection`: structural observations made by ArtifactPilot from the exact subject hash.
2. `trusted_host_observation`: an observation explicitly supplied by a trusted host through a separate callback.
3. `imported_claim`: external JSON evidence, which is untrusted by default and cannot bless acceptance.

A fake host is always untrusted for acceptance, even when it returns a passing status.

DSSE/in-toto provenance is verified only against explicit Ed25519 trust anchors, an allowed predicate list, and the exact subject SHA-256. A valid provenance attestation establishes builder provenance; it does not independently establish installation, launch, smoke, removal, or acceptance. Private signing keys are never accepted as trust anchors or included in reports.

## Runtime evidence gates

Runtime stages require a trusted host observation bound to all of the following:

- job nonce;
- target id;
- tool name and version;
- check id and stage;
- unchanged subject SHA-256.

The evaluator rejects binding mismatches, replay, conflicts, stale observations, observer denial, and fake-host claims. Imported evidence is preserved for chronology but does not change acceptance. A user-supplied JSON boolean or a forged runtime `passed` field is downgraded to incomplete evidence. Missing evidence is distinct from a demonstrated failure.

A dependency simulation is not an installation. A failed install followed by a successful simulation remains a failed install. Structural validity and runtime readiness are reported separately.

## Execution grants

The library does not grant permissions. `runPlanSteps` requires an explicit grant containing an approval id, sandbox id, target, subject digest, job nonce, and allowed stages. A target or digest change requires renewed approval. Steps are typed data with timeouts, not shell strings.

A trusted executor must provide disposable isolation, bounded bytes/entries/CPU/memory/time, revalidation of the subject digest before each stage, no host maintainer-script execution, no host sudo, no Docker socket exposure to workloads, no arbitrary mounts, no privileged containers, and no external uploads. The optional execution policy expresses these limits, but the executor remains responsible for enforcing CPU, memory, filesystem, process, and network controls. On timeout or cancellation, only resources created by that request are stopped and cleaned.

## Input and archive safety

The inspector rejects links and special files at the subject root, detects changes during reads, bounds file and archive sizes, applies cooperative inspection deadlines, and never extracts archives into a user tree. ZIP and tar checks cover traversal, links, duplicates, case/Unicode collisions, encryption, corruption, recursion/expansion limits, and local/central inconsistencies. Reports omit absolute host paths, secrets, and raw artifact contents.

## Residual risks

Binary parsers can have implementation bugs. Optional decoders and signature verifiers must be independently trusted and verified by the host. The synthetic oracle reduces but does not eliminate parser risk. No real sandbox lifecycle is claimed without a configured trusted executor.
