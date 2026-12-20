import { finalizeReport, makeCheck, remediationFor, reportId } from './report.js';
import { resolveTarget } from './targets.js';
import type { ArtifactReport, Check, CheckStage, PlanStep, Target } from './types.js';

function planned(source: ArtifactReport, stage: CheckStage, status: Check['status'], reasonCode: string, scope: string, required: boolean, summary: string, suffix = ''): Check {
  const check = makeCheck({
    kind: source.subject.kind,
    stage,
    status,
    reasonCode,
    scope,
    target: source.target,
    subject: source.subject,
    required,
    trusted: false,
    summary,
    suffix,
  });
  check.evidenceRefs = [];
  return check;
}

function upsert(report: ArtifactReport, check: Check): void {
  const index = report.checks.findIndex((candidate) => candidate.id === check.id);
  if (index >= 0) report.checks[index] = check;
  else report.checks.push(check);
}

function versionParts(value: string): number[] {
  return value.replace(/^GLIBC_/, '').split('.').map((part) => Number(part) || 0);
}

function versionGreater(left: string, right: string): boolean {
  const a = versionParts(left);
  const b = versionParts(right);
  return (a[0] ?? 0) > (b[0] ?? 0) || ((a[0] ?? 0) === (b[0] ?? 0) && (a[1] ?? 0) > (b[1] ?? 0));
}

function actionFor(stage: CheckStage, kind: string, suffix = ''): PlanStep['action'] {
  if (stage === 'dependencies') return 'simulate_dependencies';
  if (stage === 'install') return 'install';
  if (stage === 'launch') return 'launch';
  if (stage === 'uninstall') return 'uninstall';
  if (stage === 'smoke') return kind === 'web' || suffix === 'web' || suffix === 'browser' ? 'browser_smoke' : 'smoke';
  if (suffix === 'signature') return 'verify_signature';
  return 'inspect';
}

export function planVerification(source: ArtifactReport, targetValue?: string | Target): ArtifactReport {
  if (source.schemaVersion !== 1 || (source.type !== 'inspection' && source.type !== 'plan')) throw new Error('A schemaVersion 1 inspection or plan is required');
  const target = resolveTarget(targetValue ?? source.target);
  const report: ArtifactReport = {
    ...source,
    type: 'plan',
    id: reportId(source.subject, target, 'plan'),
    target,
    checks: source.checks.map((check) => ({ ...check, evidenceRefs: [...check.evidenceRefs] })),
    evidence: source.evidence.map((event) => ({ ...event })),
    warnings: [...source.warnings],
    limitations: [...source.limitations],
    capabilitiesNeeded: [...source.capabilitiesNeeded],
    agentSummary: undefined,
  };
  if (target.id !== source.target.id) report.warnings.push('Target changed; a new host approval is required.');
  for (const check of report.checks) {
    if (check.stage === 'identity' || check.stage === 'structure') check.required = true;
  }
  const kind = source.subject.kind;
  const identity = report.checks.find((check) => check.stage === 'identity');
  const hasLaunchable = identity?.details?.hasLaunchable === true;
  const webPackage = identity?.details?.webPackage === true;
  const add = (stage: CheckStage, status: Check['status'], reason: string, scope: string, required: boolean, summary: string, suffix = '') => {
    upsert(report, planned({ ...report, target }, stage, status, reason, scope, required, summary, suffix));
  };
  if (kind === 'deb') {
    add('dependencies', 'unknown', 'plan_only', 'isolated_dependency_solver_simulation', true, 'Dependency simulation is required and is not an installation.');
    add('install', 'unknown', 'plan_only', 'real_isolated_installation', true, 'A real isolated DEB installation is required.');
    add('launch', hasLaunchable ? 'unknown' : 'not_applicable', hasLaunchable ? 'plan_only' : 'no_launchable_payload', hasLaunchable ? 'isolated_application_launch' : 'no_launchable_payload', hasLaunchable, hasLaunchable ? 'Launch requires an isolated target.' : 'No launchable payload was detected.', hasLaunchable ? '' : 'not_applicable');
    add('smoke', hasLaunchable ? 'unknown' : 'not_applicable', hasLaunchable ? 'plan_only' : 'no_launchable_payload', hasLaunchable ? 'isolated_health_and_primary_interaction' : 'no_launchable_payload', hasLaunchable, hasLaunchable ? 'Health and primary interaction require an isolated target.' : 'No launchable payload was detected.', hasLaunchable ? '' : 'not_applicable');
    add('uninstall', 'unknown', 'plan_only', 'real_isolated_removal', true, 'Removal must be observed in the same isolated target.');
    const compatibilityReasons: string[] = [];
    const debArchitecture = identity?.details?.architecture;
    const architectureMap: Record<string, string> = { amd64: 'x64', arm64: 'arm64', i386: 'x86', all: 'all' };
    const mappedArchitecture = typeof debArchitecture === 'string' ? architectureMap[debArchitecture] : undefined;
    if (mappedArchitecture && mappedArchitecture !== 'all' && !['generic', 'unknown'].includes(target.architecture) && mappedArchitecture !== target.architecture) {
      compatibilityReasons.push(`target_architecture_mismatch:${debArchitecture}:${target.architecture}`);
    }
    const floor = identity?.details?.glibcFloor;
    const baseline = target.platform === 'ubuntu-22.04' ? '2.35' : target.platform === 'ubuntu-24.04' ? '2.39' : undefined;
    if (typeof floor === 'string' && floor && baseline && versionGreater(floor, baseline)) compatibilityReasons.push(`glibc_floor_target_mismatch:${floor}:${baseline}`);
    if (compatibilityReasons.length > 0) {
      report.warnings.push(`DEB target compatibility requires verification: ${compatibilityReasons.join(', ')}`);
      upsert(report, planned({ ...report, target }, 'identity', 'blocked', compatibilityReasons.join('|'), 'target_compatibility_not_proven', true, 'DEB target compatibility is not proven by metadata alone.', 'target'));
    }
    report.capabilitiesNeeded.push('debian-dependency-solver', 'disposable-ubuntu-rootfs');
  } else if (kind === 'apk') {
    add('dependencies', 'not_applicable', 'sdk_metadata_not_runtime_dependencies', 'metadata_only', false, 'SDK and ABI metadata do not replace install verification.');
    add('install', 'unknown', 'plan_only', 'disposable_emulator_install', true, 'APK installation requires a disposable emulator.');
    add('launch', 'unknown', 'plan_only', 'disposable_emulator_launch', true, 'APK launch requires a disposable emulator.');
    add('smoke', 'unknown', 'plan_only', 'disposable_emulator_primary_interaction', true, 'APK smoke requires a disposable emulator.');
    add('uninstall', 'unknown', 'plan_only', 'disposable_emulator_removal', true, 'APK removal requires a disposable emulator.');
    for (const check of report.checks) if (check.id.endsWith(':signature')) check.required = true;
    report.capabilitiesNeeded.push('trusted-apksigner', 'disposable-android-emulator');
  } else if (kind === 'exe') {
    add('dependencies', 'not_applicable', 'imports_are_not_resolution', 'metadata_only', false, 'PE imports do not prove dependency readiness.');
    add('install', 'not_applicable', 'portable_binary_scope', 'not_applicable', false, 'No installer was inspected.');
    add('launch', 'unknown', 'plan_only', 'native_windows_launch', true, 'Launch requires native Windows, not Wine.');
    add('smoke', 'unknown', 'plan_only', 'native_windows_primary_interaction', true, 'Smoke requires native Windows.');
    add('uninstall', 'not_applicable', 'portable_binary_scope', 'not_applicable', false, 'No installer removal lifecycle was inspected.');
    for (const check of report.checks) if (check.id.endsWith(':signature')) check.required = true;
    report.capabilitiesNeeded.push('native-windows', 'trusted-authenticode-verifier');
  } else if (kind === 'appimage') {
    add('dependencies', 'unknown', 'plan_only', 'elf_dependency_simulation', true, 'ELF version needs require an isolated dependency check.');
    add('install', 'not_applicable', 'appimage_scope', 'not_applicable', false, 'AppImage does not require a system install for this plan.');
    add('launch', 'unknown', 'plan_only', 'fuse_execution', true, 'FUSE execution is a separate scope.', 'fuse');
    add('launch', 'unknown', 'plan_only', 'extracted_execution', true, 'Extracted execution is a separate scope and never uses --appimage-extract on the host.', 'extracted');
    add('smoke', 'unknown', 'plan_only', 'fuse_primary_interaction', true, 'FUSE smoke requires an isolated target.', 'fuse');
    add('smoke', 'unknown', 'plan_only', 'extracted_primary_interaction', true, 'Extracted smoke requires an isolated target.', 'extracted');
    add('uninstall', 'not_applicable', 'appimage_scope', 'not_applicable', false, 'No system removal lifecycle was inspected.');
    report.capabilitiesNeeded.push('fuse-or-safe-extractor', 'disposable-linux-rootfs');
  } else if (kind === 'zip') {
    add('dependencies', 'not_applicable', 'archive_metadata_only', 'not_applicable', false, 'ZIP metadata is not a runtime dependency result.');
    add('install', 'not_applicable', 'archive_scope', 'not_applicable', false, 'ZIP inspection does not install software.');
    add('launch', 'not_applicable', 'archive_scope', 'not_applicable', false, 'ZIP inspection does not launch software.');
    add('smoke', webPackage ? 'unknown' : 'not_applicable', webPackage ? 'plan_only' : 'archive_scope', webPackage ? 'offline_packaged_web_browser' : 'not_applicable', webPackage, webPackage ? 'Packaged web assets require an offline browser plan.' : 'No web runtime stage applies.', webPackage ? 'web' : 'not_applicable');
    add('uninstall', 'not_applicable', 'archive_scope', 'not_applicable', false, 'ZIP inspection does not uninstall software.');
    if (webPackage) report.capabilitiesNeeded.push('offline-browser');
  } else if (kind === 'web') {
    add('dependencies', 'not_applicable', 'static_assets_only', 'not_applicable', false, 'Static assets do not have a solved runtime dependency result.');
    add('install', 'not_applicable', 'static_web_scope', 'not_applicable', false, 'Static web inspection does not install software.');
    add('launch', 'not_applicable', 'static_web_scope', 'not_applicable', false, 'Browser smoke covers the web launch scope.');
    add('smoke', 'unknown', 'plan_only', 'offline_private_loopback_browser', true, 'Browser smoke requires a private offline loopback host.');
    add('uninstall', 'not_applicable', 'static_web_scope', 'not_applicable', false, 'Static web inspection does not uninstall software.');
    report.capabilitiesNeeded.push('offline-browser');
  } else {
    for (const stage of ['dependencies', 'install', 'launch', 'smoke', 'uninstall'] as CheckStage[]) {
      add(stage, 'not_applicable', 'unsupported_format', 'not_applicable', false, 'Unsupported formats have no runtime plan.');
    }
  }
  const steps: PlanStep[] = [];
  for (const check of report.checks) {
    if (!check.required || check.status === 'passed' || check.status === 'not_applicable') continue;
    const suffix = check.id.split(':').slice(2).join(':');
    steps.push({
      id: `step:${check.id}`,
      checkId: check.id,
      stage: check.stage,
      action: actionFor(check.stage, kind, suffix),
      targetId: target.id,
      subjectSha256: source.subject.sha256,
      requires: check.stage === 'install' && steps.some((step) => step.stage === 'dependencies') ? [`step:${kind}:dependencies`] : [],
      sandbox: !['identity', 'structure'].includes(check.stage),
      timeoutMs: check.stage === 'install' || check.stage === 'uninstall' ? 120000 : 30000,
    });
  }
  report.steps = steps;
  report.requiredStages = [...new Set(report.checks.filter((check) => check.required).map((check) => check.stage))].sort((left, right) => left.localeCompare(right));
  report.remediation = remediationFor(report.checks);
  report.capabilitiesNeeded = [...new Set(report.capabilitiesNeeded)].sort();
  report.limitations = [...new Set([...report.limitations, 'Plans are typed data, never shell strings.', 'A fake host can test orchestration but never counts as real runtime evidence.'])];
  return finalizeReport(report);
}
