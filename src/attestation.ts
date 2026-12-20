import { createPublicKey, verify as verifySignature, type JsonWebKey } from 'node:crypto';
import { fail } from './errors.js';
import { redactText } from './utils/redact.js';

export interface DsseSignature {
  keyid?: string;
  sig: string;
}

export interface DsseEnvelope {
  payload: string;
  payloadType: string;
  signatures: DsseSignature[];
}

export interface TrustAnchor {
  keyid: string;
  publicKey: string | JsonWebKey;
}

export interface AttestationVerificationInput {
  envelope: DsseEnvelope;
  subject: { sha256: string };
  trustAnchors: TrustAnchor[];
  allowedPredicateTypes?: string[];
  allowedPayloadTypes?: string[];
  maxPayloadBytes?: number;
}

export interface AttestationResult {
  schemaVersion: 1;
  type: 'attestation-verification';
  status: 'passed' | 'failed' | 'incomplete';
  exitCode: 0 | 1 | 2;
  subjectSha256: string;
  predicateType?: string;
  builderId?: string;
  verifiedKeyIds: string[];
  errorCode?: string;
  warnings: string[];
}

function decodeBase64(value: unknown, label: string, maxBytes: number): Buffer {
  if (typeof value !== 'string' || value.length === 0 || value.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) fail('invalid_base64', `${label} is not canonical base64`);
  const decoded = Buffer.from(value, 'base64');
  if (decoded.toString('base64') !== value || decoded.byteLength > maxBytes) fail('invalid_base64', `${label} is invalid or too large`);
  return decoded;
}

export function dssePae(payloadType: string, payload: Uint8Array): Uint8Array {
  const type = Buffer.from(payloadType, 'utf8');
  const space = Buffer.from(' ', 'ascii');
  return Buffer.concat([
    Buffer.from('DSSEv1', 'ascii'), space,
    Buffer.from(String(type.byteLength), 'ascii'), space, type, space,
    Buffer.from(String(payload.byteLength), 'ascii'), space,
    Buffer.from(payload),
  ]);
}

function result(input: AttestationVerificationInput, status: AttestationResult['status'], errorCode?: string, predicateType?: string, verifiedKeyIds: string[] = [], warnings: string[] = []): AttestationResult {
  return {
    schemaVersion: 1,
    type: 'attestation-verification',
    status,
    exitCode: status === 'passed' ? 0 : status === 'failed' ? 1 : 2,
    subjectSha256: input.subject.sha256,
    ...(predicateType ? { predicateType } : {}),
    verifiedKeyIds,
    ...(errorCode ? { errorCode } : {}),
    warnings: warnings.map((warning) => redactText(warning)),
  };
}

function statementPredicate(statement: Record<string, unknown>): { predicateType?: string; builderId?: string } {
  const predicate = statement.predicate && typeof statement.predicate === 'object' ? statement.predicate as Record<string, unknown> : {};
  const buildDefinition = predicate.buildDefinition && typeof predicate.buildDefinition === 'object' ? predicate.buildDefinition as Record<string, unknown> : {};
  const builder = buildDefinition.builder && typeof buildDefinition.builder === 'object' ? buildDefinition.builder as Record<string, unknown> : {};
  return {
    predicateType: typeof statement.predicateType === 'string' ? statement.predicateType : undefined,
    builderId: typeof builder.id === 'string' ? redactText(builder.id, 256) : undefined,
  };
}

export function verifyAttestation(input: AttestationVerificationInput): AttestationResult {
  if (!input || !input.envelope || !input.subject || !/^[0-9a-f]{64}$/.test(input.subject.sha256)) fail('bad_input', 'A DSSE envelope and lowercase subject SHA-256 are required');
  if (!Array.isArray(input.trustAnchors) || input.trustAnchors.length === 0 || input.trustAnchors.length > 32) return result(input, 'incomplete', 'trust_anchors_required');
  if (input.trustAnchors.some((anchor) => !anchor || typeof anchor.keyid !== 'string' || anchor.keyid.length === 0 || !anchor.publicKey)) return result(input, 'incomplete', 'trust_anchors_invalid');
  const maxPayloadBytes = input.maxPayloadBytes ?? 16 * 1024 * 1024;
  if (!Number.isSafeInteger(maxPayloadBytes) || maxPayloadBytes < 1) fail('bad_input', 'maxPayloadBytes must be a positive integer');
  const envelope = input.envelope;
  if (typeof envelope.payloadType !== 'string' || envelope.payloadType.length === 0 || !Array.isArray(envelope.signatures) || envelope.signatures.length > 16) return result(input, 'incomplete', 'invalid_envelope');
  const allowedPayloadTypes = input.allowedPayloadTypes ?? ['application/vnd.in-toto+json'];
  if (!allowedPayloadTypes.includes(envelope.payloadType)) return result(input, 'failed', 'payload_type_not_allowed');
  let payload: Buffer;
  try {
    payload = decodeBase64(envelope.payload, 'payload', maxPayloadBytes);
  } catch (error) {
    return result(input, 'incomplete', error instanceof Error && 'code' in error ? String(error.code) : 'invalid_payload');
  }
  let statement: Record<string, unknown>;
  try {
    statement = JSON.parse(payload.toString('utf8')) as Record<string, unknown>;
  } catch {
    return result(input, 'incomplete', 'invalid_payload_json');
  }
  if (statement._type !== 'https://in-toto.io/Statement/v1' || !Array.isArray(statement.subject)) return result(input, 'failed', 'unsupported_statement');
  const subjects = statement.subject as Array<Record<string, unknown>>;
  const matching = subjects.find((subject) => {
    const digest = subject.digest && typeof subject.digest === 'object' ? subject.digest as Record<string, unknown> : {};
    return digest.sha256 === input.subject.sha256;
  });
  if (!matching) return result(input, 'failed', 'subject_mismatch');
  const predicate = statementPredicate(statement);
  const allowed = input.allowedPredicateTypes ?? ['https://slsa.dev/provenance/v1'];
  if (!predicate.predicateType || !allowed.includes(predicate.predicateType)) return result(input, 'failed', 'predicate_not_allowed', predicate.predicateType);
  if (envelope.signatures.length === 0) return result(input, 'incomplete', 'signatures_missing', predicate.predicateType);
  const pae = dssePae(envelope.payloadType, payload);
  const verified: string[] = [];
  const warnings: string[] = [];
  for (const signature of envelope.signatures) {
    let signatureBytes: Buffer;
    try {
      signatureBytes = decodeBase64(signature.sig, 'signature', 1024 * 1024);
    } catch {
      warnings.push('Ignored malformed signature encoding');
      continue;
    }
    const anchors = signature.keyid ? input.trustAnchors.filter((anchor) => anchor.keyid === signature.keyid) : input.trustAnchors;
    if (anchors.length === 0) {
      warnings.push(`No trust anchor for key ${redactText(signature.keyid ?? '', 128)}`);
      continue;
    }
    for (const anchor of anchors) {
      try {
        const key = typeof anchor.publicKey === 'string' ? createPublicKey(anchor.publicKey) : createPublicKey({ key: anchor.publicKey, format: 'jwk' });
        if (key.type !== 'public' || key.asymmetricKeyType !== 'ed25519') continue;
        if (verifySignature(null, pae, key, signatureBytes)) {
          if (!verified.includes(anchor.keyid)) verified.push(anchor.keyid);
          break;
        }
      } catch {
        warnings.push(`Ignored unusable trust anchor ${redactText(anchor.keyid, 128)}`);
      }
    }
  }
  if (verified.length === 0) return result(input, 'failed', 'signature_verification_failed', predicate.predicateType, [], warnings);
  const enriched = result(input, 'passed', undefined, predicate.predicateType, verified, warnings);
  if (predicate.builderId) enriched.builderId = predicate.builderId;
  return enriched;
}
