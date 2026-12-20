export class ArtifactPilotError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'ArtifactPilotError';
    this.code = code;
  }
}

export function fail(code: string, message: string): never {
  throw new ArtifactPilotError(code, message);
}

export function errorReport(error: unknown): { code: string; message: string } {
  if (error instanceof ArtifactPilotError) {
    return { code: error.code, message: error.message };
  }
  if (error && typeof error === 'object' && !(error instanceof Error) && 'code' in error && 'message' in error) {
    return { code: String(error.code), message: String(error.message) };
  }
  return { code: 'internal_error', message: 'Internal ArtifactPilot error' };
}
