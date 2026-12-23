/**
 * Credentials recognizable by value shape alone, shared by every redactor: the harness secret
 * guard (agent events, transcripts, outputs) and the daemon's terminal redaction. One list, so
 * the two can't drift apart again.
 *
 * These are heuristics for values whose owner never registered them; a caller that knows a
 * secret should still register it by value.
 */
export const CREDENTIAL_SHAPES: readonly RegExp[] = [
  /\bsk-ant-[A-Za-z0-9_-]{16,}/g,
  /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}/g,
  /\bsk-[A-Za-z0-9_-]{16,}/g,
  /\bgh[pousr]_[A-Za-z0-9]{30,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{40,}/g,
  // GitLab: personal, runner, deploy, CI/CD and pipeline trigger tokens.
  /\bgl(?:pat|rt|dt|cbt|ptt)-[A-Za-z0-9_-]{20,}/g,
  // Sentry's user auth token, and Jira's API token.
  /\bsntrys_[A-Za-z0-9_+/=.-]{16,}/g,
  /\bATATT[A-Za-z0-9_-]{20,}/g,
  /\bsfrun_[a-f0-9]{64}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}/g,
  /\bxapp-\d-[A-Za-z0-9-]{16,}/g,
  /\blin_api_[A-Za-z0-9]{20,}/g,
  /\btskey-(?:auth|client|api)-[A-Za-z0-9_-]{16,}/g,
  // Standard Webhooks signing keys have at least 24 bytes (32 base64 characters).
  /(?<![A-Za-z0-9])whsec_[A-Za-z0-9+/]{32,}={0,2}/g,
  /\bAIza[A-Za-z0-9_-]{35}\b/g,
  /\be2b_[A-Za-z0-9_-]{24,}/g,
  // AWS access key ids, long-term and temporary (session tokens).
  /\bA(?:KIA|SIA)[0-9A-Z]{16}\b/g,
  // A JWT: two JSON segments and a signature.
  /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+/g,
  /-----BEGIN ([A-Z ]*PRIVATE KEY)-----(?:[A-Za-z0-9+/=\s]|\\[nr])*(?:-----END \1-----)?/g,
];

/** Replaces every credential-shaped value with `[redacted]`. */
export function redactCredentialShapes(text: string): string {
  return CREDENTIAL_SHAPES.reduce((out, shape) => out.replace(shape, "[redacted]"), text);
}
