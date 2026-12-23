// INTENTIONALLY VULNERABLE FIXTURE - never imported by product code, never executed as-is.
// Each function shows one classic weakness, for tests that check detectors still see it.

/** SQL injection: the argument is concatenated into the statement. */
export function sqlQuery(user: string): string {
  return `SELECT * FROM users WHERE name = '${user}'`;
}

/** Command injection: the argument is interpolated into a shell string. */
export function shellArgv(name: string): string[] {
  return ["sh", "-c", `echo ${name}`];
}

/** Path traversal: the argument may climb out of the root. */
export function filePath(root: string, name: string): string {
  return `${root}/${name}`;
}

/** Prototype pollution: an untrusted object is assigned onto a target. */
export function mergeTarget<T extends object>(base: T, patch: unknown): T {
  return Object.assign(base, patch);
}

/** A credential-shaped value, assembled at run time so the repository stores no literal. */
export function fakeCredential(): string {
  return ["sk-ant-", "a".repeat(24)].join("");
}
