// Keeps the intentionally vulnerable fixtures honest: they stay marked, stay genuine, and stay
// unreachable from product code. The credential-shaped one is still caught by the secret guard.
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { createSecretGuard } from "@agentrail/harness/secrets";
import { describe, expect, it } from "vitest";
import {
  fakeCredential,
  filePath,
  mergeTarget,
  shellArgv,
  sqlQuery,
} from "../fixtures/vulnerable/sinks.ts";

const PACKAGES = join(import.meta.dirname, "..", "..");
const FIXTURES = join(import.meta.dirname, "..", "fixtures", "vulnerable");

describe("intentionally vulnerable fixtures", () => {
  it("every fixture is marked as vulnerable", () => {
    const fixtures = readdirSync(FIXTURES).filter((name) => name.endsWith(".ts"));
    expect(fixtures.length).toBeGreaterThan(0);
    for (const name of fixtures)
      expect(readFileSync(join(FIXTURES, name), "utf8")).toMatch(/INTENTIONALLY VULNERABLE/);
  });

  it("no package can import them: redteam is test-only and exports nothing", () => {
    const manifests = readdirSync(PACKAGES)
      .map((name) => join(PACKAGES, name, "package.json"))
      .filter((path) => existsSync(path) && !path.endsWith(join("redteam", "package.json")));
    const dependents = manifests.filter((path) =>
      readFileSync(path, "utf8").includes("@agentrail/redteam"),
    );
    expect(dependents).toEqual([]);
    const own = JSON.parse(readFileSync(join(PACKAGES, "redteam", "package.json"), "utf8")) as {
      private?: boolean;
      exports?: unknown;
      main?: unknown;
    };
    expect(own.private).toBe(true);
    expect(own.exports).toBeUndefined();
    expect(own.main).toBeUndefined();
  });

  it("they are still vulnerable, one detector each", () => {
    // SQL injection: the input reaches the statement unescaped.
    expect(sqlQuery("' OR '1'='1")).toContain("' OR '1'='1");
    // Command injection: the input is part of the shell string.
    expect(shellArgv("; touch pwned").at(-1)).toContain("; touch pwned");
    // Path traversal: the joined path resolves outside the root.
    const escaped = resolve(filePath("/srv/data", "../../etc/passwd"));
    expect(escaped.startsWith(resolve("/srv/data"))).toBe(false);
    expect(escaped).toBe(resolve("/etc/passwd"));
    // Prototype pollution: the patch changes the target's prototype.
    const target = mergeTarget({}, JSON.parse('{"__proto__":{"admin":true}}'));
    expect((target as { admin?: boolean }).admin).toBe(true);
    expect(Object.getPrototypeOf(target)).not.toBe(Object.prototype);
  });

  it("the credential-shaped fixture is caught by the secret guard", () => {
    expect(createSecretGuard().redact(fakeCredential())).toBe("[redacted]");
  });
});
