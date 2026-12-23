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

const ROOT = join(import.meta.dirname, "..", "..", "..");
const REDTEAM = join(ROOT, "packages", "redteam");
const FIXTURES = join(REDTEAM, "fixtures", "vulnerable");
const WORKSPACE_GROUPS = ["packages", "apps", "spikes"];

/** Every workspace directory, across all three workspace groups of the root manifest. */
function workspaces(): string[] {
  return WORKSPACE_GROUPS.flatMap((group) =>
    readdirSync(join(ROOT, group), { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .map((entry) => join(ROOT, group, entry.name)),
  );
}

/** Every JS/TS source file under a directory, recursively. */
function sourceFiles(directory: string): string[] {
  if (!existsSync(directory)) return [];
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) return sourceFiles(path);
    return /\.[cm]?[jt]sx?$/.test(entry.name) ? [path] : [];
  });
}

describe("intentionally vulnerable fixtures", () => {
  it("every fixture is marked as vulnerable", () => {
    const fixtures = readdirSync(FIXTURES).filter((name) => name.endsWith(".ts"));
    expect(fixtures.length).toBeGreaterThan(0);
    for (const name of fixtures)
      expect(readFileSync(join(FIXTURES, name), "utf8")).toMatch(/INTENTIONALLY VULNERABLE/);
  });

  // Scanning every src file of every workspace is I/O-bound (tens of seconds on Windows),
  // so this one gets an explicit budget instead of the default.
  it("no workspace can import them: redteam is test-only and exports nothing", () => {
    const spaces = workspaces();
    const manifests = spaces
      .map((dir) => join(dir, "package.json"))
      .filter((path) => existsSync(path) && path !== join(REDTEAM, "package.json"));
    const dependents = manifests.filter((path) =>
      readFileSync(path, "utf8").includes("@agentrail/redteam"),
    );
    expect(dependents).toEqual([]);
    // Declared imports are not the only route: no src/ file may reference the fixtures
    // either, whether through the package name or a relative path (README rule).
    const referenced = spaces
      .flatMap((dir) => sourceFiles(join(dir, "src")))
      .filter((file) => {
        const text = readFileSync(file, "utf8");
        return text.includes("@agentrail/redteam") || text.includes("fixtures/vulnerable");
      });
    expect(referenced).toEqual([]);
    const own = JSON.parse(readFileSync(join(REDTEAM, "package.json"), "utf8")) as {
      private?: boolean;
      exports?: unknown;
      main?: unknown;
    };
    expect(own.private).toBe(true);
    expect(own.exports).toBeUndefined();
    expect(own.main).toBeUndefined();
  }, 60_000);

  it("they are still vulnerable, one detector each", () => {
    // SQL injection: the input reaches the statement unescaped.
    expect(sqlQuery("' OR '1'='1")).toContain("' OR '1'='1");
    // Command injection: the input is part of the shell string, unquoted. Exact structure and
    // a token split matter: `echo '; touch pwned'` contains the same substring as data.
    const payload = "; touch pwned";
    const argv = shellArgv(payload);
    expect(argv).toEqual(["sh", "-c", `echo ${payload}`]);
    expect(argv.at(-1)?.split(" ")).toEqual(["echo", ";", "touch", "pwned"]);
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
