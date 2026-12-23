// The shared secret guard: every credential shape it knows, the lookalikes it must leave alone,
// and the redaction of registered values and session URL parts.
import { describe, expect, it } from "vitest";
import { createSecretGuard, redactDeep, sessionUrlSecrets } from "../src/secrets.ts";

/** One sample per shape, built so no real credential is ever in this file. */
const shapes: [string, string][] = [
  ["anthropic", `sk-ant-${"a".repeat(20)}`],
  ["openai project", `sk-proj-${"b".repeat(32)}`],
  ["github", `ghp_${"c".repeat(36)}`],
  ["github fine-grained", `github_pat_${"d".repeat(40)}`],
  ["gitlab personal", `glpat-${"e".repeat(20)}`],
  ["gitlab runner", `glrt-${"f".repeat(20)}`],
  ["sentry org", `sntrys_${"g".repeat(20)}`],
  ["sentry user", `sntryu_${"a".repeat(64)}`],
  ["jira", `ATATT${"h".repeat(24)}`],
  ["slack", `xoxb-${"1".repeat(12)}`],
  ["linear", `lin_api_${"2".repeat(20)}`],
  ["tailscale", `tskey-auth-${"3".repeat(16)}`],
  ["standard webhooks", `whsec_${"4".repeat(32)}`],
  ["google", `AIza${"5".repeat(35)}`],
  ["e2b", `e2b_${"6".repeat(24)}`],
  ["aws long-term", `AKIA${"7".repeat(16)}`],
  ["aws session", `ASIA${"8".repeat(16)}`],
  ["jwt", [`eyJ${"a".repeat(16)}`, `eyJ${"b".repeat(16)}`, "c".repeat(12)].join(".")],
  [
    "private key",
    `-----BEGIN ${"PRIVATE"} KEY-----\n${"A".repeat(16)}\n-----END ${"PRIVATE"} KEY-----`,
  ],
];

/** Text that resembles a shape but is not one. */
const lookalikes = [
  "the quick brown fox",
  "glpat-abc",
  ["ATATT", "oken"].join(""),
  "eyJhbGciOiJIUzI1NiJ9",
  "sk-ant-short",
  "AKIA1234",
];

describe("credential shapes", () => {
  for (const [name, sample] of shapes)
    it(`redacts a ${name} credential`, () => {
      const out = createSecretGuard().redact(`before ${sample} after`);
      expect(out).not.toContain(sample);
      expect(out).toContain("[redacted]");
      // Redaction is idempotent: applying it again changes nothing.
      expect(createSecretGuard().redact(out)).toBe(out);
    });

  for (const sample of lookalikes)
    it(`leaves ${JSON.stringify(sample)} alone`, () => {
      expect(createSecretGuard().redact(sample)).toBe(sample);
    });

  it("scans a long non-token candidate in linear time", () => {
    // 224 KB of `eyJ` starts with no dot: every start used to backtrack through the rest of
    // the run, which took ~13 s. The bound is generous enough not to flake, tight enough to
    // fail a quadratic scan. Runs on Bun as well, since release builds use it.
    const probe = "eyJaaaaaaaaaa-".repeat(16_000);
    const started = performance.now();
    expect(createSecretGuard().redact(probe)).toBe(probe);
    expect(performance.now() - started).toBeLessThan(2_000);
  });
});

describe("registered values", () => {
  it("redacts a credential by value, raw and JSON-escaped, but ignores a short one", () => {
    const guard = createSecretGuard();
    const secret = `test-token-"quoted"-value`;
    guard.addCredential(secret);
    const escaped = JSON.stringify(secret).slice(1, -1);
    expect(guard.leaks(secret)).toBe(true);
    expect(guard.leaks(`payload: ${escaped}`)).toBe(true);
    expect(guard.redact(`a ${secret} b ${escaped} c`)).toBe("a [redacted] b [redacted] c");

    const short = createSecretGuard();
    short.addCredential("short");
    expect(short.leaks("short")).toBe(false);
    expect(short.redact("short")).toBe("short");
  });

  it("flags environment variables that carry a credential by shape or by value", () => {
    const guard = createSecretGuard();
    guard.addCredential("test-token-registered");
    const flagged = guard.checkEnv({
      ANTHROPIC_API_KEY: shapes[0]?.[1] as string,
      CUSTOM: "test-token-registered",
      HARMLESS: "hello",
    });
    expect(flagged.sort()).toEqual(["ANTHROPIC_API_KEY", "CUSTOM"]);
  });

  it("redacts a session URL's secret parts", () => {
    const url =
      "https://user:pass@host.example/aaaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbb?c=dddddddddddddddd";
    const parts = sessionUrlSecrets(url);
    expect(parts).toContain(url);
    expect(parts).toContain("user");
    expect(parts).toContain("pass");
    expect(parts).toContain("aaaaaaaaaaaaaaaa");
    expect(parts).toContain("bbbbbbbbbbbbbbbb");
    expect(parts).toContain("dddddddddddddddd");
    const guard = createSecretGuard();
    for (const part of parts) guard.addRedaction(part);
    const out = guard.redact(`session ${url} opened`);
    expect(out).not.toContain("pass");
    expect(out).not.toContain("aaaaaaaaaaaaaaaa");
  });

  it("redacts object keys as well as values, and withholds a payload it can't clean", () => {
    const guard = createSecretGuard();
    const secret = "test-token-in-a-key";
    guard.addCredential(secret);
    expect(redactDeep({ [secret]: { nested: [secret, "kept"] } }, guard.redact)).toEqual({
      "[redacted]": { nested: ["[redacted]", "kept"] },
    });
    // A secret split across two values survives per-string redaction; the payload is withheld.
    const straddling = createSecretGuard();
    straddling.addCredential(`abcd","efgh`);
    expect(redactDeep(["abcd", "efgh"], straddling.redact)).toBe("[redacted]");
  });
});
