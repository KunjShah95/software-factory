// The shared credential-shape list: what it catches, what it must not, and that both redactors
// keep importing it instead of growing a private copy again.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { CREDENTIAL_SHAPES, redactCredentialShapes } from "../src/credential-shapes.ts";

/** One sample per shape family, assembled so no real credential is in this file. */
const samples = [
  `sk-ant-${"a".repeat(20)}`,
  `sk-proj-${"b".repeat(32)}`,
  `sk-${"c".repeat(20)}`,
  `ghp_${"d".repeat(36)}`,
  `github_pat_${"e".repeat(40)}`,
  `glpat-${"f".repeat(20)}`,
  `sntrys_${"g".repeat(20)}`,
  `ATATT${"h".repeat(24)}`,
  `sfrun_${"1".repeat(64)}`,
  `xoxb-${"2".repeat(12)}`,
  `xapp-1-${"3".repeat(16)}`,
  `lin_api_${"4".repeat(20)}`,
  `tskey-auth-${"5".repeat(16)}`,
  `whsec_${"6".repeat(32)}`,
  `AIza${"7".repeat(35)}`,
  `e2b_${"8".repeat(24)}`,
  `AKIA${"9".repeat(16)}`,
  `ASIA${"0".repeat(16)}`,
  "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl",
  `-----BEGIN PRIVATE KEY-----\nMIIBVgIBADANBgkq\n-----END PRIVATE KEY-----`,
];

const lookalikes = ["the quick brown fox", "glpat-abc", "ATATToken", "sk-ant-short", "AKIA1234"];

describe("the shared credential shapes", () => {
  for (const sample of samples)
    it(`redacts ${JSON.stringify(sample.slice(0, 16))}`, () => {
      const out = redactCredentialShapes(`before ${sample} after`);
      expect(out).not.toContain(sample);
      expect(out).toContain("[redacted]");
    });

  for (const sample of lookalikes)
    it(`leaves ${JSON.stringify(sample)} alone`, () => {
      expect(redactCredentialShapes(sample)).toBe(sample);
    });

  it("is the only list: both redactors import it and define no shapes of their own", () => {
    for (const path of [
      join(import.meta.dirname, "..", "..", "harness", "src", "secrets.ts"),
      join(import.meta.dirname, "..", "..", "daemon", "src", "redact.ts"),
    ]) {
      const text = readFileSync(path, "utf8");
      expect(text, path).toContain('from "@agentrail/sandbox"');
      expect(text, path).not.toMatch(/const (?:CREDENTIAL_)?SHAPES\s*[:=]/);
    }
  });

  it("every shape is global, so a second occurrence on a line is replaced too", () => {
    for (const shape of CREDENTIAL_SHAPES) expect(shape.global, String(shape)).toBe(true);
  });
});
