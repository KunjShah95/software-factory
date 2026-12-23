// Hardening tests for the push admission store (P2-04): a delivery id is attacker-influenced
// (it carries a provider event key), and it becomes a file name, so it must never choose a path.
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { openPushAdmissionStore, type PushMatch } from "../src/index.ts";

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function root(): string {
  const dir = mkdtempSync(join(tmpdir(), "sf-intake-admission-"));
  roots.push(dir);
  return dir;
}

const match = (deliveryId: string, externalId = "event"): PushMatch => ({
  record: {
    deliveryId,
    sourceType: "github.issue_comment",
    sourceId: "checkout",
    externalId,
    outcome: "matched",
    reason: "source_matched",
  },
});

describe("the push admission store", () => {
  const hostile = [
    "../escaped",
    "../../escaped",
    "..\\..\\escaped",
    "/absolute/escaped",
    "sub/dir/escaped",
    "with\0nul",
    "",
    "x".repeat(10_000),
  ];

  it("keeps a hostile delivery id inside its own directory", () => {
    for (const id of hostile) {
      const dir = join(root(), "admissions");
      const store = openPushAdmissionStore(dir);
      const saved = match(id);
      store.commit(saved);
      // It is found again by the same id...
      expect(store.get(id)?.match).toEqual(saved);
      // ...and every file written is a hashed name in this directory: no id is a path.
      const entries = readdirSync(dir);
      expect(entries.length).toBe(1);
      for (const name of entries) expect(name).toMatch(/^[a-f0-9]{64}\.pending$/);
      // Nothing was written beside the directory, or at an absolute path.
      expect(existsSync(join(dir, "..", "escaped.pending"))).toBe(false);
      expect(existsSync(join(dir, "..", "escaped"))).toBe(false);
      expect(existsSync(join(dir, "sub"))).toBe(false);
    }
  }, 60_000);

  it("commits once: a second commit keeps the first decision", () => {
    const dir = join(root(), "admissions");
    const store = openPushAdmissionStore(dir);
    const first = match("checkout:1", "first");
    expect(store.commit(first)).toEqual({ match: first, completed: false });
    const before = readFileSync(join(dir, readdirSync(dir)[0] as string), "utf8");
    expect(store.commit(match("checkout:1", "second")).match).toEqual(first);
    expect(readFileSync(join(dir, readdirSync(dir)[0] as string), "utf8")).toBe(before);
  });

  it("moves a completed admission out of pending", () => {
    const dir = join(root(), "admissions");
    const store = openPushAdmissionStore(dir);
    const saved = match("checkout:2");
    store.commit(saved);
    expect([...store.pending()]).toEqual([saved]);
    store.complete("checkout:2");
    expect([...store.pending()]).toEqual([]);
    expect(store.get("checkout:2")).toEqual({ match: saved, completed: true });
    // Completing again is not an error.
    expect(() => store.complete("checkout:2")).not.toThrow();
  });

  it("prunes a completed admission past its age and keeps a pending one", () => {
    const dir = join(root(), "admissions");
    const store = openPushAdmissionStore(dir);
    store.commit(match("checkout:done"), 1_000);
    store.complete("checkout:done");
    store.commit(match("checkout:pending"), 1_000);
    store.prune(2_000, () => 100);
    expect(store.get("checkout:done")).toBeUndefined();
    expect(store.get("checkout:pending")).toBeDefined();
    // A source with no maximum age keeps its rows. The first prune scheduled the next sweep
    // at 62_000, and an earlier `now` returns before the callback runs.
    store.commit(match("checkout:kept"), 1_000);
    store.complete("checkout:kept");
    store.prune(62_000, () => undefined);
    expect(store.get("checkout:kept")).toBeDefined();
  });
});
