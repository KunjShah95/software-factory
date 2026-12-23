// readFactoryTree reads `.factory/` from a pull request's base commit, so the tree names are
// attacker-chosen. Build real tree objects with names git accepts at the object level but a
// filesystem path must never carry, and check that nothing is written outside the temp tree.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deflateSync } from "node:zlib";
import type { Change } from "@agentrail/gates";
import { afterAll, describe, expect, it } from "vitest";
import { readFactoryTree } from "../src/git-tree.ts";

const root = mkdtempSync(join(tmpdir(), "sf-gittree-"));
const repo = join(root, "repo");
mkdirSync(repo);
const env = { ...process.env, GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@example.com" };
const git = (...args: string[]) =>
  execFileSync(
    "git",
    ["-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com", ...args],
    {
      encoding: "utf8",
      env,
    },
  ).trim();
git("init", "-q");
const gitIn = (input: Buffer, ...args: string[]) =>
  execFileSync(
    "git",
    ["-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com", ...args],
    { input, encoding: "utf8", env },
  ).trim();

afterAll(() => rmSync(root, { recursive: true, force: true }));

type Entry = [mode: string, name: string, oid: string];

/**
 * Writes a loose object directly. `git hash-object` runs fsck and refuses a tree that
 * contains `..`, so a malicious repository is the only way to produce one, and this is it.
 */
function loose(type: string, content: Buffer): string {
  const store = Buffer.concat([Buffer.from(`${type} ${content.length}\0`), content]);
  const oid = createHash("sha1").update(store).digest("hex");
  const dir = join(repo, ".git", "objects", oid.slice(0, 2));
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, oid.slice(2)), deflateSync(store));
  return oid;
}

/** Writes a tree object from raw entries, sorted as git requires for blobs. */
function tree(entries: readonly Entry[]): string {
  const sorted = [...entries].sort((a, b) => Buffer.compare(Buffer.from(a[1]), Buffer.from(b[1])));
  const parts = sorted.flatMap(([mode, name, oid]) => [
    Buffer.from(`${mode} ${name}\0`),
    Buffer.from(oid, "hex"),
  ]);
  return loose("tree", Buffer.concat(parts));
}

const blob = gitIn(Buffer.from("x"), "hash-object", "-w", "--stdin");

function change(sha: string): Change {
  return {
    artifactHash: `sha256:${"0".repeat(64)}`,
    repo: { slug: "test/repo", url: repo },
    base: { ref: "main", sha },
    head: { ref: "feature", sha },
    files: [],
    author: { login: "t", kind: "user" },
    labels: [],
  };
}

const signal = () => new AbortController().signal;

describe("readFactoryTree with a hostile base tree", () => {
  it("refuses a path that would leave the directory", async () => {
    const inner = tree([
      ["100644", "..", blob],
      ["100644", "..\\evil", blob],
      ["100644", "ok.txt", blob],
    ]);
    const commit = git("commit-tree", tree([["40000", ".factory", inner]]), "-m", "hostile");

    const result = await readFactoryTree(change(commit), signal(), { localRepo: repo });
    expect(result).toMatchObject({ ok: false, error: expect.stringContaining("unsafe path") });
    // Nothing was written outside the tree: no file appeared beside the temporary directory.
    expect(readdirSync(root)).toEqual(["repo"]);
  }, 30_000);

  it("skips a symlink and a submodule, and writes only regular files", async () => {
    const anchor = git("commit-tree", tree([["100644", "a", blob]]), "-m", "anchor");
    const inner = tree([
      ["100644", "normal.txt", blob],
      ["120000", "link", blob],
      ["160000", "sub", anchor],
    ]);
    const commit = git("commit-tree", tree([["40000", ".factory", inner]]), "-m", "mixed");

    const result = await readFactoryTree(change(commit), signal(), { localRepo: repo });
    if (!result.ok || result.dir === undefined) throw new Error(JSON.stringify(result));
    try {
      expect(readdirSync(result.dir)).toEqual(["normal.txt"]);
      expect(readFileSync(join(result.dir, "normal.txt"), "utf8")).toBe("x");
    } finally {
      await result.dispose();
    }
  }, 30_000);
});
