// readBlobs is the only reader between a repository's object store and the verifier's
// `.factory/` loader, so it must refuse everything it did not ask for: bad ids and sizes before
// it starts git, and a wrong size or a missing object after.
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { readBlobs } from "../src/git-blobs.ts";

const root = mkdtempSync(join(tmpdir(), "sf-readblobs-"));
const repo = join(root, "repo");
const options = { env: process.env };
const git = (...args: string[]) =>
  execFileSync("git", ["-C", repo, ...args], { encoding: "utf8" }).trim();

afterAll(() => rmSync(root, { recursive: true, force: true }));

describe("readBlobs", () => {
  it("returns nothing for no blobs", async () => {
    expect(await readBlobs(repo, [], options)).toEqual([]);
  });

  it("refuses entries that are not bare object ids and sizes", async () => {
    for (const entry of [
      { oid: "HEAD", size: 1 },
      { oid: "a".repeat(39), size: 1 },
      { oid: "A".repeat(40), size: 1 },
      { oid: "a".repeat(40), size: -1 },
      { oid: "a".repeat(40), size: 1.5 },
    ])
      await expect(readBlobs(repo, [entry], options), JSON.stringify(entry)).rejects.toThrow(
        "not a git blob entry",
      );
  });

  it("reads a blob and refuses a wrong size or a missing object", async () => {
    mkdirSync(repo, { recursive: true });
    git("init", "-q");
    writeFileSync(join(repo, "f.txt"), "hello");
    git("add", "f.txt");
    const oid = git("rev-parse", ":f.txt");

    const [blob] = await readBlobs(repo, [{ oid, size: 5 }], options);
    expect(Buffer.from(blob as Buffer).toString()).toBe("hello");
    await expect(readBlobs(repo, [{ oid, size: 6 }], options)).rejects.toThrow(
      "git cat-file --batch failed",
    );
    await expect(readBlobs(repo, [{ oid: "0".repeat(40), size: 5 }], options)).rejects.toThrow();
  });
});
