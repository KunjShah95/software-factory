// A file name is bytes, not text. unquotePath reads git's core.quotePath=true form back to
// exactly those bytes, and showPath renders them as UTF-8 for a message.
import { describe, expect, it } from "vitest";
import { showPath, unquotePath } from "../src/git.ts";

const ESCAPES: Record<number, string> = {
  7: "\\a",
  8: "\\b",
  9: "\\t",
  10: "\\n",
  11: "\\v",
  12: "\\f",
  13: "\\r",
  34: '\\"',
  92: "\\\\",
};

/** git's quoted form of a byte string: C escapes where it has one, octal for the rest. */
function quote(bytes: readonly number[]): string {
  let body = "";
  for (const byte of bytes) {
    const escaped = ESCAPES[byte];
    if (escaped) body += escaped;
    else if (byte >= 0x20 && byte <= 0x7e) body += String.fromCharCode(byte);
    else body += `\\${byte.toString(8).padStart(3, "0")}`;
  }
  return `"${body}"`;
}

describe("git path bytes", () => {
  it("reads back every byte value", () => {
    for (let byte = 0; byte < 256; byte++)
      expect(unquotePath(quote([byte])), String(byte)).toBe(String.fromCharCode(byte));
  });

  it("keeps a multi-byte sequence as its bytes, and shows it as UTF-8", () => {
    const eAcute = [0xc3, 0xa9];
    expect(unquotePath(quote(eAcute))).toBe("\u00c3\u00a9");
    expect(showPath(unquotePath(quote(eAcute)) as string)).toBe("\u00e9");
    // A byte that is not UTF-8 reads as the replacement character, never as a crash.
    expect(showPath(unquotePath(quote([0xff])) as string)).toBe("\ufffd");
  });

  it("leaves an unquoted printable path as it is", () => {
    expect(unquotePath("src/a b.ts")).toBe("src/a b.ts");
  });

  it("refuses a line git would not write", () => {
    for (const line of ["", "a\u0000b", '"unterminated', '"bad\\q"', '"has"quote"', "\u00e9"])
      expect(unquotePath(line), JSON.stringify(line)).toBeUndefined();
  });
});
