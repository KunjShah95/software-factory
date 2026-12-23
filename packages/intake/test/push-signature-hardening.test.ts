// Hardening tests for the signed webhook path (ADR-0016): the HMAC check itself, over arbitrary
// bodies and secrets, and the edges around it (malformed signatures, rotation, source binding,
// body snapshots, a signed body that is not UTF-8, and Slack's signed timestamp).
import { createHmac } from "node:crypto";
import * as fc from "fast-check";
import { describe, expect, it } from "vitest";
import type { InboundDelivery, SourceSecrets } from "../src/contract.ts";
import { pagerDutyAdapter } from "../src/push/pagerduty.ts";
import { sentryAdapter } from "../src/push/sentry.ts";
import { ignored, signedAdapter } from "../src/push/signature.ts";
import { slackAdapter } from "../src/push/slack.ts";
import { pagerduty } from "./fixtures/pagerduty.ts";
import { slackCommand } from "./fixtures/slack.ts";

const encoder = new TextEncoder();
const sign = (secret: string, body: Uint8Array) =>
  createHmac("sha256", secret).update(body).digest("hex");
const bytes = (text: string) => encoder.encode(text);
const source: SourceSecrets = { sourceId: "src", secrets: ["test-token-secret"] };

/** A minimal adapter: any body decodes to the same payload, so only the HMAC decides. */
const testAdapter = signedAdapter({
  provider: "test",
  types: ["test.event"],
  signatureHeader: "x-test-signature",
  maxBodyBytes: 64,
  decode: () => ({ event: "1" }),
  inspect: () => ({ eventKey: "event-1" }),
  parse: () => ignored(),
});

function delivery(body: Uint8Array, signature: string): InboundDelivery {
  return {
    transport: "webhook",
    sourceId: "src",
    receivedAt: 0,
    headers: { "x-test-signature": signature },
    body,
  };
}

describe("the signature check", () => {
  it("accepts exactly the HMAC of the body, for arbitrary bodies and secrets", () => {
    fc.assert(
      fc.property(fc.uint8Array(), fc.string({ minLength: 1 }), (body, secret) => {
        const signature = sign(secret, body);
        const secrets = { sourceId: "src", secrets: [secret] };
        expect(testAdapter.verify(delivery(body, signature), secrets, 0).ok).toBe(true);
        // Case is not part of the value: hex is hex.
        expect(testAdapter.verify(delivery(body, signature.toUpperCase()), secrets, 0).ok).toBe(
          true,
        );
        // Any other digest is refused, and never as a match.
        const flipped = `${signature[0] === "0" ? "1" : "0"}${signature.slice(1)}`;
        expect(testAdapter.verify(delivery(body, flipped), secrets, 0)).toMatchObject({
          ok: false,
          code: "bad_signature",
        });
        // The same digest over one changed byte is refused too.
        const changed = body.length ? body.slice() : new Uint8Array([1]);
        if (body.length) changed[0] = (body[0] as number) ^ 1;
        expect(testAdapter.verify(delivery(changed, signature), secrets, 0)).toMatchObject({
          ok: false,
          code: "bad_signature",
        });
      }),
      { numRuns: 100 },
    );
  });

  it("refuses malformed signatures without throwing", () => {
    const body = bytes("{}");
    const valid = sign("test-token-secret", body);
    const malformed: [string, string][] = [
      ["empty", ""],
      ["not hex", "not-a-signature"],
      ["too short", valid.slice(0, 63)],
      ["too long", `${valid}00`],
      ["a prefix", `sha256=${valid}`],
      ["only a prefix", "sha256="],
    ];
    for (const [name, signature] of malformed)
      expect(testAdapter.verify(delivery(body, signature), source, 0), name).toMatchObject({
        ok: false,
        code: signature ? "bad_signature" : "missing_signature",
      });
  });

  it("tries every configured secret and skips an empty one", () => {
    const body = bytes("{}");
    const secrets = { sourceId: "src", secrets: ["test-token-old", "test-token-new"] };
    for (const active of secrets.secrets) {
      expect(testAdapter.verify(delivery(body, sign(active, body)), secrets, 0).ok).toBe(true);
    }
    expect(
      testAdapter.verify(delivery(body, sign("test-token-other", body)), secrets, 0),
    ).toMatchObject({ ok: false, code: "bad_signature" });
    expect(
      testAdapter.verify(delivery(body, sign("", body)), { sourceId: "src", secrets: [""] }, 0),
    ).toMatchObject({ ok: false, code: "bad_signature" });
  });

  it("binds a signature to its source and transport before checking it", () => {
    const body = bytes("{}");
    const signedBody = sign("test-token-secret", body);
    // Another source refuses the delivery even though the signature is right for this secret:
    // it is told the delivery is unsupported, not whether the signature matched.
    expect(
      testAdapter.verify(
        delivery(body, signedBody),
        { sourceId: "other", secrets: ["test-token-secret"] },
        0,
      ),
    ).toMatchObject({ ok: false, code: "unsupported" });
    // This adapter is for webhooks only, so a relay delivery is refused.
    expect(
      testAdapter.verify({ ...delivery(body, signedBody), transport: "relay" }, source, 0),
    ).toMatchObject({ ok: false, code: "unsupported" });
  });

  it("refuses a signed body over the adapter's size limit", () => {
    const body = bytes("x".repeat(65));
    expect(
      testAdapter.verify(delivery(body, sign("test-token-secret", body)), source, 0),
    ).toMatchObject({ ok: false, code: "unsupported" });
  });

  it("snapshots the body and headers it verified", () => {
    const body = bytes('{"a":1}');
    const headers = { "x-test-signature": sign("test-token-secret", body) };
    const incoming: InboundDelivery = { ...delivery(body, ""), headers };
    const verified = testAdapter.verify(incoming, source, 0);
    if (!verified.ok) throw new Error(verified.message);
    const kept = verified.delivery.body.slice();
    body[0] = 0x00;
    headers["x-test-signature"] = "changed";
    expect(verified.delivery.body).toEqual(kept);
    expect(verified.delivery.headers["x-test-signature"]).toBe(sign("test-token-secret", kept));
  });

  it("marks a signed but undecodable body as authenticated, and an unsigned one never", () => {
    const invalidUtf8 = new Uint8Array([0xff, 0xfe, 0xfd]);
    const signature = sign("test-token-secret", invalidUtf8);
    const secrets = { sourceId: "checkout", secrets: ["test-token-secret"] };
    const request = (sig: string): InboundDelivery => ({
      transport: "webhook",
      sourceId: "checkout",
      receivedAt: 0,
      headers: { "sentry-hook-signature": sig },
      body: invalidUtf8,
    });
    expect(sentryAdapter.verify(request(signature), secrets, 0)).toMatchObject({
      ok: false,
      code: "unsupported",
      authenticated: true,
    });
    const wrong = `${signature[0] === "0" ? "1" : "0"}${signature.slice(1)}`;
    const refused = sentryAdapter.verify(request(wrong), secrets, 0);
    expect(refused).toMatchObject({ ok: false, code: "bad_signature" });
    // `toMatchObject` accepts extra fields: a bad signature must not count as authenticated.
    expect(refused).not.toHaveProperty("authenticated", true);
  });
});

describe("provider-specific signature shapes", () => {
  it("accepts one valid PagerDuty v1 signature among several entries", () => {
    const body = bytes(JSON.stringify(pagerduty, null, 2));
    const valid = sign("test-token-secret", body);
    const secrets = { sourceId: "src", secrets: ["test-token-secret"] };
    for (const header of [`v1=${valid}`, `v1=${"0".repeat(64)}, v1=${valid}`, `junk, v1=${valid}`])
      expect(pagerDutyAdapterHeader(header, body, secrets), header.slice(0, 12)).toMatchObject({
        ok: true,
      });
    // Only the versioned form counts: v2 alone is not read.
    expect(pagerDutyAdapterHeader(`v2=${valid}`, body, secrets)).toMatchObject({
      ok: false,
      code: "bad_signature",
    });
  });

  it("refuses a Slack delivery whose signed timestamp is not a number", () => {
    const body = bytes(JSON.stringify(slackCommand));
    const timestamp = "not-a-number";
    const header = `v0=${createHmac("sha256", "test-token-secret")
      .update(`v0:${timestamp}:`)
      .update(body)
      .digest("hex")}`;
    // The HMAC is right for that timestamp, so it authenticates; freshness refuses it anyway.
    const result = slackAdapter.verify(
      {
        transport: "webhook",
        sourceId: "src",
        receivedAt: 0,
        headers: { "x-slack-signature": header, "x-slack-request-timestamp": timestamp },
        body,
      },
      { sourceId: "src", secrets: ["test-token-secret"] },
      0,
    );
    expect(result).toMatchObject({ ok: false, code: "stale" });
  });
});

function pagerDutyAdapterHeader(header: string, body: Uint8Array, secrets: SourceSecrets) {
  return pagerDutyAdapter.verify(
    {
      transport: "webhook",
      sourceId: "src",
      receivedAt: 0,
      headers: { "x-pagerduty-signature": header },
      body,
    },
    secrets,
    0,
  );
}
