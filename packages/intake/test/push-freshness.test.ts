// A signed event time in the future must not keep a delivery "fresh" forever: the maximum age
// only looks back, so every push adapter also bounds how far ahead the signed time may be.
import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  type InboundDelivery,
  linearAdapter,
  pagerDutyAdapter,
  sentryAdapter,
  slackAdapter,
  type VerifiedDelivery,
} from "../src/index.ts";
import { ignored, signedAdapter } from "../src/push/signature.ts";

const now = Date.parse("2026-11-25T09:00:00Z");
const FIVE_MINUTES = 300_000;

const verified = (overrides: Partial<VerifiedDelivery>): VerifiedDelivery => ({
  sourceId: "src",
  provider: "sentry",
  auth: "signature",
  transport: "webhook",
  eventKey: "event",
  receivedAt: now,
  headers: {},
  body: new Uint8Array(),
  ...overrides,
});

describe("future-dated signed events", () => {
  for (const adapter of [sentryAdapter, pagerDutyAdapter, linearAdapter, slackAdapter]) {
    it(`${adapter.provider}: refuses an event past the future window and keeps a near one`, () => {
      expect(
        adapter.freshness(verified({ signedAt: now, occurredAt: now + FIVE_MINUTES + 1 }), now),
      ).toMatchObject({ code: "stale" });
      expect(
        adapter.freshness(verified({ signedAt: now, occurredAt: now + 60_000 }), now),
      ).toBeUndefined();
    });
  }

  it("bounds it only when maxFutureMs is set, through the whole verify path", () => {
    const body = new TextEncoder().encode("{}");
    const secret = "test-token-secret";
    const signature = createHmac("sha256", secret).update(body).digest("hex");
    const inbound: InboundDelivery = {
      transport: "webhook",
      sourceId: "src",
      receivedAt: now,
      headers: { "x-test-signature": signature },
      body,
    };
    const secrets = { sourceId: "src", secrets: [secret] };
    const adapter = (occurredAt: number, maxFutureMs?: number) =>
      signedAdapter({
        provider: "test",
        types: ["test.event"],
        signatureHeader: "x-test-signature",
        ...(maxFutureMs === undefined ? {} : { maxFutureMs }),
        decode: () => ({}),
        inspect: () => ({ occurredAt }),
        parse: () => ignored(),
      });
    // Without the option the future event verifies; with it, the same bytes are stale.
    expect(adapter(now + FIVE_MINUTES + 1).verify(inbound, secrets, now)).toMatchObject({
      ok: true,
    });
    expect(
      adapter(now + FIVE_MINUTES + 1, FIVE_MINUTES).verify(inbound, secrets, now),
    ).toMatchObject({ ok: false, code: "stale" });
    expect(adapter(now + 60_000, FIVE_MINUTES).verify(inbound, secrets, now)).toMatchObject({
      ok: true,
    });
  });
});
