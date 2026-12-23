// Hardening tests for the outbound HTTPS policy (P2-30): every literal the policy must refuse,
// and every DNS answer shape the transport must refuse before it dials. Synthetic, no network.
import { describe, expect, it } from "vitest";
import { allowedOutboundUrl } from "../src/outbound.ts";
import { createOutboundTransport } from "../src/outbound-transport.ts";

const refused = [
  // Not HTTPS, or carrying something a signature would not cover.
  "http://example.com/",
  "https://user@example.com/",
  "https://user:pass@example.com/",
  "https://example.com/#fragment",
  // Names that mean this machine.
  "https://localhost/",
  "https://localhost./",
  "https://api.localhost/",
  // IPv4: unspecified, private, carrier-grade NAT, loopback, link-local, multicast, reserved.
  "https://0.0.0.0/",
  "https://0.1.2.3/",
  "https://10.0.0.1/",
  "https://172.16.0.1/",
  "https://172.31.255.255/",
  "https://192.168.1.1/",
  "https://169.254.169.254/",
  "https://100.64.0.1/",
  "https://100.127.255.254/",
  "https://127.0.0.1/",
  "https://127.255.255.255/",
  "https://192.0.0.1/",
  "https://192.0.2.1/",
  "https://192.88.99.1/",
  "https://198.18.0.1/",
  "https://198.51.100.1/",
  "https://203.0.113.1/",
  "https://224.0.0.1/",
  "https://255.255.255.255/",
  // IPv6: unspecified, loopback, link-local, unique-local, multicast, documentation,
  // 6to4, and NAT64 (which reaches an IPv4 address through a public-looking prefix).
  "https://[::]/",
  "https://[::1]/",
  "https://[fe80::1]/",
  "https://[fc00::1]/",
  "https://[fd7a:115c:a1e0::1]/",
  "https://[ff02::1]/",
  "https://[64:ff9b::7f00:1]/",
  "https://[2002:7f00:1::]/",
  "https://[2001:db8::1]/",
  "https://[2001::1]/",
];

const allowed = [
  "https://example.com/",
  "https://api.example.com/path?q=1",
  "https://8.8.8.8/",
  "https://1.1.1.1/",
  "https://[2606:4700:4700::1111]/",
  "https://[2001:4860:4860::8888]/",
];

describe("the outbound URL policy", () => {
  for (const url of refused)
    it(`refuses ${url}`, () => {
      expect(allowedOutboundUrl(new URL(url))).toBe(false);
    });
  for (const url of allowed)
    it(`allows ${url}`, () => {
      expect(allowedOutboundUrl(new URL(url))).toBe(true);
    });

  it("allows plain loopback HTTP only when the caller asks for a test target", () => {
    expect(allowedOutboundUrl(new URL("http://127.0.0.1/"))).toBe(false);
    expect(allowedOutboundUrl(new URL("http://127.0.0.1:8080/"), true)).toBe(true);
    // Exactly that literal: no other loopback address, no name, and still only HTTP.
    expect(allowedOutboundUrl(new URL("http://127.0.0.2/"), true)).toBe(false);
    expect(allowedOutboundUrl(new URL("http://localhost/"), true)).toBe(false);
    expect(allowedOutboundUrl(new URL("https://127.0.0.1/"), true)).toBe(false);
  });
});

describe("the outbound transport before it dials", () => {
  const refusedAnswers = [
    ["169.254.169.254"],
    ["10.0.0.1"],
    ["192.168.0.1"],
    ["fe80::1"],
    ["fd00::1"],
    ["64:ff9b::a00:1"],
    ["2002:a00:1::"],
    ["fe80::1%eth0"],
    ["not an address"],
    ["8.8.8.8", "10.0.0.1"],
  ];

  for (const answers of refusedAnswers)
    it(`refuses a DNS answer of ${answers.join(", ")}`, async () => {
      const send = createOutboundTransport({
        lookup: async () => answers.map((address) => ({ address })),
        request() {
          throw new Error("unexpected dial");
        },
      });
      await expect(send(new URL("https://provider.example/token"), {})).rejects.toThrow(
        "Outbound destination refused",
      );
    });

  it("dials when every answer is public", async () => {
    const send = createOutboundTransport({
      lookup: async () => [{ address: "8.8.8.8" }],
      request() {
        throw new Error("dialed");
      },
    });
    await expect(send(new URL("https://provider.example/token"), {})).rejects.toThrow("dialed");
  });
});
