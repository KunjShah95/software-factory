import { BlockList, isIP } from "node:net";

// Mirrors public() in go/factory-net/internal/gateway/connect.go.
// BlockList also matches IPv4 subnets against IPv4-mapped IPv6 addresses.
const excluded = new BlockList();
for (const [ip, bits] of [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.88.99.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
] as const)
  excluded.addSubnet(ip, bits);
excluded.addSubnet("2001::", 23, "ipv6");
excluded.addSubnet("2001:db8::", 32, "ipv6");
excluded.addSubnet("2002::", 16, "ipv6");

const ipv6Candidates = new BlockList();
ipv6Candidates.addSubnet("2000::", 3, "ipv6");

/**
 * The IPv4 address an IPv4-mapped IPv6 address carries, as dotted decimal, or undefined.
 * A URL serializes `::ffff:a.b.c.d` as `::ffff:hhhh:hhhh`, but both spellings are read.
 * Checking the IPv4 address directly keeps the policy from relying on BlockList's
 * cross-family matching (which crashes some Bun versions).
 */
function mappedIpv4(ip: string): string | undefined {
  const hex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(ip);
  if (hex) {
    const high = Number.parseInt(hex[1] as string, 16);
    const low = Number.parseInt(hex[2] as string, 16);
    return [high >> 8, high & 0xff, low >> 8, low & 0xff].join(".");
  }
  const dotted = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  return dotted?.[1];
}

/** Checks canonical URL literals. The dialing transport must also check the resolved peer. */
export function allowedOutboundUrl(url: URL, loopbackTest = false): boolean {
  if (url.username || url.password || url.hash) return false;
  if (loopbackTest && url.protocol === "http:" && url.hostname === "127.0.0.1") return true;
  if (url.protocol !== "https:") return false;
  const host = url.hostname;
  if (host.startsWith("[")) {
    const ip = host.slice(1, -1);
    const mapped = mappedIpv4(ip);
    if (mapped !== undefined) return !excluded.check(mapped);
    return ipv6Candidates.check(ip, "ipv6") && !excluded.check(ip, "ipv6");
  }
  if (isIP(host) === 4) return !excluded.check(host);
  return !/(?:^|\.)localhost\.?$/.test(host);
}
