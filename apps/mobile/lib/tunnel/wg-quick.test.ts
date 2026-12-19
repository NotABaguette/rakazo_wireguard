import { describe, expect, it } from "vitest";
import { parseWgQuick } from "./wg-quick";

const PRIVATE = Buffer.alloc(32, 1).toString("base64");
const PEER = Buffer.alloc(32, 2).toString("base64");
const OTHER = Buffer.alloc(32, 3).toString("base64");

function conf(peer = `PublicKey = ${PEER}`) {
  return `[Interface]
# exported by the gateway
PrivateKey = ${PRIVATE}
Address = 10.8.0.2/32, fd00::2/128
DNS = 10.8.0.1, corp.internal
PostUp = iptables -A FORWARD -j ACCEPT

[Peer]
${peer}
AllowedIPs = 10.20.0.0/16
Endpoint = gateway.example.com:51820
PersistentKeepalive = 25
`;
}

describe("parseWgQuick", () => {
  it("reads an exported configuration, skipping commands only a computer runs", () => {
    expect(parseWgQuick(conf())).toEqual({
      ok: true,
      value: {
        privateKey: PRIVATE,
        addresses: ["10.8.0.2/32", "fd00::2/128"],
        dns: ["10.8.0.1"],
        dnsSearch: ["corp.internal"],
        peers: [
          {
            publicKey: PEER,
            allowedIPs: ["10.20.0.0/16"],
            endpoint: "gateway.example.com:51820",
            persistentKeepalive: 25,
          },
        ],
      },
    });
  });

  it("accepts a bracketed IPv6 endpoint", () => {
    const parsed = parseWgQuick(conf().replace("gateway.example.com:51820", "[2001:db8::1]:51820"));
    expect(parsed.ok && parsed.value.peers[0]?.endpoint).toBe("[2001:db8::1]:51820");
  });

  it("names the line it cannot read without echoing its secret", () => {
    const parsed = parseWgQuick(conf().replace(`PrivateKey = ${PRIVATE}`, "PrivateKey = short"));
    expect(parsed).toEqual({ ok: false, error: "Line 3 isn't valid." });
  });

  it.each([
    ["an unknown setting", conf().replace("PersistentKeepalive", "Keepalive")],
    ["a bad route", conf().replace("10.20.0.0/16", "10.20.0.0/33")],
    ["an endpoint without a port", conf().replace(":51820", "")],
    ["an unbracketed IPv6 endpoint", conf().replace("gateway.example.com", "2001:db8::1")],
  ])("refuses %s", (_, text) => {
    expect(parseWgQuick(text).ok).toBe(false);
  });

  it("refuses two peers with one key, which WireGuard cannot load", () => {
    const twice = `${conf()}\n[Peer]\nPublicKey = ${PEER}\nAllowedIPs = 10.30.0.0/16\n`;
    expect(parseWgQuick(twice)).toEqual({ ok: false, error: "Two peers have the same PublicKey." });
    const distinct = `${conf()}\n[Peer]\nPublicKey = ${OTHER}\nAllowedIPs = 10.30.0.0/16\n`;
    expect(parseWgQuick(distinct).ok).toBe(true);
  });

  it("needs a peer with a public key", () => {
    expect(parseWgQuick(`[Interface]\nPrivateKey = ${PRIVATE}\n`).ok).toBe(false);
    expect(parseWgQuick(conf("Endpoint = 192.0.2.1:51820"))).toEqual({
      ok: false,
      error: "Each [Peer] needs a PublicKey.",
    });
  });
});
