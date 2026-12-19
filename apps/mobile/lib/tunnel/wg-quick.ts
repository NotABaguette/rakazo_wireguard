import { t } from "@lingui/core/macro";
import { ipVersion } from "@rakazo/contracts/network-host";

type WireGuardPeer = {
  publicKey: string;
  presharedKey?: string;
  allowedIPs: string[];
  endpoint?: string;
  persistentKeepalive?: number;
};

/** What the packet tunnel extension builds its WireGuardKit configuration from. */
type WireGuardConfig = {
  privateKey: string;
  addresses: string[];
  dns: string[];
  dnsSearch: string[];
  mtu?: number;
  listenPort?: number;
  peers: WireGuardPeer[];
};

export type Parsed<T> = { ok: true; value: T } | { ok: false; error: string };

/** 32 bytes of standard base64: the final character before the padding carries 4 zero bits. */
const KEY = /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/;
const HOSTNAME =
  /^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$/;
/** wg-quick runs these on a computer; iOS has nothing to run them on. */
const COMPUTER_ONLY = new Set([
  "preup",
  "postup",
  "predown",
  "postdown",
  "table",
  "saveconfig",
  "fwmark",
]);

/** Reads a wg-quick(8) file, the format WireGuard servers and the official apps export. */
export function parseWgQuick(text: string): Parsed<WireGuardConfig> {
  let section: "interface" | "peer" | null = null;
  let privateKey: string | undefined;
  const config: Omit<WireGuardConfig, "privateKey"> = {
    addresses: [],
    dns: [],
    dnsSearch: [],
    peers: [],
  };
  const peers: (Partial<WireGuardPeer> & { allowedIPs: string[] })[] = [];
  let peer: (typeof peers)[number] | undefined;
  let sawInterface = false;

  const lines = text.split(/\r?\n/);
  for (const [index, raw] of lines.entries()) {
    const line = raw.replace(/#.*$/, "").trim();
    if (!line) continue;
    const invalid = { ok: false as const, error: t`Line ${index + 1} isn't valid.` };
    const heading = /^\[(\w+)\]$/.exec(line)?.[1]?.toLowerCase();
    if (heading) {
      if (heading === "interface" && !sawInterface) {
        sawInterface = true;
        section = "interface";
      } else if (heading === "peer") {
        section = "peer";
        peer = { allowedIPs: [] };
        peers.push(peer);
      } else return invalid;
      continue;
    }
    const [, name, setting] = /^([A-Za-z]+)\s*=\s*(.*)$/.exec(line) ?? [];
    if (name === undefined || setting === undefined || !section) return invalid;
    const key = name.toLowerCase();
    const value = setting.trim();
    const list = value
      .split(",")
      .map((entry) => entry.trim())
      .filter(Boolean);

    if (section === "interface") {
      if (key === "privatekey" && KEY.test(value)) privateKey = value;
      else if (key === "address" && list.every(isCidr)) config.addresses.push(...list);
      else if (key === "dns" && list.length > 0) {
        for (const entry of list) {
          if (ipVersion(entry)) config.dns.push(entry);
          else if (HOSTNAME.test(entry)) config.dnsSearch.push(entry);
          else return invalid;
        }
      } else if (key === "mtu" && isNumber(value, 576, 65535)) config.mtu = Number(value);
      else if (key === "listenport" && isNumber(value, 0, 65535)) config.listenPort = Number(value);
      else if (!COMPUTER_ONLY.has(key)) return invalid;
      continue;
    }

    if (!peer) return invalid;
    if (key === "publickey" && KEY.test(value)) peer.publicKey = value;
    else if (key === "presharedkey" && KEY.test(value)) peer.presharedKey = value;
    else if (key === "allowedips" && list.every(isCidr)) peer.allowedIPs.push(...list);
    else if (key === "endpoint" && isEndpoint(value)) peer.endpoint = value;
    else if (key === "persistentkeepalive" && (value === "off" || isNumber(value, 0, 65535))) {
      if (value !== "off" && Number(value) > 0) peer.persistentKeepalive = Number(value);
    } else return invalid;
  }

  if (!privateKey) return { ok: false, error: t`Add a PrivateKey to the [Interface] section.` };
  if (peers.length === 0) return { ok: false, error: t`Add a [Peer] section.` };
  for (const { publicKey, ...rest } of peers) {
    if (!publicKey) return { ok: false, error: t`Each [Peer] needs a PublicKey.` };
    config.peers.push({ publicKey, ...rest });
  }
  // WireGuard refuses a configuration that lists the same peer twice.
  if (new Set(config.peers.map((peer) => peer.publicKey)).size !== config.peers.length) {
    return { ok: false, error: t`Two peers have the same PublicKey.` };
  }
  return { ok: true, value: { privateKey, ...config } };
}

function isNumber(value: string, min: number, max: number): boolean {
  return /^\d{1,5}$/.test(value) && Number(value) >= min && Number(value) <= max;
}

function isCidr(value: string): boolean {
  const [address = "", prefix, extra] = value.split("/");
  const version = ipVersion(address);
  if (!version || extra !== undefined || address.includes("[")) return false;
  return prefix === undefined || isNumber(prefix, 0, version === 4 ? 32 : 128);
}

/** `host:port`, with an IPv6 host in brackets. */
function isEndpoint(value: string): boolean {
  const [, bracketed, host = "", port = ""] =
    /^(?:\[([^\]]+)\]|([^:[\]]+)):(\d{1,5})$/.exec(value) ?? [];
  if (!isNumber(port, 1, 65535)) return false;
  if (bracketed !== undefined) return ipVersion(bracketed) === 6;
  return ipVersion(host) === 4 || HOSTNAME.test(host);
}
