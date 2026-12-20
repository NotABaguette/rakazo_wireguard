import { plural, t } from "@lingui/core/macro";

/**
 * IKEv2 proposals iOS can offer, by the keys RakazoTunnelModule.swift maps to its enums. DES,
 * 3DES, SHA-1 and DH groups 1, 2 and 5 are left out: they no longer protect the traffic.
 */
export const IPSEC_ENCRYPTION = [
  "aes128",
  "aes256",
  "aes128gcm",
  "aes256gcm",
  "chacha20poly1305",
] as const;
export const IPSEC_INTEGRITY = ["sha256", "sha384", "sha512"] as const;
export const IPSEC_DH_GROUPS = [14, 15, 16, 19, 20, 21, 31] as const;
/** iOS accepts 10 minutes to a day. IKEv2 does not negotiate lifetimes: each side rekeys on its own. */
export const IPSEC_LIFETIMES = [10, 30, 60, 120, 180, 240, 480, 720, 1440] as const;

type IpsecEncryption = (typeof IPSEC_ENCRYPTION)[number];
type IpsecIntegrity = (typeof IPSEC_INTEGRITY)[number];

export type IpsecProposal = {
  encryption: IpsecEncryption;
  integrity: IpsecIntegrity;
  /** For phase 2, 0 turns perfect forward secrecy off. */
  dhGroup: number;
  lifetimeMinutes: number;
};

/** Phase 1 is the IKE SA, phase 2 the child SA that carries the traffic. */
export const DEFAULT_PHASE_1: IpsecProposal = {
  encryption: "aes256",
  integrity: "sha256",
  dhGroup: 14,
  lifetimeMinutes: 1440,
};
export const DEFAULT_PHASE_2: IpsecProposal = { ...DEFAULT_PHASE_1, dhGroup: 0 };

export const ENCRYPTION_LABELS: Record<IpsecEncryption, string> = {
  aes128: "AES-128-CBC",
  aes256: "AES-256-CBC",
  aes128gcm: "AES-128-GCM",
  aes256gcm: "AES-256-GCM",
  chacha20poly1305: "ChaCha20-Poly1305",
};

export const INTEGRITY_LABELS: Record<IpsecIntegrity, string> = {
  sha256: "SHA-256",
  sha384: "SHA-384",
  sha512: "SHA-512",
};

const GROUP_NAMES: Record<number, string> = {
  14: "MODP 2048",
  15: "MODP 3072",
  16: "MODP 4096",
  19: "ECP 256",
  20: "ECP 384",
  21: "ECP 521",
  31: "Curve25519",
};

export function dhGroupLabel(group: number): string {
  const name = GROUP_NAMES[group];
  return name ? t`Group ${group} (${name})` : t`None`;
}

export function lifetimeLabel(minutes: number): string {
  if (minutes < 60) return plural(minutes, { one: "# minute", other: "# minutes" });
  const hours = minutes / 60;
  return plural(hours, { one: "# hour", other: "# hours" });
}
