import { t } from "@lingui/core/macro";
import * as DocumentPicker from "expo-document-picker";
import { File } from "expo-file-system";
import { requireOptionalNativeModule } from "expo-modules-core";
import { useEffect } from "react";
import { queryClient } from "../query/query";
import type { Parsed } from "./wg-quick";
import { parseWgQuick } from "./wg-quick";

export type TunnelKind = "wireguard" | "ipsec";

export type TunnelStatus =
  | { state: "none" }
  | {
      kind: TunnelKind;
      server: string;
      /** Kept connected by the system until turned off. */
      on: boolean;
      state: "connected" | "connecting" | "disconnecting" | "disconnected";
    };

/** IKEv2. A username signs in with EAP; without one, the shared secret is used. */
export type IpsecSettings = {
  server: string;
  remoteId: string;
  localId: string;
  username: string;
  password: string;
  sharedSecret: string;
};

type NativeTunnel = {
  available: boolean;
  status(): Promise<TunnelStatus>;
  saveWireGuard(configuration: string, server: string): Promise<void>;
  saveIpsec(settings: IpsecSettings): Promise<void>;
  setOn(on: boolean): Promise<void>;
  remove(): Promise<void>;
  addListener(event: "onChange", listener: () => void): { remove(): void };
};

/** iOS builds made with RAKAZO_IOS_TUNNEL=1 only; the device's system VPN covers the rest. */
const native = () => requireOptionalNativeModule<NativeTunnel>("RakazoTunnel");

export function tunnelAvailable(): boolean {
  return native()?.available === true;
}

/** A device read: each phone keeps its own tunnel. */
export const tunnelRead = {
  queryKey: ["device", "tunnel"] as const,
  queryFn: async (): Promise<TunnelStatus> => (await native()?.status()) ?? { state: "none" },
};

/** Reads the status again whenever the system reports the tunnel changed. */
export function useTunnelChanges(): void {
  useEffect(() => {
    const subscription = native()?.addListener("onChange", () => {
      void queryClient.invalidateQueries({ queryKey: tunnelRead.queryKey });
    });
    return () => subscription?.remove();
  }, []);
}

function module(): NativeTunnel {
  const tunnel = native();
  if (!tunnel?.available) throw new Error("This build cannot keep a tunnel.");
  return tunnel;
}

/** A configuration is a few hundred bytes; anything this large is the wrong file. */
const WG_QUICK_FILE_LIMIT = 64 * 1024;

/**
 * A WireGuard `.conf` picked on this device; null when the person cancels. The copy the picker
 * makes holds a private key, so it is deleted once read.
 */
export async function pickWgQuickFile(): Promise<string | null> {
  const picked = await DocumentPicker.getDocumentAsync({ type: "*/*", copyToCacheDirectory: true });
  const asset = picked.canceled ? undefined : picked.assets?.[0];
  if (!asset) return null;
  const file = new File(asset.uri);
  try {
    if (file.size > WG_QUICK_FILE_LIMIT)
      throw new Error(t`That file isn't a WireGuard configuration.`);
    return await file.text();
  } finally {
    try {
      file.delete();
    } catch {
      // Already gone; the cache is the system's to clear.
    }
  }
}

export async function saveWireGuardTunnel(text: string): Promise<Parsed<null>> {
  const parsed = parseWgQuick(text);
  if (!parsed.ok) return parsed;
  // The address iOS Settings shows for the tunnel: the first peer that has one.
  const endpoint = parsed.value.peers.find((peer) => peer.endpoint)?.endpoint ?? "";
  await module().saveWireGuard(JSON.stringify(parsed.value), endpoint);
  return { ok: true, value: null };
}

export async function saveIpsecTunnel(input: IpsecSettings): Promise<Parsed<null>> {
  const settings = Object.fromEntries(
    Object.entries(input).map(([key, value]) => [key, key === "password" ? value : value.trim()]),
  ) as IpsecSettings;
  if (!settings.server) return { ok: false, error: t`Enter the gateway's address.` };
  if (settings.username && !settings.password) return { ok: false, error: t`Enter the password.` };
  if (!settings.username && !settings.sharedSecret) {
    return { ok: false, error: t`Enter a username and password, or a shared secret.` };
  }
  await module().saveIpsec(settings);
  return { ok: true, value: null };
}

export function setTunnelOn(on: boolean): Promise<void> {
  return module().setOn(on);
}

export function removeTunnel(): Promise<void> {
  return module().remove();
}
