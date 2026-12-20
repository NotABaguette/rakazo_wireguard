import { useLingui } from "@lingui/react/macro";
import { useState } from "react";
import { View } from "react-native";
import { native } from "../../lib/native/native";
import type { IpsecProposal } from "../../lib/tunnel/ipsec-proposals";
import {
  DEFAULT_PHASE_1,
  DEFAULT_PHASE_2,
  dhGroupLabel,
  ENCRYPTION_LABELS,
  INTEGRITY_LABELS,
  IPSEC_DH_GROUPS,
  IPSEC_ENCRYPTION,
  IPSEC_INTEGRITY,
  IPSEC_LIFETIMES,
  lifetimeLabel,
} from "../../lib/tunnel/ipsec-proposals";
import type { IpsecSettings, SavedIpsec } from "../../lib/tunnel/tunnel";
import { NativeSymbol } from "../native/native-symbol";
import type { MenuPickerChoice } from "../ui/menu-picker";
import { MenuPickerMenu } from "../ui/menu-picker";
import { SettingsGroup, SettingsInputRow, SettingsRow } from "./settings-group";

type Field = "server" | "remoteId" | "localId" | "username" | "password" | "sharedSecret";

/** The IKEv2 gateway, how to sign in to it, and the phase 1 and phase 2 proposals. */
export function IpsecFields({
  value,
  saved,
  disabled,
  onChange,
}: {
  value: IpsecSettings;
  /** The tunnel being edited, whose secrets a blank field keeps. */
  saved?: SavedIpsec;
  disabled: boolean;
  onChange: (value: IpsecSettings) => void;
}) {
  const { t } = useLingui();
  const [showPhases, setShowPhases] = useState(
    () => !same(value.phase1, DEFAULT_PHASE_1) || !same(value.phase2, DEFAULT_PHASE_2),
  );
  const field = (key: Field, label: string, secret = false) => (
    <SettingsInputRow
      key={key}
      accessibilityLabel={label}
      autoCapitalize="none"
      autoComplete="off"
      autoCorrect={false}
      editable={!disabled}
      onChangeText={(text) => onChange({ ...value, [key]: text })}
      placeholder={label}
      secureTextEntry={secret}
      value={value[key]}
    />
  );
  const phase = (key: "phase1" | "phase2", label: string) => {
    const proposal = value[key];
    const set = (change: Partial<IpsecProposal>) =>
      onChange({ ...value, [key]: { ...proposal, ...change } });
    const groups = IPSEC_DH_GROUPS.map((group) => ({
      key: String(group),
      label: dhGroupLabel(group),
    }));
    return (
      <SettingsGroup label={label}>
        <PickerRow
          title={t`Encryption`}
          choices={IPSEC_ENCRYPTION.map((key) => ({ key, label: ENCRYPTION_LABELS[key] }))}
          value={proposal.encryption}
          disabled={disabled}
          onChange={(encryption) => set({ encryption: encryption as IpsecProposal["encryption"] })}
        />
        <PickerRow
          title={t`Integrity`}
          choices={IPSEC_INTEGRITY.map((key) => ({ key, label: INTEGRITY_LABELS[key] }))}
          value={proposal.integrity}
          disabled={disabled}
          onChange={(integrity) => set({ integrity: integrity as IpsecProposal["integrity"] })}
        />
        <PickerRow
          title={key === "phase1" ? t`DH group` : t`PFS group`}
          choices={key === "phase1" ? groups : [{ key: "0", label: dhGroupLabel(0) }, ...groups]}
          value={String(proposal.dhGroup)}
          disabled={disabled}
          onChange={(group) => set({ dhGroup: Number(group) })}
        />
        <PickerRow
          title={t`Lifetime`}
          choices={IPSEC_LIFETIMES.map((minutes) => ({
            key: String(minutes),
            label: lifetimeLabel(minutes),
          }))}
          value={String(proposal.lifetimeMinutes)}
          disabled={disabled}
          onChange={(minutes) => set({ lifetimeMinutes: Number(minutes) })}
        />
      </SettingsGroup>
    );
  };

  return (
    <>
      <SettingsGroup>
        {field("server", t`Gateway address`)}
        {field("remoteId", t`Remote ID (optional)`)}
        {field("localId", t`Local ID (optional)`)}
      </SettingsGroup>
      <SettingsGroup label={t`Username and password`}>
        {field("username", t`Username`)}
        {field("password", saved?.hasPassword ? t`Password (saved)` : t`Password`, true)}
      </SettingsGroup>
      <SettingsGroup label={t`Or a shared secret`}>
        {field(
          "sharedSecret",
          saved?.hasSharedSecret ? t`Shared secret (saved)` : t`Shared secret`,
          true,
        )}
      </SettingsGroup>
      <SettingsGroup>
        <SettingsRow
          accessibilityState={{ expanded: showPhases }}
          title={t`Phase 1 and phase 2`}
          chevron={showPhases ? "down" : "right"}
          onPress={() => setShowPhases((shown) => !shown)}
        />
      </SettingsGroup>
      {showPhases ? (
        <>
          {phase("phase1", t`Phase 1 (IKE)`)}
          {phase("phase2", t`Phase 2 (ESP)`)}
        </>
      ) : null}
    </>
  );
}

function PickerRow({
  title,
  choices,
  value,
  disabled,
  onChange,
}: {
  title: string;
  choices: readonly MenuPickerChoice[];
  value: string;
  disabled: boolean;
  onChange: (key: string) => void;
}) {
  return (
    <MenuPickerMenu
      label={title}
      choices={choices}
      value={value}
      disabled={disabled}
      onChange={onChange}
    >
      <View>
        <SettingsRow
          accessibilityLabel={title}
          accessibilityRole="button"
          accessible
          title={title}
          value={choices.find((choice) => choice.key === value)?.label}
          trailing={
            <NativeSymbol
              android="chevron-expand"
              color={native.tertiaryLabel}
              ios="chevron.up.chevron.down"
              size={13}
            />
          }
        />
      </View>
    </MenuPickerMenu>
  );
}

function same(a: IpsecProposal, b: IpsecProposal): boolean {
  return (
    a.encryption === b.encryption &&
    a.integrity === b.integrity &&
    a.dhGroup === b.dhGroup &&
    a.lifetimeMinutes === b.lifetimeMinutes
  );
}
