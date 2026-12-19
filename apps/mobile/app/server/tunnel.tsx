import { t } from "@lingui/core/macro";
import { useLingui } from "@lingui/react/macro";
import { Stack, useRouter } from "expo-router";
import { useContext, useState } from "react";
import {
  Alert,
  KeyboardAvoidingView,
  Platform,
  ScrollView,
  Text,
  TextInput,
  View,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { NativeSegmentedControl } from "../../components/native/native-segmented-control";
import { cancelHeaderOptions, trailingHeaderOptions } from "../../components/native/sheet-header";
import {
  SettingsGroup,
  SettingsInputRow,
  SettingsRow,
  SettingsSwitch,
} from "../../components/settings/settings-group";
import { errorText } from "../../lib/api/user-error";
import { CallKeyboardContext } from "../../lib/calls/call-keyboard-context";
import { useSideInsets } from "../../lib/layout/side-insets";
import { native, useMobileTokens } from "../../lib/native/native";
import { useSave } from "../../lib/query/query";
import { useScreenQuery } from "../../lib/query/screen-query";
import type { IpsecSettings, TunnelKind, TunnelStatus } from "../../lib/tunnel/tunnel";
import {
  pickWgQuickFile,
  removeTunnel,
  saveIpsecTunnel,
  saveWireGuardTunnel,
  setTunnelOn,
  tunnelRead,
  useTunnelChanges,
} from "../../lib/tunnel/tunnel";

const EMPTY_IPSEC: IpsecSettings = {
  server: "",
  remoteId: "",
  localId: "",
  username: "",
  password: "",
  sharedSecret: "",
};

type Draft = { kind: TunnelKind; wireGuard: string; ipsec: IpsecSettings };

/** The tunnel to the private network a self-hosted server sits in, kept on by iOS. */
export default function TunnelScreen() {
  const { t } = useLingui();
  const call = useContext(CallKeyboardContext);
  const sideInsets = useSideInsets();
  const tokens = useMobileTokens();
  const router = useRouter();
  useTunnelChanges();
  const { data: status } = useScreenQuery(tunnelRead);
  const configured = status && status.state !== "none" ? status : null;
  const [editing, setEditing] = useState(false);
  const [kind, setKind] = useState<TunnelKind>("wireguard");
  const [wireGuard, setWireGuard] = useState("");
  const [ipsec, setIpsec] = useState(EMPTY_IPSEC);
  const [importError, setImportError] = useState<string | null>(null);
  const showForm = status !== undefined && (editing || !configured);

  const save = useSave({
    sensitive: true,
    save: async (draft: Draft) => {
      const saved =
        draft.kind === "wireguard"
          ? await saveWireGuardTunnel(draft.wireGuard)
          : await saveIpsecTunnel(draft.ipsec);
      if (!saved.ok) throw new Error(saved.error);
    },
    stale: [tunnelRead.queryKey],
    onSaved: () => {
      setEditing(false);
      setWireGuard("");
      setIpsec(EMPTY_IPSEC);
    },
  });
  const toggle = useSave({ save: setTunnelOn, stale: [tunnelRead.queryKey] });
  const remove = useSave({ save: removeTunnel, stale: [tunnelRead.queryKey] });
  const pending = save.pending || remove.pending;
  const error = save.error ?? toggle.error ?? remove.error;
  const shownError =
    importError ?? (error ? errorText(error, t`Couldn't change the tunnel.`) : null);

  function close() {
    if (router.canGoBack()) router.back();
  }

  function startEditing(tunnel: Exclude<TunnelStatus, { state: "none" }>) {
    setKind(tunnel.kind);
    setIpsec({ ...EMPTY_IPSEC, server: tunnel.kind === "ipsec" ? tunnel.server : "" });
    save.reset();
    setEditing(true);
  }

  async function importFile() {
    setImportError(null);
    try {
      const text = await pickWgQuickFile();
      if (text !== null) setWireGuard(text);
    } catch (pickError) {
      setImportError(errorText(pickError));
    }
  }

  function confirmRemove() {
    Alert.alert(t`Remove the tunnel?`, undefined, [
      { text: t`Cancel`, style: "cancel" },
      { text: t`Remove`, style: "destructive", onPress: () => remove.run() },
    ]);
  }

  const headerOptions = showForm
    ? {
        ...cancelHeaderOptions(
          t`Cancel`,
          configured
            ? () => {
                setEditing(false);
                save.reset();
              }
            : close,
        ),
        ...trailingHeaderOptions(
          save.pending ? t`Saving…` : t`Save`,
          () => save.run({ kind, wireGuard, ipsec }),
          pending,
        ),
      }
    : configured
      ? trailingHeaderOptions(t`Edit`, () => startEditing(configured), pending)
      : {};

  return (
    <SafeAreaView edges={["bottom"]} style={{ flex: 1, backgroundColor: native.groupedPage }}>
      <Stack.Screen options={{ title: t`Tunnel`, ...headerOptions }} />
      <KeyboardAvoidingView
        enabled={!call}
        behavior={Platform.OS === "ios" ? "padding" : undefined}
        style={{ flex: 1 }}
      >
        <ScrollView
          style={sideInsets}
          contentInsetAdjustmentBehavior="automatic"
          contentContainerStyle={{ padding: 16, gap: 28 }}
          keyboardShouldPersistTaps="handled"
        >
          {configured && !showForm ? (
            <>
              <SettingsGroup>
                <SettingsSwitch
                  label={configured.kind === "wireguard" ? t`WireGuard` : t`IPsec`}
                  detail={stateLabel(configured.state)}
                  value={toggle.pending ? Boolean(toggle.input) : configured.on}
                  disabled={toggle.pending || pending}
                  onChange={(on) => toggle.run(on)}
                />
                {configured.server ? (
                  <SettingsRow title={t`Gateway`} value={configured.server} />
                ) : null}
              </SettingsGroup>
              <SettingsGroup>
                <SettingsRow
                  destructive
                  title={t`Remove tunnel`}
                  disabled={pending}
                  onPress={confirmRemove}
                />
              </SettingsGroup>
            </>
          ) : null}
          {showForm ? (
            <>
              <NativeSegmentedControl
                accessibilityLabel={t`Tunnel type`}
                disabled={pending}
                onChange={setKind}
                options={[
                  { value: "wireguard", label: t`WireGuard` },
                  { value: "ipsec", label: t`IPsec` },
                ]}
                value={kind}
              />
              {kind === "wireguard" ? (
                <View style={{ gap: 12 }}>
                  <TextInput
                    accessibilityLabel={t`WireGuard configuration`}
                    autoCapitalize="none"
                    autoComplete="off"
                    autoCorrect={false}
                    editable={!pending}
                    multiline
                    onChangeText={(value) => {
                      setWireGuard(value);
                      save.reset();
                    }}
                    placeholder={"[Interface]\nPrivateKey = …\n\n[Peer]\nPublicKey = …"}
                    placeholderTextColor={tokens.mutedForeground}
                    spellCheck={false}
                    style={{
                      minHeight: 200,
                      backgroundColor: native.groupedCell,
                      borderRadius: 13,
                      padding: 16,
                      color: tokens.foreground,
                      fontFamily: Platform.select({ ios: "Menlo", default: "monospace" }),
                      fontSize: 13,
                      textAlignVertical: "top",
                    }}
                    value={wireGuard}
                  />
                  <SettingsGroup>
                    <SettingsRow
                      title={t`Import file`}
                      disabled={pending}
                      onPress={() => void importFile()}
                    />
                  </SettingsGroup>
                </View>
              ) : (
                <IpsecFields
                  value={ipsec}
                  disabled={pending}
                  onChange={(value) => {
                    setIpsec(value);
                    save.reset();
                  }}
                />
              )}
            </>
          ) : null}
          {shownError ? (
            <Text
              accessibilityRole="alert"
              style={{ color: tokens.destructive, paddingHorizontal: 16 }}
            >
              {shownError}
            </Text>
          ) : null}
        </ScrollView>
      </KeyboardAvoidingView>
    </SafeAreaView>
  );
}

function IpsecFields({
  value,
  disabled,
  onChange,
}: {
  value: IpsecSettings;
  disabled: boolean;
  onChange: (value: IpsecSettings) => void;
}) {
  const { t } = useLingui();
  const field = (key: keyof IpsecSettings, label: string, secret = false) => (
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
  return (
    <>
      <SettingsGroup>
        {field("server", t`Gateway address`)}
        {field("remoteId", t`Remote ID (optional)`)}
        {field("localId", t`Local ID (optional)`)}
      </SettingsGroup>
      <SettingsGroup label={t`Username and password`}>
        {field("username", t`Username`)}
        {field("password", t`Password`, true)}
      </SettingsGroup>
      <SettingsGroup label={t`Or a shared secret`}>
        {field("sharedSecret", t`Shared secret`, true)}
      </SettingsGroup>
    </>
  );
}

function stateLabel(state: Exclude<TunnelStatus, { state: "none" }>["state"]): string {
  switch (state) {
    case "connected":
      return t`Connected`;
    case "connecting":
      return t`Connecting…`;
    case "disconnecting":
      return t`Disconnecting…`;
    default:
      return t`Not connected`;
  }
}
