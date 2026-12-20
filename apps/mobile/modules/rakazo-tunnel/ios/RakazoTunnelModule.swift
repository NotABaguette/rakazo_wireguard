import ExpoModulesCore
import NetworkExtension
import Security

/// One phase's proposal, by the keys lib/tunnel/ipsec-proposals.ts lists.
struct Proposal: Record {
  @Field var encryption: String = "aes256"
  @Field var integrity: String = "sha256"
  /// In phase 2, 0 turns perfect forward secrecy off.
  @Field var dhGroup: Int = 14
  @Field var lifetimeMinutes: Int = 1440
}

struct IpsecSettings: Record {
  @Field var server: String = ""
  @Field var remoteId: String = ""
  @Field var localId: String = ""
  @Field var username: String = ""
  @Field var password: String = ""
  @Field var sharedSecret: String = ""
  @Field var phase1: Proposal = Proposal()
  @Field var phase2: Proposal = Proposal()
}

/// One tunnel per device, to the network a self-hosted server sits in: WireGuard through the
/// app's packet tunnel extension, or IKEv2 IPsec through the system's own client. It stays on
/// with an on-demand rule, so the server is reachable whenever the app or its extensions run.
public class RakazoTunnelModule: Module {
  private var observer: NSObjectProtocol?

  public func definition() -> ModuleDefinition {
    Name("RakazoTunnel")

    // plugins/with-ios-tunnel.js names the extension only in builds that carry the VPN
    // entitlements; without them every call below would be refused.
    Constant("available") { Tunnels.provider != nil }

    // Content-free: the app reads `status` again.
    Events("onChange")

    OnStartObserving {
      self.observer = NotificationCenter.default.addObserver(
        forName: .NEVPNStatusDidChange, object: nil, queue: .main
      ) { [weak self] _ in
        self?.sendEvent("onChange", [:])
      }
    }

    OnStopObserving {
      if let observer = self.observer { NotificationCenter.default.removeObserver(observer) }
      self.observer = nil
    }

    AsyncFunction("status") { () async throws -> [String: Any] in
      guard let manager = try await Tunnels.current() else { return ["state": "none"] }
      let status = manager.connection.status
      var result: [String: Any] = [
        "kind": manager is NETunnelProviderManager ? "wireguard" : "ipsec",
        "server": manager.protocolConfiguration?.serverAddress ?? "",
        "on": manager.isOnDemandEnabled || status == .connected || status == .connecting
          || status == .reasserting,
        "state": Tunnels.state(status),
      ]
      if let ikev2 = manager.protocolConfiguration as? NEVPNProtocolIKEv2 {
        result["ipsec"] = Proposals.saved(ikev2)
      }
      return result
    }

    /// `configuration` is the JSON the packet tunnel extension reads; `server` is shown in
    /// iOS Settings and on the app's tunnel screen.
    AsyncFunction("saveWireGuard") { (configuration: String, server: String) async throws in
      guard let provider = Tunnels.provider else { throw Tunnels.unavailable }
      try await Tunnels.removeIpsec()
      let manager = try await Tunnels.wireGuard() ?? NETunnelProviderManager()
      let settings = NETunnelProviderProtocol()
      settings.providerBundleIdentifier = provider
      settings.serverAddress = server
      settings.passwordReference = try Secrets.store(configuration, account: "wireguard")
      manager.protocolConfiguration = settings
      try await Tunnels.connect(manager)
    }

    AsyncFunction("saveIpsec") { (input: IpsecSettings) async throws in
      guard Tunnels.provider != nil else { throw Tunnels.unavailable }
      let previous = try await Tunnels.ipsec()?.protocolConfiguration as? NEVPNProtocolIKEv2
      try await Tunnels.removeWireGuard()
      let settings = NEVPNProtocolIKEv2()
      settings.serverAddress = input.server
      settings.remoteIdentifier = input.remoteId.isEmpty ? input.server : input.remoteId
      settings.localIdentifier = input.localId.isEmpty ? nil : input.localId
      // A blank secret keeps the one saved for the same way of signing in.
      if input.username.isEmpty {
        settings.authenticationMethod = .sharedSecret
        settings.sharedSecretReference = try
          (input.sharedSecret.isEmpty
          ? Secrets.kept(previous?.sharedSecretReference)
          : Secrets.store(input.sharedSecret, account: "ipsec-secret"))
        Secrets.delete(account: "ipsec-password")
      } else {
        // EAP: the gateway proves itself with a certificate the device trusts.
        settings.authenticationMethod = .none
        settings.useExtendedAuthentication = true
        settings.username = input.username
        settings.passwordReference = try
          (input.password.isEmpty
          ? Secrets.kept(previous?.passwordReference)
          : Secrets.store(input.password, account: "ipsec-password"))
        Secrets.delete(account: "ipsec-secret")
      }
      try Proposals.apply(input.phase1, to: settings.ikeSecurityAssociationParameters, phase: 1)
      try Proposals.apply(input.phase2, to: settings.childSecurityAssociationParameters, phase: 2)
      settings.enablePFS = input.phase2.dhGroup != 0
      settings.disconnectOnSleep = false
      let manager = NEVPNManager.shared()
      try await manager.loadFromPreferences()
      manager.protocolConfiguration = settings
      try await Tunnels.connect(manager)
    }

    AsyncFunction("setOn") { (on: Bool) async throws in
      guard let manager = try await Tunnels.current() else { throw Tunnels.unavailable }
      if on {
        try await Tunnels.connect(manager)
      } else {
        manager.isOnDemandEnabled = false
        try await manager.saveToPreferences()
        manager.connection.stopVPNTunnel()
      }
    }

    AsyncFunction("remove") { () async throws in
      try await Tunnels.removeWireGuard()
      try await Tunnels.removeIpsec()
    }
  }
}

private enum Tunnels {
  static let unavailable = NEVPNError(.configurationInvalid)

  static var provider: String? {
    Bundle.main.object(forInfoDictionaryKey: "RakazoTunnelProvider") as? String
  }

  static func wireGuard() async throws -> NETunnelProviderManager? {
    try await NETunnelProviderManager.loadAllFromPreferences().first
  }

  static func ipsec() async throws -> NEVPNManager? {
    let manager = NEVPNManager.shared()
    try await manager.loadFromPreferences()
    return manager.protocolConfiguration == nil ? nil : manager
  }

  static func current() async throws -> NEVPNManager? {
    if let manager = try await wireGuard() { return manager }
    return try await ipsec()
  }

  static func removeWireGuard() async throws {
    try await wireGuard()?.removeFromPreferences()
    Secrets.delete(account: "wireguard")
  }

  static func removeIpsec() async throws {
    try await ipsec()?.removeFromPreferences()
    Secrets.delete(account: "ipsec-password")
    Secrets.delete(account: "ipsec-secret")
  }

  /// Saves the manager switched on and (re)starts it, so a changed configuration applies now.
  /// The first save asks the person to allow adding a VPN configuration.
  static func connect(_ manager: NEVPNManager) async throws {
    manager.localizedDescription = Bundle.main.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String
    manager.isEnabled = true
    let always = NEOnDemandRuleConnect()
    always.interfaceTypeMatch = .any
    manager.onDemandRules = [always]
    manager.isOnDemandEnabled = true
    try await manager.saveToPreferences()
    // A manager must be loaded again after saving before it can start.
    try await manager.loadFromPreferences()
    let connection = manager.connection
    if !idle(connection.status) {
      connection.stopVPNTunnel()
      await stopped(connection)
    }
    // On demand may already have started it again with the saved configuration.
    if idle(connection.status) { try connection.startVPNTunnel() }
  }

  private static func idle(_ status: NEVPNStatus) -> Bool {
    status == .disconnected || status == .invalid
  }

  /// Waits for the connection to stop, at most five seconds.
  private static func stopped(_ connection: NEVPNConnection) async {
    await withTaskGroup(of: Void.self) { group in
      group.addTask {
        let changes = NotificationCenter.default.notifications(
          named: .NEVPNStatusDidChange, object: connection)
        if idle(connection.status) { return }
        for await _ in changes where idle(connection.status) { return }
      }
      group.addTask { try? await Task.sleep(nanoseconds: 5_000_000_000) }
      await group.next()
      group.cancelAll()
    }
  }

  static func state(_ status: NEVPNStatus) -> String {
    switch status {
    case .connected: return "connected"
    case .connecting, .reasserting: return "connecting"
    case .disconnecting: return "disconnecting"
    default: return "disconnected"
    }
  }
}

/// Maps the proposal keys the app sends to iOS's IKEv2 enums, and back for the saved tunnel.
private enum Proposals {
  static let encryption: [String: NEVPNIKEv2EncryptionAlgorithm] = [
    "aes128": .algorithmAES128,
    "aes256": .algorithmAES256,
    "aes128gcm": .algorithmAES128GCM,
    "aes256gcm": .algorithmAES256GCM,
    "chacha20poly1305": .algorithmChaCha20Poly1305,
  ]
  static let integrity: [String: NEVPNIKEv2IntegrityAlgorithm] = [
    "sha256": .SHA256,
    "sha384": .SHA384,
    "sha512": .SHA512,
  ]
  static let groups: [Int: NEVPNIKEv2DiffieHellmanGroup] = [
    14: .group14,
    15: .group15,
    16: .group16,
    19: .group19,
    20: .group20,
    21: .group21,
    31: .group31,
  ]

  /// Refuses a key the app does not offer rather than falling back to iOS's weak defaults.
  static func apply(
    _ proposal: Proposal, to parameters: NEVPNIKEv2SecurityAssociationParameters, phase: Int
  ) throws {
    // Only phase 2 may go without a group, which turns PFS off.
    guard let encryption = encryption[proposal.encryption],
      let integrity = integrity[proposal.integrity],
      groups[proposal.dhGroup] != nil || (phase == 2 && proposal.dhGroup == 0),
      (10...1440).contains(proposal.lifetimeMinutes)
    else { throw NEVPNError(.configurationInvalid) }
    parameters.encryptionAlgorithm = encryption
    parameters.integrityAlgorithm = integrity
    // Phase 2 without PFS still needs a valid group; iOS ignores it while PFS is off.
    parameters.diffieHellmanGroup = groups[proposal.dhGroup] ?? .group14
    parameters.lifetimeMinutes = Int32(proposal.lifetimeMinutes)
  }

  static func saved(_ settings: NEVPNProtocolIKEv2) -> [String: Any] {
    [
      "remoteId": settings.remoteIdentifier ?? "",
      "localId": settings.localIdentifier ?? "",
      "username": settings.username ?? "",
      "hasPassword": settings.passwordReference != nil,
      "hasSharedSecret": settings.sharedSecretReference != nil,
      "phase1": read(settings.ikeSecurityAssociationParameters, pfs: true),
      "phase2": read(settings.childSecurityAssociationParameters, pfs: settings.enablePFS),
    ]
  }

  private static func read(_ parameters: NEVPNIKEv2SecurityAssociationParameters, pfs: Bool)
    -> [String: Any]
  {
    [
      "encryption": encryption.first { $0.value == parameters.encryptionAlgorithm }?.key ?? "aes256",
      "integrity": integrity.first { $0.value == parameters.integrityAlgorithm }?.key ?? "sha256",
      "dhGroup": pfs ? groups.first { $0.value == parameters.diffieHellmanGroup }?.key ?? 14 : 0,
      "lifetimeMinutes": Int(parameters.lifetimeMinutes),
    ]
  }
}

/// Tunnel secrets live in the keychain, shared through the App Group with the packet tunnel
/// extension; the VPN configuration holds only persistent references to them.
private enum Secrets {
  private static var service: String { "\(Bundle.main.bundleIdentifier ?? "").tunnel" }
  private static var group: String { "group.\(Bundle.main.bundleIdentifier ?? "")" }

  private static func query(_ account: String) -> [CFString: Any] {
    [
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: service,
      kSecAttrAccount: account,
      kSecAttrAccessGroup: group,
    ]
  }

  static func store(_ value: String, account: String) throws -> Data {
    delete(account: account)
    var item = query(account)
    item[kSecValueData] = Data(value.utf8)
    // On-demand starts the tunnel in the background after a restart, once unlocked.
    item[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    item[kSecReturnPersistentRef] = true
    var reference: CFTypeRef?
    let status = SecItemAdd(item as CFDictionary, &reference)
    guard status == errSecSuccess, let data = reference as? Data else {
      throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
    }
    return data
  }

  /// The reference already saved, when the person left the secret blank to keep it.
  static func kept(_ reference: Data?) throws -> Data {
    guard let reference,
      SecItemCopyMatching([kSecValuePersistentRef: reference] as CFDictionary, nil) == errSecSuccess
    else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(errSecItemNotFound)) }
    return reference
  }

    static func delete(account: String) {
    SecItemDelete(query(account) as CFDictionary)
  }
}
