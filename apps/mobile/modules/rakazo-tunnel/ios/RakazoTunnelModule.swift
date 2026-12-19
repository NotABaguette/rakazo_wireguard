import ExpoModulesCore
import NetworkExtension
import Security

struct IpsecSettings: Record {
  @Field var server: String = ""
  @Field var remoteId: String = ""
  @Field var localId: String = ""
  @Field var username: String = ""
  @Field var password: String = ""
  @Field var sharedSecret: String = ""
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
      return [
        "kind": manager is NETunnelProviderManager ? "wireguard" : "ipsec",
        "server": manager.protocolConfiguration?.serverAddress ?? "",
        "on": manager.isOnDemandEnabled || status == .connected || status == .connecting
          || status == .reasserting,
        "state": Tunnels.state(status),
      ]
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
      try await Tunnels.removeWireGuard()
      let settings = NEVPNProtocolIKEv2()
      settings.serverAddress = input.server
      settings.remoteIdentifier = input.remoteId.isEmpty ? input.server : input.remoteId
      settings.localIdentifier = input.localId.isEmpty ? nil : input.localId
      if input.username.isEmpty {
        settings.authenticationMethod = .sharedSecret
        settings.sharedSecretReference = try Secrets.store(input.sharedSecret, account: "ipsec-secret")
        Secrets.delete(account: "ipsec-password")
      } else {
        // EAP: the gateway proves itself with a certificate the device trusts.
        settings.authenticationMethod = .none
        settings.useExtendedAuthentication = true
        settings.username = input.username
        settings.passwordReference = try Secrets.store(input.password, account: "ipsec-password")
        Secrets.delete(account: "ipsec-secret")
      }
      // iOS defaults to 3DES and DH group 2, which current gateways refuse.
      for parameters in [settings.ikeSecurityAssociationParameters, settings.childSecurityAssociationParameters] {
        parameters.encryptionAlgorithm = .algorithmAES256
        parameters.integrityAlgorithm = .SHA256
        parameters.diffieHellmanGroup = .group14
      }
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

  static func delete(account: String) {
    SecItemDelete(query(account) as CFDictionary)
  }
}
