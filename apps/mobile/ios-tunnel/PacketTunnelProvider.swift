import NetworkExtension
import WireGuardKit
import os

/// Runs the WireGuard tunnel the app saved. The configuration is the JSON
/// `lib/tunnel/wg-quick.ts` parsed, kept in the shared keychain and named by the
/// protocol's password reference.
final class PacketTunnelProvider: NEPacketTunnelProvider {
  private let log = Logger(subsystem: "RakazoTunnel", category: "wireguard")

  private lazy var adapter = WireGuardAdapter(with: self) { [log] _, message in
    log.debug("\(message, privacy: .public)")
  }

  override func startTunnel(
    options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void
  ) {
    guard let configuration = savedConfiguration() else {
      log.error("The saved tunnel configuration could not be read")
      completionHandler(NEVPNError(.configurationInvalid))
      return
    }
    adapter.start(tunnelConfiguration: configuration) { [log] error in
      if let error { log.error("WireGuard did not start: \(String(describing: error), privacy: .public)") }
      completionHandler(error)
    }
  }

  override func stopTunnel(
    with reason: NEProviderStopReason, completionHandler: @escaping () -> Void
  ) {
    adapter.stop { _ in completionHandler() }
  }

  private func savedConfiguration() -> TunnelConfiguration? {
    guard let reference = protocolConfiguration.passwordReference else { return nil }
    var result: CFTypeRef?
    let status = SecItemCopyMatching(
      [kSecValuePersistentRef: reference, kSecReturnData: true] as CFDictionary, &result)
    guard status == errSecSuccess, let data = result as? Data,
      let saved = try? JSONDecoder().decode(SavedConfiguration.self, from: data)
    else { return nil }
    return saved.tunnelConfiguration()
  }
}

private struct SavedConfiguration: Decodable {
  struct Peer: Decodable {
    let publicKey: String
    let presharedKey: String?
    let allowedIPs: [String]
    let endpoint: String?
    let persistentKeepalive: UInt16?
  }

  let privateKey: String
  let addresses: [String]
  let dns: [String]
  let dnsSearch: [String]
  let mtu: UInt16?
  let listenPort: UInt16?
  let peers: [Peer]

  /// Nil when any value is invalid, rather than a tunnel that silently drops a route.
  func tunnelConfiguration() -> TunnelConfiguration? {
    guard let key = PrivateKey(base64Key: privateKey),
      let addresses = all(addresses, IPAddressRange.init(from:)),
      let dns = all(dns, DNSServer.init(from:))
    else { return nil }
    var interface = InterfaceConfiguration(privateKey: key)
    interface.addresses = addresses
    interface.dns = dns
    interface.dnsSearch = dnsSearch
    interface.mtu = mtu
    interface.listenPort = listenPort

    var configured: [PeerConfiguration] = []
    for saved in peers {
      guard let publicKey = PublicKey(base64Key: saved.publicKey),
        let allowedIPs = all(saved.allowedIPs, IPAddressRange.init(from:))
      else { return nil }
      var peer = PeerConfiguration(publicKey: publicKey)
      peer.allowedIPs = allowedIPs
      peer.persistentKeepAlive = saved.persistentKeepalive
      if let presharedKey = saved.presharedKey {
        guard let key = PreSharedKey(base64Key: presharedKey) else { return nil }
        peer.preSharedKey = key
      }
      if let endpoint = saved.endpoint {
        guard let parsed = Endpoint(from: endpoint) else { return nil }
        peer.endpoint = parsed
      }
      configured.append(peer)
    }
    // TunnelConfiguration stops the process when two peers share a key.
    guard Set(configured.map(\.publicKey)).count == configured.count else { return nil }
    return TunnelConfiguration(name: nil, interface: interface, peers: configured)
  }

  private func all<T>(_ values: [String], _ parse: (String) -> T?) -> [T]? {
    let parsed = values.compactMap(parse)
    return parsed.count == values.count ? parsed : nil
  }
}
