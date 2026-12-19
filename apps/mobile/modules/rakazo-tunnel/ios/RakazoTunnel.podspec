Pod::Spec.new do |s|
  s.name           = 'RakazoTunnel'
  s.version        = '0.1.0'
  s.summary        = 'Saves and connects the WireGuard or IPsec tunnel to a self-hosted server'
  s.author         = ''
  s.homepage       = 'https://docs.expo.dev/modules/'
  s.platforms      = { :ios => '16.4' }
  s.source         = { git: '' }
  s.static_framework = true

  s.dependency 'ExpoModulesCore'
  s.frameworks = 'NetworkExtension'

  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES' }
  s.source_files = '**/*.swift'
end
