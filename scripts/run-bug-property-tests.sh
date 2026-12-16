#!/bin/bash
# Unified runner for all historical bug-fix property tests across Swift, Go, C, and deploy scripts.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

BUILD="build/prop-tests"
mkdir -p "$BUILD"

echo "==> Precompiling FlameShared & NativeCryptoC"
xcrun swiftc -O -wmo -suppress-warnings -parse-as-library -swift-version 6 \
  -module-name FlameShared \
  -emit-module -emit-module-path "$BUILD/FlameShared.swiftmodule" \
  -emit-object -o "$BUILD/FlameShared.o" \
  Packages/FlameShared/Sources/FlameShared/*.swift

clang -O2 -c ne/Proxy/Core/NativeCryptoC.c -o "$BUILD/NativeCryptoC.o"

echo "==> Compiling & running Suite01 (FlameShared)"
xcrun swiftc -O -suppress-warnings -parse-as-library -swift-version 5 \
  -I "$BUILD" \
  Tests/BugPropertyTests/PropertyEngine.swift \
  Tests/BugPropertyTests/Suite01_FlameSharedProps.swift \
  "$BUILD/FlameShared.o" \
  -framework Foundation \
  -o "$BUILD/suite01"
"$BUILD/suite01"

echo "==> Compiling & running Suite02 (NetPacket & DNS)"
xcrun swiftc -O -suppress-warnings -parse-as-library -swift-version 5 \
  -I "$BUILD" \
  Tests/BugPropertyTests/PropertyEngine.swift \
  Tests/BugPropertyTests/Suite02_NetPacketAndDNSProps.swift \
  ne/Merged/Core/EngineProtocol.swift ne/Merged/Core/Diag.swift \
  ne/Merged/Net/SourceRewriter.swift ne/Merged/Net/RejectResponder.swift \
  ne/Merged/Net/DnsMessage.swift ne/Proxy/Core/ProxyStream.swift ne/Merged/Net/DnsDoTConnection.swift \
  ne/Merged/Net/DnsProxy.swift ne/Merged/Net/EndpointResolver.swift \
  ne/Merged/Net/UDPFlow.swift ne/Merged/Net/HostsResolver.swift \
  ne/Merged/Rule/WildcardMatch.swift \
  "$BUILD/FlameShared.o" \
  -framework Foundation -framework Network -framework NetworkExtension -framework SystemConfiguration \
  -o "$BUILD/suite02"
"$BUILD/suite02"

echo "==> Compiling & running Suite03 (Routing, Rules & MMDB)"
xcrun swiftc -O -suppress-warnings -parse-as-library -swift-version 5 \
  -I "$BUILD" \
  Tests/BugPropertyTests/PropertyEngine.swift \
  Tests/BugPropertyTests/Suite03_RoutingAndRulesProps.swift \
  ne/Merged/Core/EngineProtocol.swift ne/Merged/Core/Diag.swift \
  ne/Merged/Core/LatencyStore.swift ne/Merged/Core/TrafficStatsStore.swift \
  ne/Merged/Rule/RuleEngine.swift ne/Merged/Rule/RuleHitStore.swift \
  ne/Merged/Rule/MMDB.swift ne/Merged/Rule/ProtocolSniffer.swift \
  ne/Merged/Rule/WildcardMatch.swift ne/Merged/Rule/GeoIP.swift \
  ne/Merged/Rule/GeoSite.swift ne/Merged/Rule/UserAgentRules.swift \
  ne/Merged/Net/RequestLog.swift ne/Merged/Net/RejectResponder.swift \
  "$BUILD/FlameShared.o" \
  -framework Foundation -framework Network -framework NetworkExtension -framework SystemConfiguration \
  -o "$BUILD/suite03"
"$BUILD/suite03"

echo "==> Compiling & running Suite04 (HTTP, HPACK, MITM & Capture)"
xcrun swiftc -O -suppress-warnings -parse-as-library -swift-version 5 \
  -I "$BUILD" \
  Tests/BugPropertyTests/PropertyEngine.swift \
  Tests/BugPropertyTests/Suite04_HTTPAndMITMProps.swift \
  ne/HTTP/HTTP1Head.swift ne/HTTP/HTTPBodyDecoder.swift ne/HTTP/HTTPTransaction.swift \
  ne/Proxy/HTTP2/HPACK.swift ne/Proxy/SwiftQUIC/QUICHuffman.swift \
  ne/MITM/ClientHello.swift ne/MITM/MITMHostList.swift ne/MITM/MITMConfig.swift \
  ne/Merged/Rule/WildcardMatch.swift \
  ne/Capture/TransactionStore.swift ne/Capture/BodyStore.swift ne/Capture/HeaderStore.swift \
  "$BUILD/FlameShared.o" \
  -framework Foundation -lcompression \
  -o "$BUILD/suite04"
"$BUILD/suite04"

echo "==> Compiling & running Suite05 (WireGuard, Tailscale & ZeroTier Native)"
xcrun swiftc -O -suppress-warnings -parse-as-library -swift-version 5 \
  -import-objc-header ne/Proxy/Core/NativeCryptoC.h \
  -I "$BUILD" \
  Tests/BugPropertyTests/PropertyEngine.swift \
  Tests/BugPropertyTests/Suite05_WireGuardTailscaleZTProps.swift \
  ne/Merged/Core/Diag.swift ne/Proxy/EasyTier/EasyTierWire/ETBLAKE2s.swift \
  ne/Proxy/WireGuard/Native/WGReplayWindow.swift ne/Proxy/WireGuard/Native/WGRoutingTable.swift \
  ne/Proxy/WireGuard/Native/WGCrypto.swift ne/Proxy/WireGuard/Native/WGNoise.swift \
  ne/Proxy/WireGuard/Native/WGPacketCodec.swift \
  ne/Proxy/ZeroTier/Native/ZTPacket.swift ne/Proxy/ZeroTier/Native/ZTIdentity.swift \
  ne/Proxy/ZeroTier/Native/ZTIPLink.swift ne/Proxy/ZeroTier/Native/ZTWorld.swift \
  ne/Proxy/Tailscale/Native/TSInboundFilter.swift ne/Proxy/Tailscale/Native/TSControlTypes.swift \
  ne/Proxy/Tailscale/Native/TSMagicDNS.swift \
  ne/Proxy/Core/Blake3.swift ne/Merged/Net/DnsMessage.swift \
  "$BUILD/FlameShared.o" "$BUILD/NativeCryptoC.o" \
  -framework Foundation -framework CryptoKit -framework Network \
  -o "$BUILD/suite05"
"$BUILD/suite05"

echo "==> Compiling & running Suite06 (SwiftQUIC, SOCKS5, OpenVPN & SDP)"
xcrun swiftc -O -suppress-warnings -parse-as-library -swift-version 5 \
  -I "$BUILD" \
  Tests/BugPropertyTests/PropertyEngine.swift \
  Tests/BugPropertyTests/Suite06_QUICAndProxyCoreProps.swift \
  ne/Merged/Core/Diag.swift \
  ne/Proxy/SwiftQUIC/QUICVarint.swift ne/Proxy/SwiftQUIC/QUICCongestionControl.swift \
  ne/Proxy/SwiftQUIC/QUICPacket.swift ne/Proxy/SwiftQUIC/QUICHuffman.swift \
  ne/Proxy/Core/SOCKS5Address.swift \
  ne/Proxy/OpenVPN/OVPNLZO.swift ne/Proxy/OpenVPN/OpenVPNProtocol.swift \
  ne/Proxy/SDP/RuleStore.swift \
  "$BUILD/FlameShared.o" \
  -framework Foundation -framework CryptoKit -framework Network \
  -o "$BUILD/suite06"
"$BUILD/suite06"

echo "==> Compiling & running Suite07 (Helper Swift, Gateway & DHCP)"
xcrun swiftc -O -suppress-warnings -parse-as-library -swift-version 6 \
  -D HELPER_ATTRIBUTION_STANDALONE_TEST \
  -I "$BUILD" \
  Tests/BugPropertyTests/PropertyEngine.swift \
  Tests/BugPropertyTests/Suite07_HelperGatewayDHCPProps.swift \
  helper/daemon/ProcessAttribution.swift \
  helper/daemon/LocalHTTPServer.swift \
  helper/daemon/GatewayController.swift \
  helper/daemon/DeviceDiscovery.swift \
  helper/daemon/BPFDevice.swift \
  helper/daemon/DHCPServer.swift \
  "$BUILD/FlameShared.o" \
  -framework Foundation -framework SystemConfiguration \
  -o "$BUILD/suite07"
"$BUILD/suite07"

echo "==> Running Go tsbridge property tests (-race)"
( cd tsbridge && go test -race -v -run 'TestProp|TestWitness' ./... )

echo "==> Running C helper & deploy property tests"
python3 Tests/BugPropertyTests/test_helper_and_deploy_props.py

echo "✅ ALL historical-bug property test suites PASSED."
