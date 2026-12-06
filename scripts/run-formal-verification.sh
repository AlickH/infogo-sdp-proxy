#!/bin/bash
# Unified runner for formal algebraic/bit-vector proofs, exhaustive BFS models, and live counterexample witnesses.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

BUILD_PROP="build/prop-tests"
BUILD_FV="build/formal-verify"
mkdir -p "$BUILD_PROP" "$BUILD_FV"

if [ ! -f "$BUILD_PROP/FlameShared.o" ] || [ ! -f "$BUILD_PROP/FlameShared.swiftmodule" ]; then
  echo "==> Precompiling FlameShared"
  xcrun swiftc -O -wmo -suppress-warnings -parse-as-library -swift-version 6 \
    -module-name FlameShared \
    -emit-module -emit-module-path "$BUILD_PROP/FlameShared.swiftmodule" \
    -emit-object -o "$BUILD_PROP/FlameShared.o" \
    Packages/FlameShared/Sources/FlameShared/*.swift
fi

if [ ! -f "$BUILD_PROP/NativeCryptoC.o" ]; then
  clang -O2 -c ne/Proxy/Core/NativeCryptoC.c -o "$BUILD_PROP/NativeCryptoC.o"
fi

echo "==> Running Formal Algebraic Proofs & Exhaustive BFS Model Checker"
python3 Verification/formal_verifier.py

echo "==> Compiling & running Non-Crashing Counterexample Witnesses against HEAD"
xcrun swiftc -O -suppress-warnings -parse-as-library -swift-version 5 \
  -import-objc-header ne/Proxy/Core/NativeCryptoC.h \
  -I "$BUILD_PROP" \
  Tests/InvariantCounterexamples/CounterexampleWitnesses.swift \
  ne/Merged/Core/EngineProtocol.swift ne/Merged/Core/Diag.swift \
  ne/Merged/Core/LatencyStore.swift ne/Merged/Core/TrafficStatsStore.swift \
  ne/Merged/Rule/RuleEngine.swift ne/Merged/Rule/RuleHitStore.swift \
  ne/Merged/Rule/MMDB.swift ne/Merged/Rule/ProtocolSniffer.swift \
  ne/Merged/Rule/WildcardMatch.swift ne/Merged/Rule/GeoIP.swift \
  ne/Merged/Rule/GeoSite.swift ne/Merged/Rule/UserAgentRules.swift \
  ne/Merged/Net/RequestLog.swift ne/Merged/Net/RejectResponder.swift \
  ne/Merged/Net/DnsMessage.swift \
  ne/HTTP/HTTP1Head.swift ne/HTTP/HTTPBodyDecoder.swift ne/HTTP/HTTPTransaction.swift \
  ne/MITM/MITMConfig.swift ne/MITM/MITMHostList.swift \
  ne/Capture/CaptureConfig.swift ne/Capture/CaptureSession.swift ne/Capture/CaptureReader.swift \
  ne/Capture/TransactionStore.swift ne/Capture/BodyStore.swift \
  ne/Capture/HeaderStore.swift ne/Capture/CaptureFilter.swift \
  ne/Proxy/Tailscale/Native/TSInboundFilter.swift ne/Proxy/Tailscale/Native/TSControlTypes.swift \
  ne/Proxy/SwiftQUIC/QUICVarint.swift ne/Proxy/SwiftQUIC/QUICCongestionControl.swift \
  ne/Proxy/SwiftQUIC/QUICPacket.swift ne/Proxy/SwiftQUIC/QUICHuffman.swift \
  ne/Proxy/OpenVPN/OVPNLZO.swift \
  ne/Proxy/WireGuard/Native/WGReplayWindow.swift ne/Proxy/WireGuard/Native/WGNoise.swift \
  ne/Proxy/WireGuard/Native/WGPacketCodec.swift ne/Proxy/WireGuard/Native/WGCrypto.swift \
  Vendor/SpotierCore/EasyTierWire/ETBLAKE2s.swift \
  "$BUILD_PROP/FlameShared.o" "$BUILD_PROP/NativeCryptoC.o" \
  -framework Foundation -framework Network -framework NetworkExtension -framework SystemConfiguration -framework CryptoKit -lcompression \
  -o "$BUILD_FV/counterexample_witnesses"
"$BUILD_FV/counterexample_witnesses"

echo "==> Compiling & running Isolated Crash & C Helper Counterexample Witnesses"
xcrun swiftc -O -suppress-warnings -parse-as-library -swift-version 5 \
  -I "$BUILD_PROP" \
  Tests/InvariantCounterexamples/CrashWitnesses.swift \
  ne/Merged/Rule/MMDB.swift ne/MITM/MITMConfig.swift \
  ne/MITM/MITMHostList.swift ne/Merged/Rule/WildcardMatch.swift \
  ne/Proxy/SwiftQUIC/QUICCongestionControl.swift \
  "$BUILD_PROP/FlameShared.o" \
  -framework Foundation \
  -o "$BUILD_FV/crash_witnesses"
python3 Tests/InvariantCounterexamples/run_crash_witnesses.py

echo "✅ ALL formal proofs and counterexample witnesses VERIFIED."
