The Swift sources in this directory are vendored from the `SpotierCore` target of
https://github.com/AlickH/Swiftier (branch `network-extension`), MIT-licensed.

Local changes for the SDPNE integration:

- the type `RouteTable` was renamed to `MeshRouteTable` to avoid a collision with
  the SDPNE dispatcher's own `RouteTable`;
- `@unchecked Sendable` was added to the core's mutable classes because SDPNE
  compiles in Swift 6 language mode; the upstream package targets Swift 5.9;
- the protocol was extended for real client connectivity: `peerID` is derived
  from the public key (verifiable identity), session keys are ordered by peerID
  (so handshakes can be relayed without role races), and control messages carry
  punch candidates / punch probes (AEAD with the session key);
- the transport layer was rewritten on POSIX UDP sockets (`UDPSocket`,
  `UDPTransport`) so NAT detection and hole punching can use the listener port
  itself; TCP/TLS and WebSocket links were added (`StreamTransport`,
  `WebSocketTransport`), replacing the unused `RelayTransport`;
- NAT detection (`NATDetector`) implements the official EasyTier classification
  (`NatType`: open-internet / no-pat / full-cone / restricted / port-restricted /
  symmetric / symmetric-easy-inc/dec) and port prediction;
- routing is OSPF-style full-table advertisement with split horizon, cost
  election, route expiry and neighbor-failure cascade (multi-hop relay), and
  `advertised-routes` / subnet proxy / exit-node client paths;
- MagicDNS (`MagicDNSResponder`) gained AAAA, PTR, multiple zones, zone-apex SOA
  and NXDOMAIN handling; `RunningInfoSnapshot` reports NAT/STUN info and the
  direct/relay transport per peer.

Verified locally (no signing, no VPN): `scripts/run-easytier-core-unit.sh`
(27 checks), `scripts/run-easytier-selftest.sh` (8), `scripts/run-easytier-udp-selftest.sh`
(8) and `scripts/run-easytier-client-suite.sh` (21: local multi-process mesh,
local STUN/NAT simulator, dig).

The wire format of this core is its own; it does **not** interoperate with the
official Rust EasyTier nodes (which are LGPL-3.0 and deliberately not linked).
