The Swift sources in this directory are vendored from the `SpotierCore` target of
https://github.com/AlickH/Swiftier (branch `network-extension`), MIT-licensed.

Local changes for the SDPNE integration:

- the type `RouteTable` was renamed to `MeshRouteTable` to avoid a collision with
  the SDPNE dispatcher's own `RouteTable`;
- `@unchecked Sendable` was added to the core's mutable classes (MeshEngine,
  PacketTunnelIO, UDPTransport, RelayTransport, RelayFrameStreamDecoder,
  PeerManager, SessionCrypto, HolePunchCoordinator) because SDPNE compiles in
  Swift 6 language mode; the upstream package targets Swift 5.9.
