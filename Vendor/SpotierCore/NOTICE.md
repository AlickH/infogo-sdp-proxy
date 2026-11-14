The Swift sources in this directory are vendored from the `SpotierCore` target of
https://github.com/AlickH/Swiftier (branch `network-extension`), MIT-licensed.

Local changes for the SDPNE integration:

- the type `RouteTable` was renamed to `MeshRouteTable` to avoid a collision with
  the SDPNE dispatcher's own `RouteTable`;
- `@unchecked Sendable` was added to the core's mutable classes (MeshEngine,
  PacketTunnelIO, UDPTransport, RelayTransport, RelayFrameStreamDecoder,
  PeerManager, SessionCrypto, HolePunchCoordinator) because SDPNE compiles in
  Swift 6 language mode; the upstream package targets Swift 5.9;
- UDPTransport keeps one NWConnection per remote endpoint and replies from the
  listener-side connection, so bootstrap replies come from the listening port;
- PeerManager creates a placeholder peer when a sessionOffer arrives before the
  hello, and does not overwrite an in-progress session when a late hello arrives.

These are WIP fixes for real UDP bootstrap; the in-memory two-engine data path
is verified, but the real UDP handshake still does not complete (session test
times out) and needs further work in the Swift core.
