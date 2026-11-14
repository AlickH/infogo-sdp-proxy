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
  listener-side connection, so bootstrap replies come from the listening port
  (and its stop/async-lock path was adjusted for Swift 6).

The in-memory two-engine data path is verified (8/8, repeated). Real UDP bootstrap
still does not complete the session handshake (peers are discovered, but the
session never becomes established). A placeholder-peer/hello-ordering change in
PeerManager was tried and reverted because it destabilized the in-memory data
path; the handshake remains WIP in the Swift core.
