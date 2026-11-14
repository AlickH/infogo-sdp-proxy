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
is partially improved: a placeholder peer is created when a sessionOffer arrives
before the hello, so both sides discover each other; in the one-way bootstrap one
direction establishes a session (B->A) but the other (A->B) still does not. The
handshake remains WIP in the Swift core.
