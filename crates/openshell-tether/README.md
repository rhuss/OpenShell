# OpenShell outbound tether

This private crate is shared by the gateway and CLI. It provides the enrollment
records, owner-only control socket, authenticated transport, retry policy, and
bounded HTTP/2 streams. Public gateway RPCs stay on the existing gRPC API.

- The gateway dials explicitly approved laptop addresses. The laptop opens
  client streams over that connection. Both peers verify the saved transport
  identity on reconnect.
- The laptop listener handles opaque inner TLS bytes. The named user profile
  holds the dedicated gateway client certificate and key. The gateway's inner
  TLS acceptor verifies that certificate and applies the user's current
  authorization. The direct gateway listener uses its ordinary trust roots.
- A local program without a credential cannot take the last client slots, because
  the gateway drops the oldest unfinished handshake first. One that reconnects in
  a tight loop can still push out a client during its handshake.
- An authenticated control exchange reconciles publication or withdrawal before
  the transport accepts client streams. Withdrawal is durable. A disconnected
  client stream ends with its connection and is never replayed.
- Transport leaves are pinned by digest and stay valid for the longest
  dedicated credential lifetime plus one day, so a pairing never renews them.
- A withdrawal keeps the transport needed to inform the peer until the peer
  confirms. After that, the gateway keeps it in `withdrawal-delivery.json` for up
  to 24 hours, to repeat a final reply that may be lost. The record exposes the withdrawn credential's expiry, after which
  the owner may drop that obligation, and a new gateway approval replaces it.
  The laptop drops it at that expiry, since the gateway never dials an expired
  pairing. A grant that the gateway never committed, a laptop enrollment that
  the laptop does not know to be committed, and a laptop pairing or enrollment
  whose credential already expired are withdrawn without delivery.

Gateway and laptop control state belongs to the corresponding service owner.
See [gateway configuration](../../docs/how-it-works/gateways/configuration.mdx#gateway-tether-state)
for deployment and troubleshooting.
