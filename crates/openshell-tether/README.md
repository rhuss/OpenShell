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
- An authenticated control exchange reconciles publication or withdrawal before
  the transport accepts client streams. Withdrawal is durable. A disconnected
  client stream ends with its connection and is never replayed.

Gateway and laptop control state belongs to the corresponding service owner.
See [gateway configuration](../../docs/how-it-works/gateways/configuration.mdx#gateway-tether-state)
for deployment and troubleshooting.
