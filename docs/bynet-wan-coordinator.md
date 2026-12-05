# WAN protection coordinator (development only)

This offline transaction model uses injected verification, observation, durable
persistence and atomic application callbacks. It initializes the guard closed,
validates freshness and monotonic observation ordering, preserves known home
addresses and sticky history exhaustion, persists history before granting a
lease and replans at application time. A failure latches the coordinator in a
fault state and attempts a verified closure, never relaxing existing tables.

A callback must confirm the complete owned table schema and immutable UID,
interface and rule scope; the disposable laboratory only used a simplified
fixture verification. Application must honor the absolute deadline, not
install a stale relative timeout. Kernel lease expiry is the fallback if the
coordinator stops or closure fails. Durable state, crash-safe restart,
exclusive operator ownership, privilege separation, and boot dependencies
must be supplied by a reviewed production executor. Public reflector rate
limits and transient DNS failures can affect availability; do not hammer
external services to maintain a short lease. The two verified UCG policies
provide separate isolation of the currently inspected topology, but a real
WAN IP change and reboot are untested.

Validation: 14 offline unit tests and an independent mock test passed. A
disposable Pi network namespace exercised actual nft transactions using
synthetic observations and an in-memory history callback: closed initial
state, denial of old and new addresses, lease expiration, closure on
disagreement, and no effect on an unrelated UID. This is not a test of
durable production state or the production executor. No production WAN
guard or runtime cutover was installed.
