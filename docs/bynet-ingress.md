# ByNet TCP ingress

The ingress lets a LAN client reach selected ByNet data workers that listen on loopback. A connection to a configured LAN address and TCP port opens one upstream connection to `127.0.0.1` at that same port. Before copying bytes in either direction, the relay verifies that the accepted upstream socket belongs to the dedicated worker UID. The data worker handles TLS, device authentication, policy and accounting. It sees a loopback peer address.

## Configuration

Use a dedicated unprivileged service account. Place the operator-created UTF-8 JSON file in a directory with trusted ancestors. Give the service UID ownership and set the file mode to `0600`. The loader accepts a single-link regular file up to 8,192 bytes. It rejects symlinks, duplicate properties, unknown properties and malformed values.

| Property | Accepted value | Default |
| --- | --- | --- |
| `listen_address` | One exact RFC 1918 IPv4 host address assigned to the LAN interface | Required |
| `ports` | Array of 1–20 unique integers from 1024 through 65535 | Required |
| `expected_upstream_uid` | Numeric Linux UID of the dedicated data-worker account, from 1 through 4294967294, distinct from the ingress service UID | Required |
| `max_connections` | Integer from 1 through 4096 across all ports | 512 |
| `max_connections_per_port` | Integer from 1 through `max_connections` | Smaller of 64 and the global limit |
| `connect_timeout_seconds` | Number from 0.1 through 60 | 3 |
| `idle_timeout_seconds` | Number from 0.1 through 86400 | 300 |

List only the data ports allocated to the intended workers. The deployment renderer or operator must check for overlap with admin, statistics and other local services. Use a worker account dedicated to ByNet. All processes running as that UID share the same trust boundary. Apply the deployment's firewall rules independently.

On Linux, the ingress and worker must share the network namespace and use the expected UID mapping. The ingress requires read access to `/proc/self/net/tcp`. After each connection opens, the relay checks its exact reversed address-and-port pair for an established server-side socket with a nonzero inode. Only a matching socket UID allows the transfer to begin. If the worker exits and another UID claims its port, both peers are disconnected before either peer's application bytes can cross the relay.

The ownership check shares the connection timeout and allows up to one second for the accepted socket to appear. A missing, ambiguous or unreadable record, a table larger than 2 MiB, or a UID mismatch closes both sockets. The relay limits concurrent kernel-table reads to two and keeps the table in memory only for the lookup.

## Run

From the checkout, under the service UID, use the config path supplied by the deployment.

```sh
python3 scripts/bynet_ingress.py --config "$INGRESS_CONFIG" check
python3 scripts/bynet_ingress.py --config "$INGRESS_CONFIG"
```

The first command validates the file without opening a socket. The second starts the relay. The explicit `start` command has the same behavior. Readiness means every configured listener opened. An occupied listener fails the whole startup. Each incoming stream is closed if its worker is unavailable or either connection limit has been reached. The limits count concurrent TCP streams, so one device can occupy multiple slots.

A session reads chunks of up to 32 KiB and waits for its destination's write buffer to drain before reading more. A TCP half-close preserves the opposite direction. Progress in either direction keeps the session alive. An idle session releases both sockets and its slot. SIGINT and SIGTERM close all listeners and active connections. Normal operation writes a readiness line and emits no connection or payload logs.

## Verification

Run the disposable loopback tests as an unprivileged user on Linux from the checkout.

```sh
python3 -X dev -m unittest discover -s tests -p test_bynet_ingress.py -v
```

The network fixtures use two loopback addresses on ephemeral ports and exercise Linux socket ownership with the test account. The denial fixture sends data from both peers and checks that neither payload crosses the relay. Production configuration always requires an exact RFC 1918 address. To verify a deployed connection end to end, use a separately authorized authenticated client and data worker.
