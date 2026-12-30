# Mesh RPC interoperability

Agents use the typed gRPC methods in `wendy/mesh`. A Lite endpoint can use
the same request and response bodies on a mutually authenticated native mesh
application TLS connection. For that connection, send ASCII `WMR1`, a
big-endian uint16 method, a big-endian uint16 body length and at most 128
bytes of protobuf. Each response is a big-endian uint16 body length and up
to 4096 bytes of protobuf. There is one request per connection. Closing the
connection cancels the RPC. Reject unknown methods and incomplete messages.

| Method | Request | Response |
| --- | --- | --- |
| 1 | ConfirmRoleRequest | ConfirmRoleResponse |
| 2 | CollectorRequest | TopologyFrame |
| 3 | CollectorRequest | stream of TopologyFrame |
| 4 | ReporterRequest | TopologyFrame |
| 5 | ReporterRequest | stream of TopologyFrame |

A zero-length ConfirmRoleResponse is a valid negative answer. A Lite entry
requests the collector's complete directory. A unary result has one COMPLETE
snapshot. Use a watch for larger graphs. Each watch begins with COMPLETE or
BEGIN, zero or more CONTINUE chunks, and END. Discard an interrupted
snapshot if a new BEGIN or COMPLETE arrives during a handoff. Append
the UUID bytes across chunks in order. Keep the prior committed graph
until the replacement is complete. No deltas interleave
the chunks. The direct reporter is implicit in its authenticated connection.

Each external snapshot includes a tenant UUID, endpoint definitions and
public detail records. Each new snapshot resets references. Internal
streams may instead define endpoint references inline as needed. Use one
ordered dictionary per direction and never carry handles across connections.
Apply definitions and metadata before graph edits. Apply removals, then
updates, then additions, allocating the lowest free directed link slot.
Unchanged state sends no frame.

| TopologyFrame edit | Protobuf hex |
| --- | --- |
| Drop slot 1 | `08 01` |
| Drop slot 128 | `08 80 01` |
| Set slot 1 cost to 64 | `10 00` |
| Add a Wi-Fi link from endpoint 1 to 16 at cost 128 | `2a 03 01 10 11` |
