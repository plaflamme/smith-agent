# age IPC Protocol

`age-plugin-smith-agent` and `smithd` communicate over the Unix domain socket using length-prefixed CBOR frames. Each connection begins with a version handshake (`hello` / `hello-response`), followed by request/response exchanges (`list-slots`, `resolve-identity`, and `unwrap`) that may carry zero or more streamed status or slot frames before a terminal `ok` or `error` frame.

## Schema (`ipc-v1.cddl`)

Canonical CDDL schema from `crates/smith-agent-age-ipc/protocol/ipc-v1.cddl`:

```cddl
{{#include generated/age-ipc-v1.cddl}}
```
