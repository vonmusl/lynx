# Contract: the configuration and its TOML form

`lynx-core` takes a `Config` built in code, or parsed from TOML text the application hands it
(feature `toml`). The parser opens no file: the identity key is PEM text inside the TOML, and the
other keys and the links are hexadecimal text. Unknown
keys are refused. Everything but the identity, its chain and the whitelist has a recommended default.

```toml
[endpoint]
listen = "[::]:7523"          # default; recommended: a random port of your own
alpn = "lynx"                 # default
versions = [1]                # default, newest first
group = 0xFE31                # default; the hybrid's TLS group number
port-mapping = true           # default; ask the local router to map the port

[endpoint.table]
enabled = true                # default; publish in and look up the Mainline table
bootstrap = []                # default: the table's customary entry nodes; or ["host:port", ...]

[endpoint.limits]
message = 4194304             # bytes; default 4 MiB
connections = 64              # default
streams = 16                  # default
datagrams = 1048576           # bytes held unread; default 1 MiB

[endpoint.windows]
connection = 1048576          # default
stream = 262144               # default

[endpoint.timing]
opening = "10s"               # default
idle = "30s"                  # default; the transport's heartbeat runs every 5 s

[identity]                    # required
key = """
-----BEGIN PRIVATE KEY-----
...
-----END PRIVATE KEY-----
"""
chain = [                     # leaf first; empty when the node's own key is an authority
  "<256 hex digits: the leaf's key, the anchor's key, the anchor's signature of both>",
  "<256 hex digits: the anchor's key, the root's key, the root's signature of both>",
]

[[whitelist]]                 # required, at least one group; order matters
name = 0                      # the group's number, chosen by the application
depth = 2
authority = "<64 hex digits of the authority's Ed25519 public key>"

[blacklist]                   # optional
keys = ["<64 hex digits of an Ed25519 public key>"]
```

The default port 7523 is only a fallback: any port works, and peers are dialed at whatever address
and port they listen on.

A parse or validation error names the key's path (for example `endpoint.limits.message`), the line,
the value and the bound or reason.
