# arcticwolf

Arctic Wolf is an NFSv3 server written in Rust. It serves NFSv3 (RFC 1813),
MOUNT v3 and its own portmapper (RFC 1833) over TCP, for one or more
exports of a local directory. The exports are listed in
`/etc/arcticwolf/config.toml` (or the file given with `--config`); see
`arcticwolf.example.toml`. What it does not do yet, and what a client sees
there, is in [What is and is not supported](docs/support.md).

- [Mounting from a Linux client](docs/clients.md): mount options, locks,
  and looking at the server with `rpcinfo` and `showmount`.
- [Running in a container](docs/container.md): the capability it needs,
  and the AppArmor profile.
- [What is and is not supported](docs/support.md): each statement with
  how it is known.
