# Experimental DFS Replication for Samba AD DCs

The MS-FRS2 endpoint serves files from shares explicitly enabled for replication.
The receiver in `source4/dfsr` discovers inbound connections from the local AD
database, applies the configured schedule and persists its update ranges in
SQLite. Both the RPC endpoint and the receiver run in C.

Enable `+frstrans` in `dcerpc endpoint servers`, and set `dfsr:source = yes`
on a source share whose path matches its subscription in AD. The RPC endpoint
requires packet privacy and checks the partner's machine account. The receiver
uses a sealed Kerberos connection. Run a single pull on the destination DC with:

```sh
samba-tool domain dfsr sync -P
```

For a foreground receiver that refreshes subscriptions every 20 seconds, run:

```sh
samba-dfsr-sync -P --interval 20
```

Both entry points accept `--state-file`, `--retry-min` and `--retry-max`. The
default catalog is `dfsr-client-state.sqlite3` under the private directory.
The library interface in `python/samba/dfsr.py` remains available for clients
that supply their own binding and content-set identifiers.

The receiver decodes literal and XPRESS Huffman blocks and verifies the staged
stream before publication. The server reads each
regular file once to calculate the advertised SHA-1, then streams it from the
same open descriptor in 8 KiB blocks as the client requests data. A change to
the source size or timestamps invalidates the transfer. The receiver stages incoming file data under DfsrPrivate on the destination volume and verifies the stream before publication.

When partners independently recreate a file at the same path, Windows can
reject the Samba file's UID with a name-conflict tombstone. The pull client
uses the peer's slow-sync records to identify the surviving file by its parent
UID and name. It verifies the incoming file, saves the local version under
`DfsrPrivate/ConflictAndDeleted/<local-database-guid>-v<version>/<relative-path>`,
and then publishes the winner. A retry uses the same archive path. This
scenario has been tested with Windows Server 2022 and 257 MiB files. RDC,
other FRS2 stream types, and other conflict scenarios need separate validation.
