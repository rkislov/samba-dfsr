# Experimental FRS-R endpoint and pull client

This directory implements an experimental MS-FRS2 RPC endpoint. The matching
Python pull client is `python/samba/dfsr.py` and currently exposes a one-shot
library API:

```python
from samba.dfsr import DFSRReplicationClient

client = DFSRReplicationClient(
    binding, loadparm, credentials, local_root, domain_sid)
try:
    count = client.sync_once(group_guid, connection_guid, content_set_guid)
finally:
    client.close()
```

`binding` is an RPC binding to the replication partner. The three GUIDs are
the AD replication group, the outbound connection, and the content set.
`discover_replication_targets(samdb)` can now find these GUIDs, the upstream
DC name, and the local subscription path from a Samba AD DC database. The
`sync_discovered_targets(samdb, loadparm, credentials, domain_sid)` helper
uses that topology to run one pull pass on each enabled subscription. A
`binding_factory` can override the default sealed Kerberos RPC binding. The
same one-shot operation is available to administrators through
`samba-tool domain dfsr sync`. Pass `--interval SECONDS` to keep polling in the
foreground; a service manager can supervise that process. In periodic mode,
partner failures are isolated and retried with exponential backoff; configure
the bounds with `--retry-min` and `--retry-max`. There is not yet a native
Samba service. The periodic worker observes the active weekly quarter-hour
schedule from the connection, falling back to the replication-group schedule,
and waits for the next open window before contacting a partner.

The client pulls the version vector, pages update records, downloads each
staged file stream, checks its SHA-1, and applies file data and NT security
descriptors under `local_root`. The current stream reader supports the
uncompressed XPRESS blocks emitted by this endpoint. The server reads each
regular file once to calculate the advertised SHA-1, then streams it from the
same open descriptor in 8 KiB blocks as the client requests data. A change to
the source size or timestamps invalidates the transfer. The receiver writes to
a temporary file in the destination directory and verifies the stream before
renaming it.

When partners independently recreate a file at the same path, Windows can
reject the Samba file's UID with a name-conflict tombstone. The pull client
uses the peer's slow-sync records to identify the surviving file by its parent
UID and name. It verifies the incoming file, saves the local version under
`DfsrPrivate/ConflictAndDeleted/<local-database-guid>-v<version>/<relative-path>`,
and then publishes the winner. A retry uses the same archive path. This
scenario has been tested with Windows Server 2022 and 257 MiB files. RDC,
other FRS2 stream types, and other conflict scenarios need separate validation.
