# Unix SMB/CIFS implementation.
# Experimental MS-FRS2 replication client.
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.

"""Client helpers for pulling an MS-FRS2 replicated folder."""

import datetime
import errno
import hashlib
import os
import shutil
import sqlite3
import stat
import struct
import tempfile
import time
import uuid
from contextlib import contextmanager

import ldb
import tdb
from samba import compression, WERRORError
from samba.auth_util import system_session_unix
from samba.dcerpc import drsblobs, frstrans, misc, security
from samba.ndr import ndr_pack, ndr_unpack
from samba.ntacls import setntacl


_FILE_ATTRIBUTE_READONLY = 0x00000001
_FILE_ATTRIBUTE_DIRECTORY = 0x00000010
_MAX_BLOCK = 8192
_MAX_SECURITY_DESCRIPTOR = 256 * 1024
_TRANSFER_CHUNK = 256 * 1024
_DFSR_ENDPOINT_GUID = "5bc1ed07-f5f5-485f-9dfd-6fd0acf9a23c"
_ZERO_GUID = "00000000-0000-0000-0000-000000000000"


class DFSRProtocolError(Exception):
    """The peer returned an unsupported or malformed DFS-R stream."""


def _guid_key(value):
    return str(value).strip("{}").lower()


def _text(value):
    if isinstance(value, bytes):
        return value.decode("utf-8")
    return str(value)


def _search_one(samdb, base, scope, expression, attrs):
    result = samdb.search(base=base, scope=scope, expression=expression,
                          attrs=attrs)
    return result


def _guid_from_object(obj):
    return str(ndr_unpack(misc.GUID, obj["objectGUID"][0]))


def _frs2_schedule_quarters(raw_schedule):
    if raw_schedule is None:
        return None
    if len(raw_schedule) != 336:
        raise DFSRProtocolError("msDFSR-Schedule must be exactly 336 bytes")
    quarters = []
    for hour in range(168):
        value = int.from_bytes(raw_schedule[hour * 2:hour * 2 + 2], "little")
        quarters.extend((value >> (4 * quarter)) & 0x0F
                        for quarter in range(4))
    return tuple(quarters)


def _ntds_schedule_quarters(raw_schedule):
    if raw_schedule is None:
        return None
    schedule = ndr_unpack(drsblobs.schedule, raw_schedule)
    if not schedule.dataArray or schedule.dataArray[0] is None:
        return None
    slots = schedule.dataArray[0].slots
    if len(slots) != 168:
        raise DFSRProtocolError("nTDSConnection schedule must have 168 slots")
    return tuple((int(slot) >> shift) & 1
                 for slot in slots for shift in (3, 2, 1, 0))


def schedule_delay(target, now=None):
    """Return seconds until this target's next open 15-minute window.

    Return zero when replication is allowed now, or None when the configured
    schedule has no open quarter-hour in the week. ``now`` is epoch seconds
    and exists to make the schedule calculation reusable by callers.
    """
    quarters = target.get("schedule_quarters")
    if quarters is None:
        return 0
    if len(quarters) != 672:
        raise DFSRProtocolError("replication schedule must contain 672 quarters")
    if not any(quarters):
        return None

    now = time.time() if now is None else now
    start = int(now // 900) * 900
    for quarter in range(673):
        candidate = start + quarter * 900
        instant = datetime.datetime.fromtimestamp(
            candidate, datetime.timezone.utc)
        if target.get("schedule_local_time", False):
            instant = instant.astimezone()
        sunday_index = (instant.weekday() + 1) % 7
        index = sunday_index * 96 + instant.hour * 4 + instant.minute // 15
        if quarters[index] != 0:
            return max(0, candidate - now)
    return None


def _local_dc_account(samdb):
    ntds_dn = ldb.Dn(samdb, samdb.get_dsServiceName())
    server_dn = ntds_dn.parent()
    server = _search_one(samdb, server_dn, ldb.SCOPE_BASE,
                         "(objectClass=server)", ["serverReference"])
    if len(server) != 1 or "serverReference" not in server[0]:
        raise DFSRProtocolError("could not find this DC's computer account")
    return _text(server[0]["serverReference"][0]), str(ntds_dn)


def discover_replication_targets(samdb, local_account_dn=None,
                                 local_ntds_dn=None):
    """Find enabled DFS-R subscriptions and upstream partners in AD.

    This currently supports Samba AD DCs, where the local machine account and
    NTDS Settings DN are available in the local SAM database. The returned
    dictionaries contain the GUIDs and local path needed by
    :class:`DFSRReplicationClient`, plus the upstream partner DNS name.
    """
    if local_account_dn is None or local_ntds_dn is None:
        discovered_account, discovered_ntds = _local_dc_account(samdb)
        if local_account_dn is None:
            local_account_dn = discovered_account
        if local_ntds_dn is None:
            local_ntds_dn = discovered_ntds

    base_dn = str(samdb.get_default_basedn())
    global_settings = "CN=DFSR-GlobalSettings,CN=System,%s" % base_dn
    local_settings = "CN=DFSR-LocalSettings,%s" % local_account_dn
    account_filter = ldb.binary_encode(local_account_dn)
    local_members = {}
    targets = []

    groups = _search_one(
        samdb, global_settings, ldb.SCOPE_ONELEVEL,
        "(objectClass=msDFSR-ReplicationGroup)",
        ["objectGUID", "msDFSR-ReplicationGroupType", "msDFSR-Schedule",
         "msDFSR-Options"])

    for group in groups:
        group_dn = str(group.dn)
        group_guid = _guid_from_object(group)
        group_guid_filter = ldb.binary_encode(group["objectGUID"][0])
        group_type = int(group.get("msDFSR-ReplicationGroupType", [b"0"])[0])
        group_schedule = _frs2_schedule_quarters(
            group.get("msDFSR-Schedule", [None])[0])
        group_schedule_local = bool(
            int(group.get("msDFSR-Options", [b"0"])[0]) & 1)
        topology = _search_one(
            samdb, group_dn, ldb.SCOPE_ONELEVEL,
            "(objectClass=msDFSR-Topology)", [])
        if len(topology) != 1:
            continue
        topology_dn = str(topology[0].dn)
        member_filter = (
            "(&(objectClass=msDFSR-Member)"
            "(msDFSR-ComputerReference=%s))" % account_filter)
        members = _search_one(samdb, topology_dn, ldb.SCOPE_ONELEVEL,
                              member_filter, [])
        if len(members) != 1:
            continue
        local_member_dn = str(members[0].dn)

        contents = _search_one(
            samdb, group_dn, ldb.SCOPE_ONELEVEL,
            "(objectClass=msDFSR-Content)", [])
        if len(contents) != 1:
            continue
        content_sets = _search_one(
            samdb, str(contents[0].dn), ldb.SCOPE_ONELEVEL,
            "(objectClass=msDFSR-ContentSet)", ["objectGUID"])

        subscribers = _search_one(
            samdb, local_settings, ldb.SCOPE_ONELEVEL,
            "(&(objectClass=msDFSR-Subscriber)"
            "(msDFSR-ReplicationGroupGuid=%s)"
            "(msDFSR-MemberReference=%s))" %
            (group_guid_filter, ldb.binary_encode(local_member_dn)), [])
        if len(subscribers) != 1:
            continue
        subscription_filter_prefix = (
            "(&(objectClass=msDFSR-Subscription)"
            "(msDFSR-ReplicationGroupGuid=%s)" % group_guid_filter)
        subscriptions = _search_one(
            samdb, str(subscribers[0].dn), ldb.SCOPE_ONELEVEL,
            subscription_filter_prefix + ")",
            ["msDFSR-Enabled", "msDFSR-RootPath", "msDFSR-ContentSetGuid"])
        enabled_subscriptions = [
            item for item in subscriptions
            if item.get("msDFSR-Enabled", [b"FALSE"])[0].upper() == b"TRUE"]
        if not enabled_subscriptions:
            continue

        if group_type == 1:
            # SYSVOL uses the local DC's NTDS connection objects as its
            # replication topology, rather than msDFSR-Connection objects.
            links = _search_one(
                samdb, local_ntds_dn, ldb.SCOPE_ONELEVEL,
                "(objectClass=nTDSConnection)",
                ["objectGUID", "fromServer", "enabledConnection", "schedule"])
            for link in links:
                if link.get("enabledConnection", [b"TRUE"])[0].upper() == b"FALSE":
                    continue
                if "fromServer" not in link:
                    continue
                upstream_ntds_dn = _text(link["fromServer"][0])
                upstream_ntds = _search_one(
                    samdb, upstream_ntds_dn, ldb.SCOPE_BASE,
                    "(objectClass=nTDSDSA)", [])
                if len(upstream_ntds) != 1:
                    continue
                upstream_server_dn = ldb.Dn(samdb, upstream_ntds_dn).parent()
                upstream_server = _search_one(
                    samdb, upstream_server_dn, ldb.SCOPE_BASE,
                    "(objectClass=server)", ["serverReference"])
                if len(upstream_server) != 1 or "serverReference" not in upstream_server[0]:
                    continue
                upstream_account_dn = _text(upstream_server[0]["serverReference"][0])
                upstream_account = _search_one(
                    samdb, upstream_account_dn, ldb.SCOPE_BASE,
                    "(objectClass=computer)", ["dNSHostName", "objectSid"])
                if len(upstream_account) != 1 or "dNSHostName" not in upstream_account[0]:
                    continue
                for content_set in content_sets:
                    for subscription in enabled_subscriptions:
                        if (subscription.get("msDFSR-ContentSetGuid", [b""])[0] !=
                                content_set["objectGUID"][0]):
                            continue
                        local_root = _text(subscription["msDFSR-RootPath"][0])
                        ntds_schedule = _ntds_schedule_quarters(
                            link.get("schedule", [None])[0])
                        if ntds_schedule is None:
                            ntds_schedule = group_schedule
                        targets.append({
                            "server": _text(upstream_account[0]["dNSHostName"][0]),
                            "peer_sid": str(ndr_unpack(security.dom_sid, upstream_account[0]["objectSid"][0])),
                            "group_guid": group_guid,
                            "connection_guid": _guid_from_object(link),
                            "content_set_guid": _guid_from_object(content_set),
                            "local_root": local_root,
                            "sysvol": True,
                            "schedule_quarters": ntds_schedule,
                            "schedule_local_time": group_schedule_local,
                        })
            continue

        connections = _search_one(
            samdb, local_member_dn, ldb.SCOPE_ONELEVEL,
            "(&(objectClass=msDFSR-Connection)(msDFSR-Enabled=TRUE)"
            "(fromServer=*))",
            ["objectGUID", "fromServer", "msDFSR-Schedule", "msDFSR-Options"])
        for link in connections:
            upstream_member_dn = _text(link["fromServer"][0])
            if ldb.Dn(samdb, upstream_member_dn).parent() != topology[0].dn:
                continue
            upstream_member = _search_one(
                samdb, upstream_member_dn, ldb.SCOPE_BASE,
                "(objectClass=msDFSR-Member)", ["msDFSR-ComputerReference"])
            if len(upstream_member) != 1 or "msDFSR-ComputerReference" not in upstream_member[0]:
                continue
            upstream_account_dn = _text(upstream_member[0]["msDFSR-ComputerReference"][0])
            upstream_account = _search_one(
                samdb, upstream_account_dn, ldb.SCOPE_BASE,
                "(objectClass=computer)", ["dNSHostName", "objectSid"])
            if len(upstream_account) != 1 or "dNSHostName" not in upstream_account[0]:
                continue
            for content_set in content_sets:
                matching = [
                    item for item in enabled_subscriptions
                    if item.get("msDFSR-ContentSetGuid", [b""])[0] == content_set["objectGUID"][0]]
                for subscription in matching:
                    if "msDFSR-RootPath" not in subscription:
                        continue
                    connection_schedule_raw = link.get(
                        "msDFSR-Schedule", [None])[0]
                    if connection_schedule_raw is None:
                        schedule_quarters = group_schedule
                        schedule_local_time = group_schedule_local
                    else:
                        schedule_quarters = _frs2_schedule_quarters(
                            connection_schedule_raw)
                        schedule_local_time = bool(
                            int(link.get("msDFSR-Options", [b"0"])[0]) & 1)
                    targets.append({
                        "server": _text(upstream_account[0]["dNSHostName"][0]),
                        "peer_sid": str(ndr_unpack(security.dom_sid, upstream_account[0]["objectSid"][0])),
                        "group_guid": group_guid,
                        "connection_guid": _guid_from_object(link),
                        "content_set_guid": _guid_from_object(content_set),
                        "local_root": _text(subscription["msDFSR-RootPath"][0]),
                        "sysvol": False,
                        "schedule_quarters": schedule_quarters,
                        "schedule_local_time": schedule_local_time,
                    })
    return targets


def sync_discovered_targets(samdb, lp_ctx, credentials, domain_sid,
                            binding_factory=None, state_path=None):
    """Run one pull pass for each enabled subscription found in local AD.

    ``binding_factory`` may be supplied to choose transport/authentication;
    by default the client uses sealed Kerberos over TCP to the partner FQDN.
    Each local subscription root must already exist and be accessible.
    """
    results = []
    for target in discover_replication_targets(samdb):
        applied = sync_replication_target(
            target, lp_ctx, credentials, domain_sid,
            binding_factory=binding_factory, state_path=state_path)
        results.append({"target": target, "updates_applied": applied})
    return results


def sync_replication_target(target, lp_ctx, credentials, domain_sid,
                            binding_factory=None, state_path=None):
    """Pull updates from one already-discovered DFS-R partner."""
    if binding_factory is None:
        binding = "%s@ncacn_ip_tcp:%s[seal,krb5]" % (
            _DFSR_ENDPOINT_GUID, target["server"])
    else:
        binding = binding_factory(target)
    client = DFSRReplicationClient(
        binding, lp_ctx, credentials, target["local_root"], domain_sid,
        state_path=state_path)
    try:
        return client.sync_once(
            target["group_guid"], target["connection_guid"],
            target["content_set_guid"], peer_sid=target.get("peer_sid"))
    finally:
        client.close()


class _ChunkReader:
    """Read bounded byte ranges across RPC replies or XPRESS blocks."""

    def __init__(self, chunks):
        self.chunks = iter(chunks)
        self.pending = memoryview(b"")

    def read(self, size):
        result = bytearray()
        while len(result) < size:
            if not self.pending:
                chunk = next(self.chunks, None)
                if chunk is None:
                    break
                self.pending = memoryview(chunk)
            take = min(size - len(result), len(self.pending))
            result.extend(self.pending[:take])
            self.pending = self.pending[take:]
        return bytes(result)

    def exact(self, size):
        data = self.read(size)
        if len(data) != size:
            raise DFSRProtocolError("truncated staged stream")
        return data


def _xpress_blocks(chunks):
    wire = _ChunkReader(chunks)
    if wire.exact(4) != b"FRSX":
        raise DFSRProtocolError("staged file does not start with FRSX")
    while True:
        header = wire.read(12)
        if not header:
            return
        if len(header) != 12:
            raise DFSRProtocolError("truncated XPRESS block header")
        signature, compressed_size, plain_size = struct.unpack("<4sII", header)
        if signature != b"XBLO" or not 0 < compressed_size <= plain_size <= _MAX_BLOCK:
            raise DFSRProtocolError("invalid XPRESS block header")
        block = wire.exact(compressed_size)
        if compressed_size != plain_size:
            block = compression.huffman_decompress(block, plain_size)
        if len(block) != plain_size:
            raise DFSRProtocolError("XPRESS block length mismatch")
        yield block


def _read_staged_stream(chunks, expected_hash, output):
    stream = _ChunkReader(_xpress_blocks(chunks))
    metadata = security_data = None
    while True:
        kind, size, flags = struct.unpack("<III", stream.exact(12))
        if (kind, size, flags) == (4, 0, 0):
            break
        if kind == 1 and flags == 1 and size == 72 and metadata is None:
            metadata = stream.exact(size)
        elif (kind == 6 and flags == 1 and 0 < size <= _MAX_SECURITY_DESCRIPTOR
              and security_data is None):
            security_data = stream.exact(size)
        else:
            raise DFSRProtocolError("invalid or unsupported marshaling stream")

    if metadata is None or security_data is None:
        raise DFSRProtocolError("staged file is missing metadata or security data")
    if struct.unpack_from("<I", metadata)[0] != 3:
        raise DFSRProtocolError("unsupported file metadata version")
    attributes = struct.unpack_from("<I", metadata, 40)[0]
    size = struct.unpack_from("<Q", metadata, 56)[0]
    is_directory = bool(attributes & _FILE_ATTRIBUTE_DIRECTORY)
    if is_directory != (output is None):
        raise DFSRProtocolError("staged object type does not match the update")

    descriptor = ndr_unpack(security.descriptor, security_data)
    digest = hashlib.sha1(security_data)
    if is_directory:
        if size not in (0, 4096):
            raise DFSRProtocolError("directory has an unexpected file size")
    else:
        header = stream.exact(20)
        stream_id, _, data_size, name_size = struct.unpack("<IIQI", header)
        if stream_id != 1 or data_size != size or name_size != 0:
            raise DFSRProtocolError("invalid MS-BKUP data stream")
        digest.update(header)
        remaining = size
        while remaining:
            chunk = stream.exact(min(_TRANSFER_CHUNK, remaining))
            output.write(chunk)
            digest.update(chunk)
            remaining -= len(chunk)
    if stream.read(1):
        raise DFSRProtocolError("unexpected data after the staged object")
    if any(expected_hash) and digest.digest() != bytes(expected_hash):
        raise DFSRProtocolError("staged file SHA-1 does not match the update")
    return {
        "attributes": attributes,
        "access_time": struct.unpack_from("<Q", metadata, 16)[0],
        "write_time": struct.unpack_from("<Q", metadata, 24)[0],
        "descriptor": descriptor,
    }


class DFSRReplicationClient:
    """Pull and apply one replicated folder from an MS-FRS2 server.

    The caller supplies the AD replication group, outbound connection and
    content-set GUIDs. :func:`discover_replication_targets` can resolve these
    from a local Samba AD DC database, but no background scheduler exists yet.
    """

    def __init__(self, binding, lp_ctx, credentials, local_root, domain_sid,
                 state_path=None):
        self.binding = binding
        self.lp_ctx = lp_ctx
        self.credentials = credentials
        self.local_root = os.path.abspath(local_root)
        self.domain_sid = domain_sid
        self.session_info = system_session_unix()

        root_st = os.lstat(self.local_root)
        if not stat.S_ISDIR(root_st.st_mode):
            raise ValueError("local DFS-R root must be a real directory")
        if state_path is None:
            private_dir = lp_ctx.get("private dir")
            state_path = os.path.join(private_dir, "dfsr-client-state.sqlite3")
        os.makedirs(os.path.dirname(os.path.abspath(state_path)), exist_ok=True)
        self.db = sqlite3.connect(state_path)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("""CREATE TABLE IF NOT EXISTS entries (
                uid_db_guid TEXT NOT NULL,
                uid_version INTEGER NOT NULL,
                path TEXT NOT NULL,
                present INTEGER NOT NULL,
                local_file_id TEXT,
                content_set TEXT,
                local_mtime_ns INTEGER,
                local_cookie BLOB,
                PRIMARY KEY (uid_db_guid, uid_version))""")
            columns = {row[1] for row in self.db.execute("PRAGMA table_info(entries)")}
            if "local_cookie" not in columns:
                self.db.execute("ALTER TABLE entries ADD COLUMN local_cookie BLOB")
            if "local_mtime_ns" not in columns:
                self.db.execute("ALTER TABLE entries ADD COLUMN local_mtime_ns INTEGER")
            if "local_file_id" not in columns:
                self.db.execute("ALTER TABLE entries ADD COLUMN local_file_id TEXT")
            if "content_set" not in columns:
                self.db.execute("ALTER TABLE entries ADD COLUMN content_set TEXT")
                roots = self.db.execute(
                    "SELECT uid_db_guid FROM entries WHERE path='' AND uid_version=1").fetchall()
                if len(roots) == 1:
                    self.db.execute("UPDATE entries SET content_set=?", roots[0])
        self.db.execute("""CREATE TABLE IF NOT EXISTS vectors (
            db_guid TEXT PRIMARY KEY,
            high_version INTEGER NOT NULL)""")
        self.db.execute("""CREATE TABLE IF NOT EXISTS received_ranges (
            db_guid TEXT NOT NULL, low INTEGER NOT NULL, high INTEGER NOT NULL,
            PRIMARY KEY (db_guid, low))""")
        self.db.execute("""CREATE TABLE IF NOT EXISTS conflict_scans (
            connection TEXT NOT NULL, folder TEXT NOT NULL, revision TEXT NOT NULL,
            PRIMARY KEY (connection, folder))""")
        self.db.execute("""CREATE TABLE IF NOT EXISTS vacated_directories (
            folder TEXT NOT NULL, parent_guid TEXT NOT NULL, parent_version INTEGER NOT NULL,
            name TEXT NOT NULL, PRIMARY KEY (folder, parent_guid, parent_version, name))""")
        self.db.commit()
        self.conn = frstrans.frstrans(
            binding, lp_ctx=lp_ctx, credentials=credentials)

    def close(self):
        self.db.close()

    def sync_once(self, group_guid, connection_guid, content_set_guid, peer_sid=None):
        """Fetch all missing server updates and install them locally."""
        # AD discovery exposes printable GUIDs. The RPC bindings require
        # misc.GUID instances for these three arguments.
        group_guid, connection_guid, content_set_guid = (
            misc.GUID(value) if isinstance(value, str) else value
            for value in (group_guid, connection_guid, content_set_guid))
        self.conn.EstablishConnection(
            group_guid,
            connection_guid,
            frstrans.FRSTRANS_PROTOCOL_VERSION_W2K12R2,
            0)
        self.conn.EstablishSession(connection_guid, content_set_guid)

        vectors = self._version_vector(
            connection_guid, content_set_guid, frstrans.FRSTRANS_VERSION_REQUEST_NORMAL_SYNC)
        journal = self._outbound_journal(group_guid, content_set_guid)
        if journal is not None:
            self._bind_legacy_directories(group_guid, content_set_guid, journal)
        if journal is not None and peer_sid is not None and vectors:
            feedback = frstrans.JournalVector()
            feedback.count, feedback.ranges = len(vectors), vectors
            key = ("peer-vector/" + peer_sid).encode("ascii") + b"\0"
            db = tdb.Tdb(self._journal_path(group_guid, content_set_guid), 0, tdb.DEFAULT, os.O_RDWR)
            try:
                blob = ndr_pack(feedback)
                if db.get(key) != blob:
                    db[key] = blob
            finally:
                db.close()
        local_entries = {} if journal is None else {
            self._journal_uid(journal.database_id, e): e for e in journal.records if e.path}
        if local_entries:
            self._refresh_imported_paths(content_set_guid, journal, local_entries)
        moved = set()
        applied = self._resolve_conflicts(group_guid, connection_guid, content_set_guid, vectors, journal, moved)
        self._scope_legacy_entries(connection_guid, content_set_guid, vectors)
        for vector in self._missing_ranges(vectors):
            db_guid = _guid_key(vector.db_guid)
            low = vector.low
            for updates, high in self._update_pages(connection_guid, content_set_guid, vector, low):
                for update in updates:
                    if (str(update.uid_db_guid), update.uid_version,
                            str(update.gsvn_db_guid), update.gsvn_version) in moved:
                        continue
                    # Slow sync owns same-path updates for our outbound UIDs.
                    # An incremental page may arrive before the peer has met
                    # the competing local version, or repeat a decision just installed.
                    entry = local_entries.get((_guid_key(update.uid_db_guid), update.uid_version))
                    if (entry is not None and not entry.attributes & _FILE_ATTRIBUTE_DIRECTORY and not update.name_conflict and
                            self._same_location(journal, entry, update)):
                        if entry.origin is None or entry.installed is None:
                            continue
                        if (entry.present == update.present and
                                (entry.installed.db_guid, entry.installed.version) ==
                                (update.gsvn_db_guid, update.gsvn_version)):
                            continue
                    self._apply_update(update, connection_guid, self._journal_path(group_guid, content_set_guid),
                                       entry, journal)
                    applied += 1
                self._record_received_range(db_guid, low, high)
                low = high
        return applied

    def _record_received_range(self, guid, low, high):
        # Commit a successfully applied page. Keep the contiguous prefix in
        # the existing table and retain only islands above it in the new one.
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            prefix = self.db.execute("SELECT high_version FROM vectors WHERE db_guid=?", (guid,)).fetchone()
            if prefix and low <= prefix[0]:
                low, high = 0, max(high, prefix[0])
            overlaps = self.db.execute(
                "SELECT min(low),max(high) FROM received_ranges WHERE db_guid=? AND low<=? AND high>=?",
                (guid, high, low)).fetchone()
            if overlaps[0] is not None:
                self.db.execute("DELETE FROM received_ranges WHERE db_guid=? AND low<=? AND high>=?",
                                (guid, high, low))
                low, high = min(low, overlaps[0]), max(high, overlaps[1])
            if low == 0:
                self.db.execute("INSERT OR REPLACE INTO vectors VALUES(?,?)", (guid, high))
            else:
                self.db.execute("INSERT INTO received_ranges VALUES(?,?,?)", (guid, low, high))

    def _missing_ranges(self, vectors):
        # A later advertisement can fill a hole below an already applied page.
        for v in vectors:
            guid = _guid_key(v.db_guid)
            old = self.db.execute("SELECT high_version FROM vectors WHERE db_guid=?", (guid,)).fetchone()
            low = max(v.low, old[0]) if old else v.low
            done = self.db.execute("SELECT low,high FROM received_ranges WHERE db_guid=? "
                                   "AND high>? AND low<? ORDER BY low", (guid, low, v.high)).fetchall()
            for start, end in done + [(v.high, v.high)]:
                if low < start:
                    gap = frstrans.VersionVector()
                    gap.db_guid, gap.low, gap.high = v.db_guid, low, start
                    yield gap
                low = max(low, end)

    def _version_vector(self, connection, folder, mode):
        sequence = self._next_sequence()
        self.conn.RequestVersionVector(
            sequence, connection, folder, mode, frstrans.FRSTRANS_VERSION_CHANGE_ALL, 0)
        response = self.conn.AsyncPoll(connection)
        if response.sequence_number != sequence or response.status[0] != 0:
            raise DFSRProtocolError("peer returned an invalid version vector")
        return response.response.version_vector

    def _live_records(self, connection, folder):
        """Read the peer's live UID/GVSN index (MS-FRS2 RequestRecords)."""
        self._version_vector(connection, folder, frstrans.FRSTRANS_VERSION_REQUEST_SLOW_SYNC)
        cursor = (_ZERO_GUID, 0)
        records = {}
        while True:
            _, count, size, blob, status = self.conn.RequestRecords(
                connection, folder, misc.GUID(cursor[0]), cursor[1], 1024)
            plain_size = 48 * count
            data = bytes(blob or b"")
            if count > 1024 or len(data) != size or size > plain_size:
                raise DFSRProtocolError("invalid slow-sync record page")
            if size < plain_size:
                data = compression.huffman_decompress(data, plain_size)
            if len(data) != plain_size:
                raise DFSRProtocolError("invalid slow-sync record length")
            for db, low, high, origin, vlo, vhi in struct.iter_unpack(">16sII16sII", data):
                # GUIDs are in display order. Each VSN is two big-endian
                # DWORDs, least significant DWORD first.
                uid = (str(uuid.UUID(bytes=db)), low | (high << 32))
                if uid in records or uid == (_ZERO_GUID, 0):
                    raise DFSRProtocolError("non-advancing slow-sync record cursor")
                records[uid] = (str(uuid.UUID(bytes=origin)), vlo | (vhi << 32))
                cursor = uid
            if status == frstrans.FRSTRANS_RECORDS_STATUS_DONE:
                return records
            if not count or status != frstrans.FRSTRANS_RECORDS_STATUS_MORE:
                raise DFSRProtocolError("invalid slow-sync record status")

    def _peer_record(self, connection, folder, uid, version):
        request = frstrans.Update()
        request.content_set_guid = folder
        request.uid_db_guid, request.uid_version = misc.GUID(uid[0]), uid[1]
        request.gsvn_db_guid, request.gsvn_version = misc.GUID(version[0]), version[1]
        request.name = ""
        request.present = True
        current, _, handle, _, _, _ = self.conn.InitializeFileTransferAsync(
            connection, request, False, frstrans.FRSTRANS_STAGING_POLICY_SERVER_DEFAULTY, 0)
        if handle.handle_type or _guid_key(handle.uuid) != _ZERO_GUID:
            self.conn.RdcClose(handle)
        if (current.content_set_guid != folder or
                (_guid_key(current.uid_db_guid), current.uid_version) != uid):
            raise DFSRProtocolError("peer returned metadata for a different object")
        return current

    def _journal_path(self, group, folder):
        return os.path.join(self.lp_ctx.get("private dir"), f"dfsr-{group}-{folder}.tdb")

    def _outbound_journal(self, group, folder):
        if self.lp_ctx is None:
            return None
        filename = self._journal_path(group, folder)
        if not os.path.exists(filename):
            return None
        db = tdb.Tdb(filename, 0, tdb.DEFAULT, os.O_RDONLY)
        try:
            data = db.get(b"snapshot\0")
            if data is None:
                return None
            journal = ndr_unpack(frstrans.Journal, data)
            if journal.root != self.local_root:
                # One-way pulls can use an independent destination on the server itself.
                return None
            for entry in journal.records:
                origin = db.get(b"U" + struct.pack("<Q", entry.uid))
                if origin is not None:
                    entry.origin = ndr_unpack(frstrans.ReplicaId, origin)
                raw = db.get(b"W" + struct.pack("<QQ", entry.uid, entry.inode if entry.present else 0))
                if raw is not None:
                    v = ndr_unpack(frstrans.InstalledVersion, raw)
                    if (v.local_version, v.inode, v.size, v.mtime) == (
                            entry.version, entry.inode, entry.size, entry.mtime):
                        entry.installed = v
        finally:
            db.close()
        st = os.lstat(self.local_root)
        if (journal.root, journal.root_device, journal.root_inode) != (
                self.local_root, st.st_dev, st.st_ino):
            raise DFSRProtocolError("outbound journal belongs to a different root")
        return journal

    def _bind_legacy_directories(self, group, folder, journal):
        # Earlier receivers recorded folder UIDs only in the private inbound
        # catalog. Match both the published inode and its installation cookie.
        directories = {e.path: e for e in journal.records if e.present and e.path and
                       e.attributes & _FILE_ATTRIBUTE_DIRECTORY and e.origin is None}
        if not directories:
            return
        for guid, vsn, path, file_id, cookie in self.db.execute(
                "SELECT uid_db_guid,uid_version,path,local_file_id,local_cookie FROM entries "
                "WHERE content_set=? AND present=1 AND local_mtime_ns IS NULL AND local_cookie IS NOT NULL",
                (str(folder),)):
            entry = directories.get(path)
            if (entry is None or guid == str(journal.database_id) or
                    file_id != f"{journal.root_device}:{entry.inode}" or
                    cookie != self._uid_cookie(str(folder), (guid, vsn))):
                continue
            with self._existing_parent(path) as parent:
                if parent is None:
                    continue
                try:
                    fd = os.open(os.path.basename(path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                 dir_fd=parent)
                except (FileNotFoundError, NotADirectoryError):
                    continue
                try:
                    st = os.fstat(fd)
                    if self._local_file_id(st) != file_id or self._object_cookie(fd) != cookie:
                        continue
                    update = frstrans.Update()
                    update.content_set_guid = folder
                    update.uid_db_guid, update.uid_version = misc.GUID(guid), vsn
                    update.create_time, update.attributes = entry.creation_time, entry.attributes
                    # Version zero binds an identity only. The scanner assigns
                    # a fresh local GVSN to the migrated directory.
                    with self._publishing_import(self._journal_path(group, folder), update, path,
                                                 fd, self._safe_path(path), fd):
                        pass
                finally:
                    os.close(fd)

    @staticmethod
    def _journal_uid(database, entry):
        if entry.origin is None:
            return _guid_key(database), entry.uid
        return _guid_key(entry.origin.db_guid), entry.origin.version

    def _refresh_imported_paths(self, folder, journal, local_entries):
        # A local rename can reach the partner without an incremental update
        # coming back. Bind the pull catalog to the scanner's current path
        # before processing a subsequent move or deletion of the same UID.
        folder = _guid_key(folder)
        rows = self.db.execute(
            "SELECT uid_db_guid,uid_version,path,local_file_id FROM entries "
            "WHERE content_set=? AND present=1 AND local_file_id IS NOT NULL", (folder,)).fetchall()
        with self.db:
            for guid, vsn, old_path, file_id in rows:
                entry = local_entries.get((guid, vsn))
                if (entry is None or entry.origin is None or not entry.present or
                        entry.path == old_path or file_id != f"{journal.root_device}:{entry.inode}"):
                    continue
                with self._existing_parent(entry.path) as parent:
                    if parent is None:
                        continue
                    try:
                        st = os.stat(os.path.basename(entry.path), dir_fd=parent, follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    expected_type = stat.S_ISDIR if entry.attributes & _FILE_ATTRIBUTE_DIRECTORY else stat.S_ISREG
                    if not expected_type(st.st_mode) or self._journal_identity(st) != (
                            journal.root_device, entry.inode, entry.size, entry.mtime, entry.ctime):
                        continue
                    self.db.execute(
                        "UPDATE entries SET path=? WHERE uid_db_guid=? AND uid_version=? "
                        "AND content_set=? AND present=1 AND path=? AND local_file_id=?",
                        (entry.path, guid, vsn, folder, old_path, file_id))

    @staticmethod
    def _outbound_parent(journal, entry, folder):
        if entry.parent == 1:
            return _guid_key(folder), 1
        parent = next((r for r in journal.records if r.uid == entry.parent), None)
        if parent is not None:
            return DFSRReplicationClient._journal_uid(journal.database_id, parent)
        return _guid_key(journal.database_id), entry.parent

    @classmethod
    def _same_location(cls, journal, entry, update):
        return (not (update.attributes ^ entry.attributes) & _FILE_ATTRIBUTE_DIRECTORY and
                cls._outbound_parent(journal, entry, update.content_set_guid) ==
                (_guid_key(update.parent_db_guid), update.parent_version) and
                update.name == os.path.basename(entry.path))

    def _recover_directory_creations(self, group, connection, folder, journal, records, moved):
        # Windows may omit an entire replacement tree from RequestUpdates,
        # including after its versions have entered our incremental checkpoint.
        # Persist the vacated parent UID and name so retries and later children
        # can be matched against the live index without touching unrelated names.
        roots = set()
        for guid, version, name in self.db.execute(
                "SELECT parent_guid,parent_version,name FROM vacated_directories WHERE folder=?", (str(folder),)):
            if (guid, version) != (str(folder), 1) and (guid, version) not in records:
                continue
            path = self._parent_path((guid, version), str(folder), journal)
            if path is not None:
                roots.add(os.path.join(path, name))
        if not roots:
            return 0
        known = {self._journal_uid(journal.database_id, e) for e in journal.records}
        known.update(self.db.execute(
            "SELECT uid_db_guid,uid_version FROM entries WHERE content_set=? OR content_set IS NULL",
            (str(folder),)))
        children = {}
        ready = []
        for uid, version in records.items():
            if uid in known or uid[1] < 9 or uid[0] == _guid_key(journal.database_id):
                continue
            u = self._peer_record(connection, folder, uid, version)
            if (_guid_key(u.gsvn_db_guid), u.gsvn_version) != version:
                raise DFSRProtocolError("directory replacement changed during slow sync")
            if not u.present or u.name_conflict:
                continue
            parent = (_guid_key(u.parent_db_guid), u.parent_version)
            children.setdefault(parent, []).append((uid, version, u))
            if parent not in known and parent != (str(folder), 1):
                continue
            path = self._parent_path(parent, str(folder), journal)
            if path is None:
                continue
            if (os.path.join(path, u.name) in roots or
                    any(path == root or path.startswith(root + os.sep) for root in roots)):
                ready.append((uid, version, u))
        applied = 0
        while ready:
            uid, version, u = ready.pop()
            relative = self._child_path((_guid_key(u.parent_db_guid), u.parent_version),
                                        u.name, str(folder), journal)
            path = self._safe_path(relative)
            journal_path = self._journal_path(group, folder)
            if os.path.lexists(path):
                # A crash can leave the installed inode in place before the
                # SQLite commit. Only our private receipt can bind it again.
                with self.db:
                    self.db.execute("BEGIN IMMEDIATE")
                    st = os.lstat(path)
                    if not self._matches_publication(journal_path, u, relative, path, st, journal):
                        continue
                    self._record_path(uid, str(folder), relative, self._local_file_id(st), bind_cookie=False)
            else:
                self._apply_update(u, connection, journal_path, journal=journal, create_only=True)
            if moved is not None:
                moved.add((*uid, *version))
            applied += 1
            ready.extend(children.pop(uid, ()))
        return applied

    def _resolve_conflicts(self, group, connection, folder, vectors, journal, moved=None):
        if journal is None:
            return 0
        database = _guid_key(journal.database_id)
        ranges = [(v.low, v.high) for v in vectors if _guid_key(v.db_guid) == database]
        if not ranges:
            return 0
        # A stored vector can already include a decision that RequestUpdates
        # omitted. Keep this checkpoint separate from incremental pull cursors.
        revision = repr(("moves-gvsn-v6", database, journal.high_version, sorted(
            (_guid_key(v.db_guid), v.low, v.high) for v in vectors)))
        key = (str(connection), str(folder))
        if self.db.execute("SELECT revision FROM conflict_scans WHERE connection=? AND folder=?",
                           key).fetchone() == (revision,):
            return 0
        records = self._live_records(connection, folder)
        applied = 0
        # The native outbound journal also sees files this client imported.
        # An installed peer UID that is still live identifies such an echo.
        inbound = {}
        missing = set()
        for guid, vsn, path, file_id, mtime in self.db.execute(
                "SELECT uid_db_guid,uid_version,path,local_file_id,local_mtime_ns FROM entries "
                "WHERE content_set=? AND present=1", (str(folder),)):
            if (guid, vsn) in records:
                inbound.setdefault(path, []).append((file_id, mtime))
            else:
                missing.add(((guid, vsn), path, file_id))
        deletions = []
        metadata = {}
        for entry in journal.records:
            directory = bool(entry.attributes & _FILE_ATTRIBUTE_DIRECTORY)
            if directory and (not entry.present or not entry.path):
                continue
            local = (database, entry.version) if entry.installed is None else (
                _guid_key(entry.installed.db_guid), entry.installed.version)
            if not any(_guid_key(v.db_guid) == local[0] and v.low < local[1] <= v.high for v in vectors):
                continue
            uid = self._journal_uid(database, entry)
            version = records.get(uid)
            if version is not None:
                if (version == local and entry.present) or version[0] == database:
                    continue
                winner = self._peer_record(connection, folder, uid, version)
                if (_guid_key(winner.gsvn_db_guid), winner.gsvn_version) != version:
                    raise DFSRProtocolError("conflict winner changed during slow sync")
                if (not winner.present or winner.name_conflict or
                        (winner.attributes ^ entry.attributes) & _FILE_ATTRIBUTE_DIRECTORY):
                    continue
                if not self._same_location(journal, entry, winner):
                    # RequestUpdates can omit a moved UID even when the live
                    # index has its new location. Free its former name before
                    # an incremental creation takes that name.
                    parent = (_guid_key(winner.parent_db_guid), winner.parent_version)
                    if self._parent_path(parent, str(folder), journal) is not None:
                        self._apply_update(winner, connection, self._journal_path(group, folder),
                                           entry, journal)
                        if moved is not None:
                            moved.add((*uid, *version))
                        applied += 1
                elif not directory and (entry.origin is None or entry.installed is None):
                    applied += self._install_conflict_winner(
                        connection, winner, database, entry, journal.root_device,
                        journal_path=self._journal_path(group, folder))
                continue
            if directory or (entry.origin is not None and entry.installed is not None):
                continue
            current_id = f"{journal.root_device}:{entry.inode}"
            if not entry.present:
                if (uid, entry.path, current_id) in missing:
                    deletions.append((uid, entry.path, current_id))
                continue
            if any(file_id == current_id and
                   (mtime is None or 116444736000000000 + mtime // 100 == entry.mtime)
                   for file_id, mtime in inbound.get(entry.path, ())):
                continue
            try:
                loser = self._peer_record(connection, folder, uid, (database, entry.version))
            except WERRORError as exc:
                # Windows can purge a tombstone before the next slow sync.
                if exc.args[0] == 9059:  # FRS_ERROR_UPDATE_NOT_FOUND
                    continue
                raise
            if loser.present:
                continue
            version_db = _guid_key(loser.gsvn_db_guid)
            if not loser.name_conflict:
                if (version_db != database and
                        any(_guid_key(v.db_guid) == version_db and v.low < loser.gsvn_version <= v.high
                            for v in vectors) and self._same_location(journal, entry, loser)):
                    applied += self._install_conflict_deletion(
                        self._journal_path(group, folder), loser, database, entry, journal.root_device)
                continue
            if loser.name.casefold() != os.path.basename(entry.path).casefold():
                continue
            # Siblings involved in the decision usually have adjacent GVSNs.
            # The sort only selects probe order. Confirm by parent UID and name.
            candidates = sorted(records.items(), key=lambda item: (
                item[1][0] != version_db, abs(item[1][1] - loser.gsvn_version)))
            for winner_uid, version in candidates:
                # Versions 1 through 8 are reserved, including the root.
                if winner_uid[1] < 9:
                    continue
                if winner_uid not in metadata:
                    metadata[winner_uid] = self._peer_record(connection, folder, winner_uid, version)
                winner = metadata[winner_uid]
                if (winner.present and not winner.attributes & _FILE_ATTRIBUTE_DIRECTORY and
                        winner.parent_db_guid == loser.parent_db_guid and
                        winner.parent_version == loser.parent_version and
                        winner.name.casefold() == loser.name.casefold()):
                    if (_guid_key(winner.gsvn_db_guid), winner.gsvn_version) != version:
                        raise DFSRProtocolError("conflict winner changed during slow sync")
                    applied += self._install_conflict_winner(
                        connection, winner, database, entry, journal.root_device,
                        import_journal=self._journal_path(group, folder) if self.lp_ctx else None)
                    break
        applied += self._recover_directory_creations(group, connection, folder, journal, records, moved)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            for uid, path, file_id in deletions:
                # Both journals have dropped this UID. Retire only the old
                # catalog binding, including when its name has been reused.
                with self._existing_parent(path) as parent:
                    if parent is not None:
                        try:
                            st = os.stat(os.path.basename(path), dir_fd=parent, follow_symlinks=False)
                        except FileNotFoundError:
                            pass
                        else:
                            if self._local_file_id(st) == file_id:
                                continue
                self.db.execute("UPDATE entries SET present=0 WHERE uid_db_guid=? AND uid_version=? "
                                "AND content_set=? AND path=? AND local_file_id=? AND present=1",
                                (*uid, str(folder), path, file_id))
            self.db.execute("INSERT OR REPLACE INTO conflict_scans VALUES (?, ?, ?)",
                            (*key, revision))
        return applied

    @staticmethod
    def _sync_directory(path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _private_dir(self, parent, name):
        path = os.path.join(parent, name)
        try:
            os.mkdir(path, 0o700)
            self._sync_directory(parent)
        except FileExistsError:
            if not stat.S_ISDIR(os.lstat(path).st_mode):
                raise DFSRProtocolError("invalid DFS-R private directory")
        return path

    @contextmanager
    def _existing_parent(self, relative):
        self._safe_path(relative)
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        parent = os.open(self.local_root, flags)
        try:
            try:
                for part in relative.split(os.sep)[:-1]:
                    child = os.open(part, flags, dir_fd=parent)
                    os.close(parent)
                    parent = child
            except (FileNotFoundError, NotADirectoryError):
                yield None
                return
            yield parent
        finally:
            os.close(parent)

    @staticmethod
    def _same_bytes(first, second):
        return (os.fstat(first.fileno()).st_size == os.fstat(second.fileno()).st_size and
                all(block == second.read(len(block)) for block in
                    iter(lambda: first.read(_TRANSFER_CHUNK), b"")))

    def _archive_conflict(self, staging, database, entry, source, expected):
        archive = self._private_dir(staging, "ConflictAndDeleted")
        archive = self._private_dir(archive, f"{database}-v{entry.version}")
        for part in entry.path.split(os.sep)[:-1]:
            archive = self._private_dir(archive, part)
        preserved = os.path.join(archive, os.path.basename(entry.path))
        fd, saved = tempfile.mkstemp(dir=archive)
        try:
            with os.fdopen(fd, "wb") as output:
                source.seek(0)
                shutil.copyfileobj(source, output, _TRANSFER_CHUNK)
                output.flush()
                os.fsync(output.fileno())
            if self._journal_identity(os.fstat(source.fileno())) != expected:
                raise DFSRProtocolError("local conflict version changed during archival")
            try:
                os.link(saved, preserved)
            except FileExistsError:
                with open(saved, "rb") as new, open(preserved, "rb") as old:
                    if not self._same_bytes(new, old):
                        raise DFSRProtocolError("conflict archive contains another version")
            self._sync_directory(archive)
        finally:
            os.unlink(saved)

    @staticmethod
    def _queue_accepted(db, winner):
        # The file can change again before the next outbound scan.
        # Queue the accepted GVSN only after filesystem publication.
        key = b"accepted_versions\0"
        data = db.get(key)
        accepted = (ndr_unpack(frstrans.JournalVector, data) if data is not None
                    else frstrans.JournalVector())
        version = frstrans.VersionVector()
        version.db_guid = winner.gsvn_db_guid
        version.low, version.high = winner.gsvn_version - 1, winner.gsvn_version
        ranges = list(accepted.ranges or [])
        ranges.append(version)
        accepted.count, accepted.ranges = len(ranges), ranges
        db[key] = ndr_pack(accepted)

    @contextmanager
    def _publishing_winner(self, filename, entry, winner, temporary, parent):
        receipt = frstrans.InstalledVersion()
        receipt.local_version = entry.version
        if temporary is None:
            receipt.inode, receipt.size, receipt.mtime = entry.inode, entry.size, entry.mtime
            inode_key = 0
        else:
            _, receipt.inode, receipt.size, receipt.mtime, _ = self._journal_identity(os.stat(temporary))
            inode_key = receipt.inode
        receipt.db_guid, receipt.version = winner.gsvn_db_guid, winner.gsvn_version
        receipt.clock, receipt.fence = winner.clock, winner.fence
        receipt.create_time, receipt.attributes = winner.create_time, winner.attributes
        pending = {b"W" + struct.pack("<QQ", entry.uid, inode_key): ndr_pack(receipt)}
        if not entry.present:
            pending[b"R" + struct.pack("<Q", inode_key)] = struct.pack("<Q", entry.uid)
        db = tdb.Tdb(filename, 0, tdb.DEFAULT, os.O_RDWR)
        try:
            db.transaction_start()
            try:
                current = ndr_unpack(frstrans.Journal, db[b"snapshot\0"])
                parent_st = os.fstat(parent)
                origin = db.get(b"U" + struct.pack("<Q", entry.uid))
                wire_uid = (current.database_id, entry.uid)
                if origin is not None:
                    stored = ndr_unpack(frstrans.ReplicaId, origin)
                    wire_uid = (stored.db_guid, stored.version)
                if (wire_uid != (winner.uid_db_guid, winner.uid_version) or current.root_device != parent_st.st_dev
                        or not any(e.uid == entry.uid and e.present == entry.present and e.path == entry.path
                                   and (e.version, e.inode, e.ctime) == (entry.version, entry.inode, entry.ctime)
                                   for e in current.records)
                        or not any(e.uid == entry.parent and e.present and e.inode == parent_st.st_ino
                                   for e in current.records)):
                    raise DFSRProtocolError("outbound version changed during transfer")
                previous = {k: db.get(k) for k in pending}
                for k, value in pending.items():
                    db[k] = value
                db.transaction_commit()
            except BaseException:
                db.transaction_cancel()
                raise
            # Persist intent before modifying the filesystem, then serialize both
            # link-count changes during restoration with the native scanner.
            db.transaction_start()
            try:
                yield
            except BaseException:
                for k, value in previous.items():
                    if db.get(k) == pending[k]:
                        if value is None:
                            del db[k]
                        else:
                            db[k] = value
                db.transaction_commit()
                raise
            try:
                self._queue_accepted(db, winner)
                db.transaction_commit()
            except BaseException:
                db.transaction_cancel()
                raise
        finally:
            db.close()

    def _install_conflict_deletion(self, journal_path, winner, database, entry, device):
        expected = (device, entry.inode, entry.size, entry.mtime, entry.ctime)
        name = os.path.basename(entry.path)
        with self._existing_parent(entry.path) as parent, self.db:
            if parent is None:
                return 0
            self.db.execute("BEGIN IMMEDIATE")
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            except FileNotFoundError:
                return 0
            with os.fdopen(fd, "rb") as file:
                st = os.fstat(file.fileno())
                if not stat.S_ISREG(st.st_mode) or self._journal_identity(st) != expected:
                    return 0
                if entry.installed is None:
                    staging = self._private_dir(self.local_root, "DfsrPrivate")
                    self._archive_conflict(staging, database, entry, file, expected)
                with self._publishing_winner(journal_path, entry, winner, None, parent):
                    if self._journal_identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != expected:
                        raise DFSRProtocolError("local conflict version changed before deletion")
                    os.unlink(name, dir_fd=parent)
            os.fsync(parent)
            self.db.execute("UPDATE entries SET present=0 WHERE uid_db_guid=? AND uid_version=? "
                            "AND content_set=?", (_guid_key(winner.uid_db_guid), winner.uid_version, _guid_key(winner.content_set_guid)))
            return 1

    def _install_conflict_winner(self, connection, winner, database, entry, device,
                                 journal_path=None, import_journal=None):
        uid = (_guid_key(winner.uid_db_guid), winner.uid_version)
        folder = _guid_key(winner.content_set_guid)
        name = os.path.basename(entry.path)
        expected = (device, entry.inode, entry.size, entry.mtime, entry.ctime)
        staging = self._private_dir(self.local_root, "DfsrPrivate")
        fd, temporary = tempfile.mkstemp(prefix=".dfsr-", dir=staging)
        try:
            with os.fdopen(fd, "wb") as stream:
                transfer = self._download(winner, connection, stream, require_version=True)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o444 if transfer["attributes"] & _FILE_ATTRIBUTE_READONLY else 0o644)
            self._apply_metadata(temporary, transfer)
            cookie = self._object_cookie(temporary, self._uid_cookie(folder, uid))
            with self._existing_parent(entry.path) as parent, self.db:
                self.db.execute("BEGIN IMMEDIATE")
                if parent is None:
                    return 0
                try:
                    st = os.stat(name, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    if entry.present or journal_path is None:
                        return 0
                    with self._publishing_winner(journal_path, entry, winner, temporary, parent):
                        os.link(temporary, name, dst_dir_fd=parent)
                        os.unlink(temporary)
                    os.fsync(parent)
                    st = os.stat(name, dir_fd=parent, follow_symlinks=False)
                    self._record_path(uid, folder, entry.path, self._local_file_id(st))
                    return 1
                if not entry.present:
                    return 0
                if not stat.S_ISREG(st.st_mode):
                    return 0
                if self._journal_identity(st) != expected:
                    # os.replace may have succeeded just before a crash rolled
                    # back SQLite. Adopt only our already installed winner.
                    path = self._safe_path(entry.path)
                    if cookie is not None and self._object_cookie(path) == cookie:
                        if journal_path is not None:
                            with open(path, "rb") as old, open(temporary, "rb") as new:
                                if not self._same_bytes(old, new):
                                    raise DFSRProtocolError("local file changed during conflict resolution")
                        self._record_path(uid, folder, entry.path, self._local_file_id(st))
                    return 0
                src = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
                with os.fdopen(src, "rb") as old, open(temporary, "rb") as new:
                    if self._journal_identity(os.fstat(old.fileno())) != expected:
                        raise DFSRProtocolError("local conflict version changed before archival")
                    identical = self._same_bytes(old, new)
                    if not identical and entry.installed is None:
                        self._archive_conflict(staging, database, entry, old, expected)
                current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if self._journal_identity(current) != expected:
                    raise DFSRProtocolError("local conflict version changed before publication")
                if not identical or journal_path is not None or import_journal is not None:
                    publication = (self._publishing_winner(journal_path, entry, winner, temporary, parent)
                                   if journal_path is not None else self._publishing_import(
                                       import_journal, winner, entry.path, temporary,
                                       self._safe_path(entry.path), temporary))
                    with publication:
                        st = os.stat(name, dir_fd=parent, follow_symlinks=False)
                        if self._journal_identity(st) != expected:
                            raise DFSRProtocolError("local version changed before publication")
                        os.replace(temporary, name, dst_dir_fd=parent)
                    os.fsync(parent)
                    current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                self._record_path(uid, folder, entry.path, self._local_file_id(current))
                return int(not identical)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    @staticmethod
    def _journal_identity(st):
        epoch = 116444736000000000
        return (st.st_dev, st.st_ino, st.st_size,
                epoch + st.st_mtime_ns // 100, epoch + st.st_ctime_ns // 100)

    def _update_pages(self, connection, folder, vector, low):
        while low < vector.high:
            diff = frstrans.VersionVector()
            diff.db_guid, diff.low, diff.high = vector.db_guid, low, vector.high
            updates, status, cursor_db, cursor = self.conn.RequestUpdates(
                connection, folder, 256, False, frstrans.FRSTRANS_UPDATE_REQUEST_ALL, [diff])
            if status == frstrans.FRSTRANS_UPDATE_STATUS_MORE:
                if not updates or cursor_db != vector.db_guid or not low < cursor <= vector.high:
                    raise DFSRProtocolError("peer returned an invalid update cursor")
                low = cursor
            else:
                low = vector.high
            yield updates, low

    def _scope_legacy_entries(self, connection, folder, vectors):
        # Older state databases can contain identical relative paths in
        # multiple subscriptions. Recover ownership from the peer's UIDs.
        marker = "scope:%s:%s" % (folder, connection)
        if (self.db.execute("SELECT 1 FROM vectors WHERE db_guid=?", (marker,)).fetchone()
                or not self.db.execute(
                    "SELECT 1 FROM entries WHERE present=1 AND content_set IS NULL LIMIT 1").fetchone()):
            return
        for vector in vectors:
            for updates, _ in self._update_pages(connection, folder, vector, 0):
                with self.db:
                    self.db.executemany(
                        "UPDATE entries SET content_set=? WHERE uid_db_guid=? AND uid_version=? "
                        "AND content_set IS NULL",
                        [(_guid_key(folder), _guid_key(u.uid_db_guid), u.uid_version) for u in updates])
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO vectors VALUES(?, 0)", (marker,))

    def _next_sequence(self):
        row = self.db.execute(
            "SELECT high_version FROM vectors WHERE db_guid = '__sequence__'").fetchone()
        sequence = 1 if row is None else row[0] + 1
        with self.db:
            self.db.execute(
                "INSERT INTO vectors(db_guid, high_version) VALUES('__sequence__', ?) "
                "ON CONFLICT(db_guid) DO UPDATE SET high_version=excluded.high_version",
                (sequence,))
        return sequence

    def _apply_update(self, update, connection_guid, journal_path=None, outbound=None, journal=None,
                      create_only=False):
        uid_guid = _guid_key(update.uid_db_guid)
        uid_version = update.uid_version
        uid = (uid_guid, uid_version)
        folder = _guid_key(update.content_set_guid)
        if not update.present:
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                row = self.db.execute(
                    "SELECT path,local_file_id,local_mtime_ns,local_cookie FROM entries "
                    "WHERE uid_db_guid=? AND uid_version=? AND present=1 AND "
                    "(content_set=? OR content_set IS NULL)", (*uid, folder)).fetchone()
                if row is not None:
                    path, recorded_id, mtime, cookie = row
                    try:
                        st = os.lstat(self._safe_path(path))
                    except FileNotFoundError:
                        st = None
                    same_generation = st is not None and (
                        recorded_id is None or self._local_file_id(st) == recorded_id)
                    if same_generation and cookie is not None:
                        same_generation = self._object_cookie(self._safe_path(path)) == cookie
                    elif same_generation and mtime is not None:
                        same_generation = st.st_mtime_ns == mtime
                    if same_generation and not update.name_conflict:
                        if outbound is not None and outbound.origin is not None and outbound.present:
                            expected = (outbound.inode, outbound.size, outbound.mtime, outbound.ctime)
                            if self._journal_identity(st)[1:] != expected:
                                raise DFSRProtocolError("imported file changed before deletion")
                            with self._existing_parent(path) as parent:
                                if parent is None:
                                    raise DFSRProtocolError("parent moved during deletion")
                                with self._publishing_winner(journal_path, outbound, update, None, parent):
                                    name = os.path.basename(path)
                                    current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                                    if self._journal_identity(current) != self._journal_identity(st):
                                        raise DFSRProtocolError("imported file changed before deletion")
                                    os.unlink(name, dir_fd=parent)
                        else:
                            self._delete_path(path)
                    self.db.execute(
                        "UPDATE entries SET present=0 WHERE uid_db_guid=? AND uid_version=?",
                        uid)
            return

        name = update.name
        if isinstance(name, bytes):
            name = name.decode("utf-16-le").rstrip("\x00")
        parent_guid = _guid_key(update.parent_db_guid)
        is_root = (uid_guid == folder and
                   uid_version == 1 and update.parent_version == 0 and
                   parent_guid == _ZERO_GUID and
                   update.attributes & _FILE_ATTRIBUTE_DIRECTORY)
        parent_uid = None if is_root else (parent_guid, update.parent_version)
        if not is_root:
            if (name in ("", ".", "..") or name.casefold() == "dfsrprivate" or
                    "/" in name or "\\" in name or
                    ":" in name or "\x00" in name or len(name.encode("utf-16-le")) > 520):
                raise DFSRProtocolError("peer returned an invalid file name")
        if update.attributes & _FILE_ATTRIBUTE_DIRECTORY:
            transfer = self._download(update, connection_guid, None, require_version=journal_path is not None)
            self._pin_legacy_directory(uid, folder)
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                relative = self._child_path(parent_uid, name, folder, journal)
                self._publish_directory(uid, folder, relative, transfer, update, journal_path,
                                        outbound, journal, create_only)
        else:
            # Keep partial downloads out of the server's outgoing journal.
            staging = self._private_dir(self.local_root, "DfsrPrivate")
            fd, temporary = tempfile.mkstemp(prefix=".dfsr-", dir=staging)
            try:
                with os.fdopen(fd, "wb") as stream:
                    transfer = self._download(update, connection_guid, stream, require_version=journal_path is not None)
                readonly = bool(transfer["attributes"] & _FILE_ATTRIBUTE_READONLY)
                os.chmod(temporary, 0o444 if readonly else 0o644)
                self._apply_metadata(temporary, transfer)
                # Serialize publication and path ownership across pull workers.
                with self.db:
                    self.db.execute("BEGIN IMMEDIATE")
                    relative = self._child_path(parent_uid, name, folder, journal)
                    destination = self._safe_path(relative)
                    self._make_directory(os.path.dirname(destination))
                    if create_only:
                        with self._publishing_import(journal_path, update, relative, temporary,
                                                     destination, temporary):
                            os.link(temporary, destination)
                            os.unlink(temporary)
                    else:
                        self._publish_file(uid, folder, relative, destination, temporary, transfer,
                                           update, journal_path, outbound, journal)
                    st = os.lstat(destination)
                    self._record_path(uid, folder, relative, self._local_file_id(st))
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)

    def _parent_path(self, parent_uid, folder, journal):
        # A locally created directory may never have had an inbound update.
        if journal is not None and parent_uid == (folder, 1):
            return ""
        parent = self.db.execute(
            "SELECT path,local_file_id FROM entries WHERE uid_db_guid=? AND uid_version=? AND present=1 "
            "AND (content_set=? OR content_set IS NULL)", (*parent_uid, folder)).fetchone()
        if parent is not None:
            path, file_id = parent
            if not path or file_id is None:
                return path
            with self._existing_parent(path) as fd:
                if fd is not None:
                    try:
                        st = os.stat(os.path.basename(path), dir_fd=fd, follow_symlinks=False)
                    except FileNotFoundError:
                        pass
                    else:
                        if stat.S_ISDIR(st.st_mode) and self._local_file_id(st) == file_id:
                            return path
        if journal is not None:
            for e in journal.records:
                if (self._journal_uid(journal.database_id, e) != parent_uid or not e.present or
                        not e.attributes & _FILE_ATTRIBUTE_DIRECTORY):
                    continue
                with self._existing_parent(e.path) as parent_fd:
                    if parent_fd is not None:
                        try:
                            st = os.stat(os.path.basename(e.path), dir_fd=parent_fd, follow_symlinks=False)
                        except FileNotFoundError:
                            pass
                        else:
                            if stat.S_ISDIR(st.st_mode) and (st.st_dev, st.st_ino) == (journal.root_device, e.inode):
                                return e.path
                return None
        return None

    def _matches_publication(self, journal_path, update, relative, path, st, journal):
        expected_type = stat.S_ISDIR if update.attributes & _FILE_ATTRIBUTE_DIRECTORY else stat.S_ISREG
        if not expected_type(st.st_mode) or st.st_dev != journal.root_device:
            return False
        db = tdb.Tdb(journal_path, 0, tdb.DEFAULT, os.O_RDONLY)
        try:
            raw = db.get(b"P" + struct.pack("<QQQ", st.st_dev, journal.root_inode, st.st_ino))
        finally:
            db.close()
        if raw is None:
            return False
        receipt = ndr_unpack(frstrans.FileReceipt, raw)
        version = receipt.installed
        if (receipt.path, receipt.uid.db_guid, receipt.uid.version, version.db_guid, version.version,
                version.inode) != (relative, update.uid_db_guid, update.uid_version, update.gsvn_db_guid,
                                    update.gsvn_version, st.st_ino):
            return False
        _, _, size, mtime, ctime = self._journal_identity(st)
        if stat.S_ISREG(st.st_mode) and (size, mtime) != (version.size, version.mtime):
            return False
        if not any(receipt.token):
            return receipt.published_ctime != 0 and receipt.published_ctime == ctime
        try:
            return os.getxattr(path, "user.samba.dfsr.install", follow_symlinks=False) == bytes(receipt.token)
        except OSError as exc:
            if exc.errno in (errno.ENODATA, getattr(errno, "ENOATTR", errno.ENODATA),
                             errno.ENOTSUP, errno.EACCES, errno.EPERM):
                return False
            raise

    def _child_path(self, parent_uid, name, folder, journal):
        if parent_uid is None:
            return ""
        parent = self._parent_path(parent_uid, folder, journal)
        if parent is None:
            raise DFSRProtocolError("update refers to an unknown parent directory")
        return os.path.join(parent, name)

    @staticmethod
    def _uid_cookie(folder, uid):
        return f"{folder}:{uid[0]}:{uid[1]}".encode()

    @staticmethod
    def _object_cookie(path, bind=None):
        # Inode numbers can be reused immediately after a directory is
        # recursively removed. Mark only objects actually published by DFS-R.
        if not hasattr(os, "getxattr"):
            return None
        key = "user.samba.dfsr.uid"
        flags = {} if isinstance(path, int) else {"follow_symlinks": False}
        try:
            cookie = os.getxattr(path, key, **flags)
        except OSError as exc:
            if exc.errno not in (errno.ENODATA, getattr(errno, "ENOATTR", errno.ENODATA),
                                 errno.ENOTSUP, errno.EACCES, errno.EPERM):
                raise
            cookie = None
        if bind is not None and cookie != bind:
            try:
                os.setxattr(path, key, bind, **flags)
            except OSError as exc:
                if exc.errno not in (errno.ENOTSUP, errno.EACCES, errno.EPERM):
                    raise
                return None
            return bind
        return cookie

    def _record_path(self, uid, folder, relative, file_id, bind_cookie=True):
        path = self._safe_path(relative)
        cookie = self._object_cookie(path, self._uid_cookie(folder, uid) if bind_cookie else None) if relative else None
        st = os.lstat(path)
        mtime = st.st_mtime_ns if stat.S_ISREG(st.st_mode) else None
        self.db.execute(
            "INSERT INTO entries(uid_db_guid,uid_version,path,present,local_file_id,content_set,"
            "local_mtime_ns,local_cookie) VALUES(?, ?, ?, 1, ?, ?, ?, ?) ON CONFLICT(uid_db_guid, uid_version) "
            "DO UPDATE SET path=excluded.path, present=1, local_file_id=excluded.local_file_id, "
            "content_set=excluded.content_set, local_mtime_ns=excluded.local_mtime_ns, local_cookie=excluded.local_cookie",
            (*uid, relative, file_id, folder, mtime, cookie))

    @staticmethod
    def _local_file_id(st):
        return "%d:%d" % (st.st_dev, st.st_ino)

    @contextmanager
    def _previous_entry(self, uid, folder, relative, type_matches, outbound=None, journal=None):
        row = self.db.execute(
            "SELECT path, local_file_id FROM entries WHERE uid_db_guid=? AND "
            "uid_version=? AND present=1 AND path<>? AND (content_set=? OR content_set IS NULL)",
            (*uid, relative, folder)).fetchone()
        native = (outbound is not None and journal is not None and outbound.present
                  and outbound.path != relative and self._journal_uid(journal.database_id, outbound) == uid)
        if native:
            row = outbound.path, f"{journal.root_device}:{outbound.inode}"
        if not row or not row[0]:
            yield None
            return
        old_path, file_id = row
        self._safe_path(old_path)
        parts = old_path.split(os.sep)
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        parent = os.open(self.local_root, flags)
        try:
            try:
                for part in parts[:-1]:
                    child = os.open(part, flags, dir_fd=parent)
                    os.close(parent)
                    parent = child
                st = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
            except (FileNotFoundError, NotADirectoryError):
                yield None
                return
            if not type_matches(st.st_mode) or (
                    file_id is not None and self._local_file_id(st) != file_id):
                yield None
                return
            if native and self._journal_identity(st)[2:] != (outbound.size, outbound.mtime, outbound.ctime):
                raise DFSRProtocolError("move source changed during replication")
            if file_id is None:
                # A pre-upgrade entry has only its path. Another UID may
                # already have received that name in the same update batch.
                other = self.db.execute(
                    "SELECT 1 FROM entries WHERE path=? AND present=1 AND "
                    "(content_set=? OR content_set IS NULL) AND "
                    "(uid_db_guid<>? OR uid_version<>?) LIMIT 1", (old_path, folder, *uid)).fetchone()
                if other:
                    yield None
                    return
            yield parent, parts[-1], st
        finally:
            os.close(parent)

    def _pin_legacy_directory(self, uid, folder):
        # Persist the source identity before a first rename so a crash between
        # rename(2) and SQLite commit can be recovered on the next pull.
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            row = self.db.execute(
                "SELECT path FROM entries WHERE uid_db_guid=? AND uid_version=? AND present=1 "
                "AND path<>'' AND local_file_id IS NULL", uid).fetchone()
            if row:
                with self._previous_entry(uid, folder, "", stat.S_ISDIR) as previous:
                    if previous:
                        self._record_path(uid, folder, row[0], self._local_file_id(previous[2]))

    def _publish_directory(self, uid, folder, relative, transfer, update, journal_path,
                           outbound, journal, create_only):
        destination = self._safe_path(relative)
        old = self.db.execute(
            "SELECT path, local_file_id FROM entries WHERE uid_db_guid=? AND uid_version=? "
            "AND present=1 AND (content_set=? OR content_set IS NULL)", (*uid, folder)).fetchone()
        if (old is None and outbound is not None and outbound.present and
                self._journal_uid(journal.database_id, outbound) == uid):
            old = outbound.path, f"{journal.root_device}:{outbound.inode}"
        if old and old[0] == relative:
            old = None
        if old and (not old[0] or not relative or relative.startswith(old[0] + os.sep)):
            raise DFSRProtocolError("invalid directory move within its own subtree")
        if relative:
            self._make_directory(os.path.dirname(destination))
        if old:
            with self._previous_entry(uid, folder, relative, stat.S_ISDIR, outbound, journal) as previous:
                if previous:
                    parent_fd, name, _ = previous
                    self._replace_with_directory(destination)
                    os.replace(name, destination, src_dir_fd=parent_fd)
                else:
                    # The filesystem rename can survive a rolled-back transaction.
                    st = os.lstat(destination)
                    if not stat.S_ISDIR(st.st_mode) or self._local_file_id(st) != old[1]:
                        raise DFSRProtocolError("cannot locate the replicated directory to move")
            prefix = old[0] + os.sep
            self.db.execute(
                "UPDATE entries SET path=? || substr(path, length(?) + 1) "
                "WHERE content_set=? AND present=1 AND substr(path, 1, length(?))=?",
                (relative + os.sep, prefix, folder, prefix, prefix))
            if outbound is not None and outbound.path == old[0]:
                parent = self._outbound_parent(journal, outbound, update.content_set_guid)
                self.db.execute("INSERT OR IGNORE INTO vacated_directories VALUES(?,?,?,?)",
                                (folder, *parent, os.path.basename(old[0])))
                # A one-way receiver may never rescan the outbound journal.
                # Carry the native descendant bindings along with the actual
                # inodes, even if none had an inbound catalog row before.
                for child in journal.records:
                    if not child.present or not child.path.startswith(prefix):
                        continue
                    path = os.path.join(relative, child.path[len(prefix):])
                    with self._existing_parent(path) as fd:
                        if fd is None:
                            continue
                        try:
                            st = os.stat(os.path.basename(path), dir_fd=fd, follow_symlinks=False)
                        except FileNotFoundError:
                            continue
                        if (st.st_dev, st.st_ino) == (journal.root_device, child.inode):
                            self._record_path(self._journal_uid(journal.database_id, child), folder,
                                              path, self._local_file_id(st), bind_cookie=False)
        elif create_only:
            os.mkdir(destination, 0o755)
            self._object_cookie(destination, self._uid_cookie(folder, uid))
        else:
            self._replace_with_directory(destination)
            self._make_directory(destination)
        self._apply_metadata(destination, transfer)
        with self._publishing_import(journal_path if relative else None, update, relative,
                                     destination, destination, destination):
            self._record_path(uid, folder, relative, self._local_file_id(os.lstat(destination)))

    @contextmanager
    def _publishing_import(self, filename, update, relative, source, destination, metadata):
        if filename is None:
            yield
            return
        root = os.stat(self.local_root)
        db = tdb.Tdb(filename, 0, tdb.DEFAULT, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            data = db.get(b"snapshot\0")
            if data:
                snapshot = ndr_unpack(frstrans.Journal, data)
                if (snapshot.root_device, snapshot.root_inode) != (root.st_dev, root.st_ino):
                    # An independent, one-way pull destination.
                    yield
                    return
                if snapshot.database_id == update.uid_db_guid:
                    origin = db.get(b"U" + struct.pack("<Q", update.uid_version))
                    if origin is not None:
                        wire = ndr_unpack(frstrans.ReplicaId, origin)
                        if (wire.db_guid, wire.version) != (update.uid_db_guid, update.uid_version):
                            raise DFSRProtocolError("local journal slot belongs to a different UID")
                    if not any(e.uid == update.uid_version and
                               (e.attributes ^ update.attributes) & _FILE_ATTRIBUTE_DIRECTORY == 0
                               for e in snapshot.records):
                        raise DFSRProtocolError("peer referenced an unknown local UID")
            token = os.urandom(16)
            receipt = frstrans.FileReceipt()
            uid = frstrans.ReplicaId()
            uid.db_guid, uid.version = update.uid_db_guid, update.uid_version
            receipt.uid, receipt.token, receipt.path = uid, list(token), relative
            v = frstrans.InstalledVersion()
            v.db_guid, v.version = update.gsvn_db_guid, update.gsvn_version
            v.clock, v.fence = update.clock, update.fence
            v.create_time, v.attributes = update.create_time, update.attributes
            v.inode = os.stat(source).st_ino
            key = b"P" + struct.pack("<QQQ", root.st_dev, root.st_ino, v.inode)
            _, _, v.size, v.mtime, _ = self._journal_identity(os.stat(metadata))
            receipt.installed = v
            # Commit intent while the staged inode is still private. A scanner
            # after process death can recover it even if rename already ran.
            db[key] = ndr_pack(receipt)
            db.transaction_start()
            try:
                self._object_cookie(source, self._uid_cookie(_guid_key(update.content_set_guid),
                                                            (_guid_key(uid.db_guid), uid.version)))
                try:
                    os.setxattr(source, "user.samba.dfsr.install", token)
                except OSError as exc:
                    if exc.errno not in (errno.ENOTSUP, errno.EPERM, errno.EACCES):
                        raise
                    # Some filesystems only support the ACL xattr. In that case
                    # bind to the exact post-publication stat in the locked TDB.
                    receipt.token = [0] * 16
                yield
                st = os.lstat(destination)
                if st.st_ino != v.inode:
                    raise DFSRProtocolError("installed file changed during publication")
                receipt.published_ctime = self._journal_identity(st)[4]
                receipt.installed = v
                db[key] = ndr_pack(receipt)
                if update.gsvn_version != 0:
                    self._queue_accepted(db, update)
                db.transaction_commit()
            except BaseException:
                db.transaction_cancel()
                raise
        finally:
            db.close()

    def _publish_file(self, uid, folder, relative, destination, temporary, transfer,
                      update, journal_path, outbound=None, journal=None):
        with self._previous_entry(uid, folder, relative, stat.S_ISREG, outbound, journal) as previous:
            if previous:
                parent, name, st = previous
                if st.st_nlink == 1 and st.st_size == os.stat(temporary).st_size:
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
                    with os.fdopen(fd, "rb") as old, open(temporary, "rb") as new:
                        same = all(chunk == new.read(len(chunk))
                                   for chunk in iter(lambda: old.read(_TRANSFER_CHUNK), b""))
                        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                        same = (same and not new.read(1) and os.path.samestat(st, current)
                                and st.st_ctime_ns == current.st_ctime_ns)
                        if same:
                            self._replace_with_file(destination)
                            # Without timestamps in the transfer, rename keeps
                            # the original inode's mtime, including on replay.
                            metadata = (temporary if transfer.get("access_time") and transfer.get("write_time")
                                        else old.fileno())
                            with self._publishing_import(journal_path, update, relative, old.fileno(),
                                                         destination, metadata):
                                os.replace(name, destination, src_dir_fd=parent)
                                os.chmod(destination, stat.S_IMODE(os.stat(temporary).st_mode))
                                self._apply_metadata(destination, transfer)
                            return

            self._replace_with_file(destination)
            with self._publishing_import(journal_path, update, relative, temporary, destination, temporary):
                os.replace(temporary, destination)
            if previous:
                # The update may include new bytes as well as a rename. Only
                # retire the original link, after publishing verified data.
                try:
                    old = os.stat(name, dir_fd=parent, follow_symlinks=False)
                    if os.path.samestat(st, old):
                        os.unlink(name, dir_fd=parent)
                except FileNotFoundError:
                    pass

    def _download(self, update, connection_guid, output, require_version=False):
        current, _, handle, _, first, eof = self.conn.InitializeFileTransferAsync(
            connection_guid, update, False,
            frstrans.FRSTRANS_STAGING_POLICY_SERVER_DEFAULTY, _TRANSFER_CHUNK)

        def chunks():
            nonlocal handle
            yield bytes(first)
            done = eof
            while not done:
                handle, chunk, done = self.conn.RawGetFileData(handle, _TRANSFER_CHUNK)
                if not chunk and not done:
                    raise DFSRProtocolError("peer returned no data before EOF")
                yield bytes(chunk)

        try:
            if require_version and (not current.present or current.uid_db_guid != update.uid_db_guid or
                    current.uid_version != update.uid_version or current.gsvn_db_guid != update.gsvn_db_guid or
                    current.gsvn_version != update.gsvn_version or current.parent_db_guid != update.parent_db_guid or
                    current.parent_version != update.parent_version or current.name != update.name):
                raise DFSRProtocolError("conflict winner changed during transfer")
            return _read_staged_stream(chunks(), current.sha1_hash, output)
        finally:
            if handle.handle_type or _guid_key(handle.uuid) != _ZERO_GUID:
                self.conn.RdcClose(handle)

    def _safe_path(self, relative):
        if os.path.isabs(relative):
            raise DFSRProtocolError("peer returned an absolute path")
        parts = [] if relative == "" else relative.split(os.sep)
        if any(part in ("", ".", "..") for part in parts):
            raise DFSRProtocolError("peer returned an unsafe path")
        path = os.path.abspath(os.path.join(self.local_root, *parts))
        if os.path.commonpath((self.local_root, path)) != self.local_root:
            raise DFSRProtocolError("peer path escapes the replicated root")
        return path

    def _make_directory(self, path):
        relative = os.path.relpath(path, self.local_root)
        current = self.local_root
        if relative == ".":
            return
        for part in relative.split(os.sep):
            current = os.path.join(current, part)
            try:
                mode = os.lstat(current).st_mode
            except FileNotFoundError:
                os.mkdir(current, 0o755)
                continue
            if not stat.S_ISDIR(mode):
                raise DFSRProtocolError("local path contains a non-directory parent")

    def _delete_path(self, relative):
        if relative == "":
            raise DFSRProtocolError("peer attempted to delete the replicated root")
        path = self._safe_path(relative)
        try:
            mode = os.lstat(path).st_mode
        except FileNotFoundError:
            return
        if stat.S_ISDIR(mode):
            shutil.rmtree(path)
        else:
            os.unlink(path)

    def _replace_with_directory(self, path):
        try:
            mode = os.lstat(path).st_mode
        except FileNotFoundError:
            return
        if stat.S_ISDIR(mode):
            return
        os.unlink(path)

    def _replace_with_file(self, path):
        try:
            mode = os.lstat(path).st_mode
        except FileNotFoundError:
            return
        if stat.S_ISDIR(mode):
            shutil.rmtree(path)
        elif not stat.S_ISREG(mode):
            os.unlink(path)

    def _apply_metadata(self, path, transfer):
        setntacl(self.lp_ctx, path, transfer["descriptor"], self.domain_sid,
                 self.session_info, use_ntvfs=True)
        atime = transfer["access_time"]
        mtime = transfer["write_time"]
        if atime and mtime:
            epoch = 11644473600
            os.utime(path, ((atime / 10_000_000) - epoch,
                            (mtime / 10_000_000) - epoch), follow_symlinks=False)
