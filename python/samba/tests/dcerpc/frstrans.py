# Unix SMB/CIFS implementation.
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.

"""Tests for MS-FRS2 connection and session authorization."""

import errno
import hashlib
import os
from pathlib import Path
import shutil
import sqlite3
import struct
import tempfile
import uuid
from unittest.mock import patch

import ldb
import samba
import tdb
from samba import compression, ntstatus, werror
from samba.auth import system_session
from samba.credentials import Credentials, DONT_USE_KERBEROS
from samba.dcerpc import frstrans, misc, security, xattr
from samba.dfsr import DFSRReplicationClient, _read_staged_stream
from samba.ndr import ndr_pack, ndr_unpack
from samba.dsdb import UF_SERVER_TRUST_ACCOUNT, UF_WORKSTATION_TRUST_ACCOUNT
from samba.param import LoadParm
from samba.samdb import SamDB
from samba.tests import TestCase


class FrsClientFileRenameTests(TestCase):
    def setUp(self):
        super().setUp()
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name, "data")
        self.root.mkdir()
        self.old = self.root / "old.bin"
        self.new = self.root / "new.bin"
        self.old.write_bytes(b"initial")
        folder = misc.GUID(str(uuid.uuid4()))
        self.update = frstrans.Update()
        self.update.present = True
        self.update.uid_db_guid = misc.GUID(str(uuid.uuid4()))
        self.update.uid_version = 10
        self.update.content_set_guid = folder
        self.update.parent_db_guid = folder
        self.update.parent_version = 1
        self.update.name = self.new.name

        # Open a real pre-upgrade replica which already knows the old name.
        state = Path(work.name, "state.sqlite3")
        db = sqlite3.connect(state)
        db.execute("CREATE TABLE entries (uid_db_guid TEXT, uid_version INTEGER, "
                   "path TEXT, present INTEGER, PRIMARY KEY(uid_db_guid, uid_version))")
        db.executemany("INSERT INTO entries VALUES(?, ?, ?, 1)",
                       [(str(folder), 1, ""), (str(self.update.uid_db_guid), 10, self.old.name)])
        db.commit()
        db.close()
        with patch.object(frstrans, "frstrans"):
            self.client = DFSRReplicationClient("", None, None, self.root, None, state)
        self.addCleanup(self.client.close)
        self.payload = self.old.read_bytes()

        def download(update, connection, stream, require_version=False):
            stream.write(self.payload)
            return {"attributes": 0}

        self.client._download = download
        self.client._apply_metadata = lambda path, transfer: None

    def test_move_preserves_inode_and_updates_path(self):
        inode = self.old.stat().st_ino
        self.client._apply_update(self.update, None)
        self.assertFalse(self.old.exists())
        self.assertEqual(self.new.read_bytes(), self.payload)
        self.assertEqual(self.new.stat().st_ino, inode)
        self.update.name = "NEW.bin"
        self.client._apply_update(self.update, None)
        self.assertFalse(self.new.exists())
        self.assertEqual((self.root / "NEW.bin").stat().st_ino, inode)

    def test_rename_with_new_data_is_retryable(self):
        self.payload = b"updated"
        with patch.object(self.client, "_download", side_effect=OSError("connection lost")):
            with self.assertRaises(OSError):
                self.client._apply_update(self.update, None)
        self.assertEqual(self.old.read_bytes(), b"initial")
        self.assertFalse(self.new.exists())
        self.client._apply_update(self.update, None)
        self.assertFalse(self.old.exists())
        self.assertEqual(self.new.read_bytes(), b"updated")

    def test_file_replaces_directory_at_new_name(self):
        self.new.mkdir()
        inode = self.old.stat().st_ino
        self.client._apply_update(self.update, None)
        self.assertFalse(self.old.exists())
        self.assertEqual(self.new.read_bytes(), self.payload)
        self.assertEqual(self.new.stat().st_ino, inode)

    def test_reused_old_name_is_kept(self):
        self.client._apply_update(self.update, None)
        self.new.rename(self.root / "locally-moved.bin")
        self.new.write_bytes(b"a different local file")
        self.update.name = "final.bin"
        self.client._apply_update(self.update, None)
        self.assertEqual(self.new.read_bytes(), b"a different local file")
        self.assertEqual((self.root / "final.bin").read_bytes(), self.payload)

    def test_peer_moves_import_back_after_local_move(self):
        self.client._apply_update(self.update, None)
        moved = self.root / "other" / "renamed.bin"
        moved.parent.mkdir()
        self.new.rename(moved)
        st = moved.stat()

        # The outbound scan knows the local move. The last incoming update
        # for this same UID still refers to its original location.
        entry = frstrans.JournalRecord()
        entry.path = str(moved.relative_to(self.root))
        entry.present, entry.attributes = True, 32
        entry.uid, entry.version, entry.parent = 30, 48, 29
        origin = frstrans.ReplicaId()
        origin.db_guid, origin.version = self.update.uid_db_guid, self.update.uid_version
        entry.origin = origin
        device, entry.inode, entry.size, entry.mtime, entry.ctime = self.client._journal_identity(st)
        journal = frstrans.Journal()
        journal.database_id = misc.GUID(str(uuid.uuid4()))
        journal.root_device, journal.high_version = device, entry.version
        journal.count, journal.records = 1, [entry]

        version = frstrans.VersionVector()
        version.db_guid, version.high = origin.db_guid, 55
        self.update.gsvn_db_guid, self.update.gsvn_version = version.db_guid, version.high
        with (patch.object(self.client, "_outbound_journal", return_value=journal),
              patch.object(self.client, "_version_vector", return_value=[version]),
              patch.object(self.client, "_journal_path", return_value=None),
              patch.object(self.client, "_update_pages", return_value=[([self.update], version.high)])):
            self.client.sync_once(journal.database_id, misc.GUID(str(uuid.uuid4())),
                                  self.update.content_set_guid)
        self.assertFalse(moved.exists())
        self.assertEqual(self.new.stat().st_ino, st.st_ino)
        self.assertEqual(self.new.read_bytes(), self.payload)

    def test_directory_move_rebases_children_on_retry(self):
        self.old.unlink()
        (self.old / "nested").mkdir(parents=True)
        leaf = self.old / "nested" / "leaf"
        leaf.write_bytes(self.payload)
        inodes = [p.stat().st_ino for p in (self.old, leaf.parent, leaf)]
        folder = str(self.update.content_set_guid)
        db_guid = str(self.update.uid_db_guid)
        other_folder = str(uuid.uuid4())
        rows = [(db_guid, 11, "old.bin/nested", folder),
                (db_guid, 12, "old.bin/nested/leaf", folder),
                (db_guid, 13, "old.bin-other", folder),
                (db_guid, 14, "old.bin/nested/leaf", other_folder)]
        with self.client.db:
            self.client.db.executemany(
                "INSERT INTO entries(uid_db_guid,uid_version,path,content_set,present) "
                "VALUES(?,?,?,?,1)", rows)
        self.update.attributes = 0x10
        self.client._download = lambda update, connection, stream, require_version=False: {}
        with patch.object(self.client, "_apply_metadata", side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):
                self.client._apply_update(self.update, None)
        self.assertFalse(self.old.exists())
        self.old.mkdir()  # This name now belongs to an unrelated directory.
        self.client._apply_update(self.update, None)
        leaf = self.new / "nested" / "leaf"
        self.assertEqual([p.stat().st_ino for p in (self.new, leaf.parent, leaf)], inodes)
        self.assertEqual(leaf.read_bytes(), self.payload)
        self.assertTrue(self.old.is_dir())
        paths = dict(self.client.db.execute(
            "SELECT uid_version,path FROM entries WHERE uid_db_guid=?", (db_guid,)))
        self.assertEqual(paths, {10: "new.bin", 11: "new.bin/nested", 12: "new.bin/nested/leaf",
                                 13: "old.bin-other", 14: "old.bin/nested/leaf"})
        self.update.uid_version = 12
        self.update.present = False
        self.client._apply_update(self.update, None)
        self.assertFalse(leaf.exists())

    def test_peer_conflict_preserves_loser_and_installs_selected_winner(self):
        group = misc.GUID(str(uuid.uuid4()))
        folder = self.update.content_set_guid
        local_db = str(uuid.uuid4())
        remote_db = str(self.update.uid_db_guid)
        entry = frstrans.JournalRecord()
        entry.path = self.old.name
        entry.uid = entry.version = 25
        entry.present = True
        st = self.old.stat()
        device, entry.inode, entry.size, entry.mtime, entry.ctime = self.client._journal_identity(st)
        journal = frstrans.Journal()
        journal.root_device, journal.database_id = device, misc.GUID(local_db)
        journal.count = 1
        journal.records, journal.high_version = [entry], entry.version
        vector = frstrans.VersionVector()
        vector.db_guid, vector.high = journal.database_id, entry.version
        rejected = frstrans.Update()
        rejected.name = self.old.name
        rejected.uid_db_guid, rejected.uid_version = journal.database_id, entry.uid
        rejected.gsvn_db_guid, rejected.gsvn_version = misc.GUID(remote_db), 12
        rejected.parent_db_guid, rejected.parent_version = folder, 1
        rejected.name_conflict = True
        self.update.uid_version, self.update.gsvn_version = 11, 11
        self.update.gsvn_db_guid = misc.GUID(remote_db)
        self.update.name = self.old.name
        winner = (remote_db, 11)
        records = {winner: winner}

        def peer_record(connection, content_set, uid, version):
            return self.update if uid == winner else rejected

        def download(update, connection, stream, require_version=False):
            self.assertTrue(require_version)
            stream.write(b"selected by the peer")
            return {"attributes": 0}

        self.client._live_records = lambda connection, folder: records
        self.client._peer_record = peer_record
        self.client._download = download
        preserved = self.root / "DfsrPrivate" / "ConflictAndDeleted" / (local_db + "-v25") / self.old.name
        with patch("samba.dfsr.os.replace", side_effect=OSError("interrupted publication")):
            with self.assertRaises(OSError):
                self.client._resolve_conflicts(group, group, folder, [vector], journal)
        self.assertEqual(preserved.read_bytes(), b"initial")
        self.assertEqual(self.old.read_bytes(), b"initial")
        with patch.object(self.client, "_record_path", side_effect=OSError("interrupted catalog commit")):
            with self.assertRaises(OSError):
                self.client._resolve_conflicts(group, group, folder, [vector], journal)
        self.assertEqual(self.old.read_bytes(), b"selected by the peer")
        self.assertEqual(preserved.read_bytes(), b"initial")
        self.assertEqual(self.client._resolve_conflicts(group, group, folder, [vector], journal), 0)
        self.assertEqual(self.client.db.execute(
            "SELECT path FROM entries WHERE uid_db_guid=? AND uid_version=?", winner).fetchone(),
            (self.old.name,))

    def test_incremental_pull_fills_gap_below_previous_page(self):
        guid = misc.GUID(str(uuid.uuid4()))
        def span(low, high):
            v = frstrans.VersionVector()
            v.db_guid, v.low, v.high = guid, low, high
            return v
        vectors = [span(0, 9), span(10, 12)]
        calls = []
        def pages(connection, folder, vector, low):
            calls.append((low, vector.high))
            yield [], vector.high
        self.client._update_pages = pages
        self.client._version_vector = lambda *_: vectors
        self.client.db.execute("INSERT INTO vectors VALUES(?,?)", (str(guid), 8))
        self.client.db.commit()
        self.client.sync_once(guid, guid, self.update.content_set_guid)
        self.assertEqual(calls, [(8, 9), (10, 12)])
        calls.clear()
        vectors[:] = [span(0, 12)]
        self.client.sync_once(guid, guid, self.update.content_set_guid)
        self.client.sync_once(guid, guid, self.update.content_set_guid)
        self.assertEqual(calls, [(9, 10)])
        self.assertEqual(self.client.db.execute("SELECT high_version FROM vectors WHERE db_guid=?",
                                                (str(guid),)).fetchone(), (12,))

    def test_slow_sync_record_pages(self):
        first = uuid.UUID("fb103874-54e2-4cdd-ba51-9c60b29eaf3a")
        last = uuid.UUID("0b100000-1111-1111-1111-111111111111")
        records = b"".join(struct.pack(">16sII16sII", first.bytes, i, 1, first.bytes, i, 2)
                           for i in range(9, 41))
        compressed = compression.huffman_compress(records)
        self.assertLess(len(compressed), len(records))
        tail = struct.pack(">16sII16sII", last.bytes, 42, 0, first.bytes, 43, 0)
        self.client._version_vector = lambda *args: []
        self.client.conn.RequestRecords.side_effect = [
            (1024, 32, len(compressed), compressed, frstrans.FRSTRANS_RECORDS_STATUS_MORE),
            (1024, 1, len(tail), tail, frstrans.FRSTRANS_RECORDS_STATUS_DONE)]
        live = self.client._live_records(None, self.update.content_set_guid)
        self.assertEqual(len(live), 33)
        self.assertEqual(live[str(first), (1 << 32) + 40], (str(first), (2 << 32) + 40))
        self.assertEqual(live[str(last), 42], (str(first), 43))
        self.assertEqual(self.client.conn.RequestRecords.call_args.args[2:4],
                         (misc.GUID(str(first)), (1 << 32) + 40))

    def test_staged_file_with_compressed_and_literal_blocks(self):
        import io
        from samba.ndr import ndr_pack
        from samba.dcerpc import security
        payload = b"Windows edit " * 630 + b"!!tail"
        acl = ndr_pack(security.descriptor.from_sddl("O:SYG:SYD:", security.dom_sid("S-1-5-18")))
        meta = bytearray(72)
        struct.pack_into("<I", meta, 0, 3)
        struct.pack_into("<Q", meta, 56, len(payload))
        backup = struct.pack("<IIQI", 1, 0, len(payload), 0)
        plain = (struct.pack("<III", 1, 72, 1) + meta + struct.pack("<III", 6, len(acl), 1) +
                 acl + struct.pack("<III", 4, 0, 0) + backup + payload)
        compressed, tail = compression.huffman_compress(plain[:8192]), plain[8192:]
        wire = (b"FRSX" + struct.pack("<4sII", b"XBLO", len(compressed), 8192) +
                compressed + struct.pack("<4sII", b"XBLO", len(tail), len(tail)) + tail)
        chunks = (wire[i:i + 17] for i in range(0, len(wire), 17))
        dst = io.BytesIO()
        _read_staged_stream(chunks, hashlib.sha1(acl + backup + payload).digest(), dst)
        self.assertEqual(dst.getvalue(), payload)

    def test_old_tombstone_keeps_recreated_file(self):
        self.client._apply_update(self.update, None)
        self.new.unlink()
        self.new.write_bytes(b"new generation")
        # Simulate immediate inode reuse. The file no longer has the mtime
        # recorded when this UID was published.
        with self.client.db:
            self.client.db.execute(
                "UPDATE entries SET local_file_id=?, local_mtime_ns=0 WHERE path=?",
                (self.client._local_file_id(self.new.stat()), self.new.name))
        self.update.present = False
        self.client._apply_update(self.update, None)
        self.assertEqual(self.new.read_bytes(), b"new generation")

    def test_legacy_folder_membership_uses_peer_uids(self):
        # Two subscriptions may have the same paths on different local roots.
        # A pre-upgrade state database doesn't identify which root owns a path.
        folder = self.update.content_set_guid
        other = misc.GUID(str(uuid.uuid4()))
        uid_db = self.update.uid_db_guid
        with self.client.db:
            self.client.db.execute("UPDATE entries SET content_set=NULL")
            self.client.db.execute(
                "INSERT INTO entries(uid_db_guid,uid_version,path,present) VALUES(?,11,?,1)",
                (str(uid_db), self.old.name))
        vector = frstrans.VersionVector()
        vector.db_guid = uid_db
        vector.high = 20
        connection = misc.GUID(str(uuid.uuid4()))
        for content_set, version in ((folder, 10), (other, 11)):
            update = frstrans.Update()
            update.uid_db_guid, update.uid_version = uid_db, version
            self.client.conn.RequestUpdates.return_value = (
                [update], frstrans.FRSTRANS_UPDATE_STATUS_DONE, uid_db, vector.high)
            self.client._scope_legacy_entries(connection, content_set, [vector])
        rows = dict(self.client.db.execute(
            "SELECT uid_version,content_set FROM entries WHERE path=?", (self.old.name,)))
        self.assertEqual(rows, {10: str(folder), 11: str(other)})
        self.client._scope_legacy_entries(connection, folder, [vector])
        self.assertEqual(self.client.conn.RequestUpdates.call_count, 2)


class FrsTransportTests(TestCase):
    def setUp(self):
        super().setUp()
        self.lp = LoadParm(filename_for_non_global_lp=os.environ["SERVERCONFFILE"])
        self.samdb = SamDB(
            url=os.path.join(self.lp.get("private dir"), "sam.ldb"),
            lp=self.lp,
            session_info=system_session(self.lp),
        )
        self.base = self.samdb.get_default_basedn()
        self.ntds = ldb.Dn(self.samdb, self.samdb.get_dsServiceName())
        self.server = self.ntds.parent()
        self.account = self.samdb.search(
            base=self.server, scope=ldb.SCOPE_BASE, attrs=["serverReference"]
        )[0]["serverReference"][0].decode("utf-8")
        self.global_settings = f"CN=DFSR-GlobalSettings,CN=System,{self.base}"
        self.local_settings = f"CN=DFSR-LocalSettings,{self.account}"
        self.suffix = uuid.uuid4().hex[:8]
        try:
            self.samdb.search(base=self.local_settings, scope=ldb.SCOPE_BASE, attrs=[])
        except ldb.LdbError as error:
            if error.args[0] != ldb.ERR_NO_SUCH_OBJECT:
                raise
            self.add_object(self.local_settings, "msDFSR-LocalSettings")

    def add_object(self, dn, object_class, **attrs):
        controls = ["relax:0"] if object_class == "nTDSDSA" else []
        self.samdb.add({"dn": dn, "objectClass": object_class, **attrs}, controls=controls)
        self.addCleanup(self.samdb.delete, dn, controls=controls)
        return dn

    def guid(self, dn):
        return self.samdb.search(base=dn, scope=ldb.SCOPE_BASE, attrs=["objectGUID"])[0]["objectGUID"][0]

    def replace(self, dn, attr, value):
        msg = ldb.Message(ldb.Dn(self.samdb, dn))
        msg[attr] = ldb.MessageElement(value, ldb.FLAG_MOD_REPLACE, attr)
        self.samdb.modify(msg)

    def machine(self, prefix, *, controller=False):
        name = f"{prefix}{self.suffix}"
        password = f"R3plica!{uuid.uuid4().hex}"
        container = "OU=Domain Controllers" if controller else "CN=Computers"
        flags = UF_SERVER_TRUST_ACCOUNT if controller else UF_WORKSTATION_TRUST_ACCOUNT
        account = self.add_object(
            f"CN={name},{container},{self.base}",
            "computer",
            sAMAccountName=name + "$",
            userAccountControl=str(flags),
            unicodePwd=f'"{password}"'.encode("utf-16-le"),
        )
        creds = Credentials()
        creds.guess(self.lp)
        creds.set_username(name + "$")
        creds.set_password(password)
        creds.set_kerberos_state(DONT_USE_KERBEROS)
        return account, creds

    def bind(self, creds, protection="seal"):
        binding = f"ncacn_ip_tcp:{os.environ['SERVER_IP']}[{protection},ntlm]"
        return frstrans.frstrans(binding, lp_ctx=self.lp, credentials=creds)

    def member(self, topology, name, account):
        return self.add_object(f"CN={name},{topology}", "msDFSR-Member",
                               **{"msDFSR-ComputerReference": account})

    def subscribe(self, group, member, folder, root=None):
        group_ref = {"msDFSR-ReplicationGroupGuid": self.guid(group)}
        subscriber = self.add_object(
            f"CN=Test-{self.suffix},{self.local_settings}", "msDFSR-Subscriber",
            **group_ref, **{"msDFSR-MemberReference": member},
        )
        return self.add_object(
            f"CN=Folder,{subscriber}", "msDFSR-Subscription", **group_ref,
            **{"msDFSR-ContentSetGuid": self.guid(folder), "msDFSR-Enabled": "TRUE",
               "msDFSR-RootPath": root or self.lp.get("path", "sysvol")},
        )

    def assertConnectivity(self, conn, group, link, status=0):
        self.assertEqual((status,), struct.unpack("<I", conn.request(0, group + link)))

    def assertEstablishConnection(self, conn, group, link, status=0, version=0x50004):
        payload = group + link + struct.pack("<II", version, 0)
        self.assertEqual((frstrans.FRSTRANS_PROTOCOL_VERSION_W2K3R2, 0, status),
                         struct.unpack("<III", conn.request(1, payload)))

    def assertEstablishSession(self, conn, link, folder, status=0):
        self.assertEqual((status,), struct.unpack("<I", conn.request(2, link + folder)))

    def make_file_group(self, root=None):
        receiver, creds = self.machine("DFSRF")
        _, outsider = self.machine("DFSRX")
        group = self.add_object(f"CN=Test-{self.suffix},{self.global_settings}",
                                "msDFSR-ReplicationGroup", **{"msDFSR-ReplicationGroupType": "0"})
        content = self.add_object(f"CN=Content,{group}", "msDFSR-Content")
        folder = self.add_object(f"CN=Folder,{content}", "msDFSR-ContentSet")
        topology = self.add_object(f"CN=Topology,{group}", "msDFSR-Topology")
        source = self.member(topology, "Source", self.account)
        target = self.member(topology, "Target", receiver)
        link = self.add_object(f"CN=Incoming,{target}", "msDFSR-Connection",
                               fromServer=source, **{"msDFSR-Enabled": "TRUE"})
        subscription = self.subscribe(group, source, folder, root=root)
        group_id, link_id, folder_id = (self.guid(dn) for dn in (group, link, folder))
        return creds, outsider, group_id, link_id, folder_id, link, subscription

    def test_file_group(self):
        creds, outsider, group_id, link_id, folder_id, link, subscription = self.make_file_group()
        invalid_connection = frstrans.FRS_ERROR_CONNECTION_INVALID

        conn = self.bind(creds)
        self.assertConnectivity(conn, group_id, link_id)
        self.assertConnectivity(self.bind(outsider), group_id, link_id, invalid_connection)
        self.assertConnectivity(conn, uuid.uuid4().bytes_le, link_id, invalid_connection)
        self.assertEstablishSession(conn, link_id, folder_id, invalid_connection)
        self.assertEstablishConnection(conn, group_id, link_id,
                                       frstrans.FRS_ERROR_INCOMPATIBLE_VERSION, version=0x50001)
        self.assertEstablishConnection(conn, group_id, link_id)
        self.assertEstablishSession(conn, link_id, uuid.uuid4().bytes_le, werror.WERR_NOT_FOUND)
        self.assertEstablishSession(conn, link_id, folder_id)
        self.replace(subscription, "msDFSR-ReadOnly", "TRUE")
        self.assertEstablishSession(conn, link_id, folder_id, frstrans.FRS_ERROR_CONTENTSET_READ_ONLY)
        self.replace(link, "msDFSR-Enabled", "FALSE")
        self.assertEstablishSession(conn, link_id, folder_id, invalid_connection)
        self.replace(link, "msDFSR-Enabled", "TRUE")
        self.assertEstablishSession(conn, link_id, folder_id, invalid_connection)
        with self.assertRaises(samba.NTSTATUSError) as error:
            self.assertConnectivity(self.bind(creds, "sign"), group_id, link_id)
        self.assertEqual(ntstatus.NT_STATUS_ACCESS_DENIED, error.exception.args[0])

        with self.assertRaises(samba.NTSTATUSError) as error:
            conn.request(0x0e, b"")  # Reserved in MS-FRS2.
        self.assertEqual(ntstatus.NT_STATUS_RPC_PROCNUM_OUT_OF_RANGE, error.exception.args[0])

    def test_sysvol_group(self):
        peer, creds = self.machine("DFSRD", controller=True)
        _, outsider = self.machine("DFSRY")
        group = f"CN=Domain System Volume,{self.global_settings}"
        topology = f"CN=Topology,{group}"
        source = self.member(topology, f"Source-{self.suffix}", self.account)
        folder = self.add_object(f"CN=Test-{self.suffix},CN=Content,{group}", "msDFSR-ContentSet")
        self.subscribe(group, source, folder)
        server = self.add_object(f"CN=DFSR-{self.suffix},{self.server.parent()}",
                                 "server", serverReference=peer)
        ntds = self.add_object(f"CN=NTDS Settings,{server}", "nTDSDSA",
                               dMDLocation=str(self.samdb.get_schema_basedn()))
        link = self.add_object(f"CN=Incoming,{ntds}", "nTDSConnection",
                               enabledConnection="TRUE", options="0", fromServer=str(self.ntds))
        group_id, link_id, folder_id = (self.guid(dn) for dn in (group, link, folder))
        invalid_connection = frstrans.FRS_ERROR_CONNECTION_INVALID

        conn = self.bind(creds)
        self.assertConnectivity(conn, group_id, link_id)
        self.assertConnectivity(self.bind(outsider), group_id, link_id, invalid_connection)
        self.assertEstablishConnection(conn, group_id, link_id)
        self.assertEstablishSession(conn, link_id, folder_id)
        self.replace(link, "enabledConnection", "FALSE")
        self.assertEstablishSession(conn, link_id, folder_id, invalid_connection)

    @staticmethod
    def from_wire_guid(blob):
        return misc.GUID(str(uuid.UUID(bytes_le=blob)))

    def request_vector(self, conn, link, folder, sequence, generation=None):
        change = (frstrans.FRSTRANS_VERSION_CHANGE_ALL if generation is None
                  else frstrans.FRSTRANS_VERSION_CHANGE_NOTIFY)
        conn.RequestVersionVector(sequence, link, folder,
                                  frstrans.FRSTRANS_VERSION_REQUEST_NORMAL_SYNC,
                                  change, generation or 0)
        poll = conn.AsyncPoll(link)
        self.assertEqual(poll.sequence_number, sequence)
        self.assertEqual(poll.status[0], 0, poll.status)
        return poll.response

    def updates(self, conn, link, folder, vector, low=0, credits=256,
                hash_requested=False):
        diff = frstrans.VersionVector()
        diff.db_guid = vector.db_guid
        diff.low = low
        diff.high = vector.high
        return conn.RequestUpdates(link, folder, credits, hash_requested,
                                   frstrans.FRSTRANS_UPDATE_REQUEST_ALL, [diff])

    def test_version_journal(self):
        root = Path(self.lp.get("path", "dfsr-source"))
        root.mkdir()
        self.addCleanup(shutil.rmtree, root)
        notes = root / "notes"
        notes.mkdir()
        report = notes / "report.txt"
        report.write_bytes(b"v1")
        gone = root / "gone.dat"
        gone.write_bytes(b"delete me")
        (root / "filtered.tmp").write_bytes(b"ignored by file filter")
        (root / "DfsrPrivate").mkdir()
        (root / "DfsrPrivate" / "hidden").write_bytes(b"ignored private file")
        (root / "symlink").symlink_to(report)
        creds, _, group_id, link_id, folder_id, _, _ = self.make_file_group(str(root))
        conn = self.bind(creds)
        self.assertEstablishConnection(conn, group_id, link_id)
        self.assertEstablishSession(conn, link_id, folder_id)

        group, link, folder = map(self.from_wire_guid, (group_id, link_id, folder_id))
        journal_path = Path(self.lp.get("private dir")) / f"dfsr-{group}-{folder}.tdb"
        self.addCleanup(journal_path.unlink, missing_ok=True)
        version = self.request_vector(conn, link, folder, 1)
        self.assertEqual(version.version_vector_count, 1)
        initial = version.version_vector[0]
        self.assertEqual(initial.high, version.vv_generation)

        first, page_status, cursor_db, cursor = self.updates(conn, link, folder, initial, credits=1)
        self.assertEqual(len(first), 1)
        self.assertEqual(page_status, frstrans.FRSTRANS_UPDATE_STATUS_MORE)
        self.assertEqual(str(cursor_db), str(initial.db_guid))

        # Even if the source changes, the rest of the batch uses the advertised snapshot.
        report.write_bytes(b"v2 with a different size")
        gone.unlink()
        (root / "added.dat").write_bytes(b"new")
        later, page_status, _, _ = self.updates(conn, link, folder, initial, low=cursor)
        self.assertEqual(page_status, frstrans.FRSTRANS_UPDATE_STATUS_DONE)
        original = {entry.name: entry for entry in first + later}
        self.assertEqual(set(original), {"", "notes", "report.txt", "gone.dat"})
        self.assertEqual(original[""].uid_version, 1)
        self.assertTrue(all(item.uid_version >= 9 for name, item in original.items() if name))
        self.assertEqual(original["notes"].parent_version, 1)
        self.assertEqual(original["report.txt"].parent_version, original["notes"].uid_version)

        notice = self.request_vector(conn, link, folder, 2, generation=initial.high)
        self.assertGreater(notice.vv_generation, initial.high)
        self.assertEqual(notice.version_vector_count, 0)
        version = self.request_vector(conn, link, folder, 3)
        latest = version.version_vector[0]
        self.assertEqual(str(initial.db_guid), str(latest.db_guid))
        self.assertEqual(notice.vv_generation, latest.high)

        changes, page_status, _, _ = self.updates(conn, link, folder, latest, low=initial.high)
        self.assertEqual(page_status, frstrans.FRSTRANS_UPDATE_STATUS_DONE)
        self.assertEqual(changes[0].name, "gone.dat")
        self.assertFalse(changes[0].present)
        self.assertEqual(changes[0].uid_version, original["gone.dat"].uid_version)
        self.assertGreater(changes[0].clock, original["gone.dat"].clock)
        new = {entry.name: entry for entry in changes}
        self.assertTrue(new["added.dat"].present)
        self.assertEqual(new["report.txt"].uid_version, original["report.txt"].uid_version)
        self.assertGreater(new["report.txt"].gsvn_version, original["report.txt"].gsvn_version)

        # A fresh RPC association reads the same persisted versions and database ID.
        conn = self.bind(creds)
        self.assertEstablishConnection(conn, group_id, link_id)
        self.assertEstablishSession(conn, link_id, folder_id)
        version = self.request_vector(conn, link, folder, 1)
        self.assertEqual(str(version.version_vector[0].db_guid), str(latest.db_guid))
        self.assertEqual(version.vv_generation, latest.high)

        reloaded, _, _, _ = self.updates(conn, link, folder, latest, low=initial.high)
        tombstone, = [u for u in reloaded if u.name == "gone.dat"]
        self.assertEqual((tombstone.gsvn_version, tombstone.clock),
                         (changes[0].gsvn_version, changes[0].clock))

    def test_imported_file_has_one_uid_across_local_and_remote_edits(self):
        root = Path(self.lp.get("path", "dfsr-source"))
        root.mkdir()
        self.addCleanup(shutil.rmtree, root)
        creds, _, group_id, link_id, folder_id, _, _ = self.make_file_group(str(root))
        group, link, folder = map(self.from_wire_guid, (group_id, link_id, folder_id))
        conn = self.bind(creds)
        self.assertEstablishConnection(conn, group_id, link_id)
        self.assertEstablishSession(conn, link_id, folder_id)
        local_db = self.request_vector(conn, link, folder, 1).version_vector[0].db_guid
        state = tempfile.TemporaryDirectory()
        self.addCleanup(state.cleanup)
        with patch.object(frstrans, "frstrans"):
            client = DFSRReplicationClient("", self.lp, None, root, None, Path(state.name) / "state")
        self.addCleanup(client.close)
        path = client._journal_path(group, folder)
        self.addCleanup(Path(path).unlink, missing_ok=True)
        client._record_path((str(folder), 1), str(folder), "", client._local_file_id(root.stat()))
        client.db.commit()
        client._apply_metadata = lambda *_: None
        remote = misc.GUID(str(uuid.uuid4()))
        update = frstrans.Update()
        update.uid_db_guid = update.gsvn_db_guid = remote
        update.uid_version = update.gsvn_version = 42
        update.fence = 3
        update.present, update.attributes = True, 32
        update.content_set_guid = update.parent_db_guid = folder
        update.parent_version, update.name = 1, "from-peer"
        target = root / update.name

        def download(record, connection, stream, require_version=False):
            self.assertTrue(require_version)
            stream.write(str(record.gsvn_version).encode())
            return {"attributes": 32}

        client._download = download
        for sequence, version in enumerate((42, 53), start=2):
            update.gsvn_version = version
            client._apply_update(update, link, path)
            vectors = self.request_vector(conn, link, folder, sequence).version_vector
            rows = [u for v in vectors for u in self.updates(conn, link, folder, v)[0]
                    if u.name == update.name]
            self.assertEqual([(u.uid_db_guid, u.uid_version, u.gsvn_db_guid, u.gsvn_version,
                               u.present) for u in rows], [(remote, 42, remote, version, True)])
            self.assertEqual(target.read_bytes(), str(version).encode())

        target.write_bytes(b"locally edited on the receiving member")
        vectors = self.request_vector(conn, link, folder, 4).version_vector
        rows = [u for v in vectors for u in self.updates(conn, link, folder, v)[0]
                if u.name == update.name]
        edit, = rows
        self.assertEqual((edit.uid_db_guid, edit.uid_version, edit.gsvn_db_guid, edit.fence),
                         (remote, 42, local_db, 3))
        client.conn = conn
        records = client._live_records(link, folder)
        self.assertEqual(records[(str(remote), 42)], (str(local_db), edit.gsvn_version))
        self.assertEqual(len(records), 2)
        target.unlink()
        vectors = self.request_vector(conn, link, folder, 6).version_vector
        removed, = [u for v in vectors for u in self.updates(conn, link, folder, v)[0]
                    if u.name == update.name]
        self.assertEqual((removed.uid_db_guid, removed.uid_version, removed.present, removed.fence),
                         (remote, 42, False, 3))

    def test_imported_parent_uid_including_legacy_catalog(self):
        root = Path(self.lp.get("path", "dfsr-source"))
        root.mkdir()
        self.addCleanup(shutil.rmtree, root)
        creds, _, group_id, link_id, folder_id, _, _ = self.make_file_group(str(root))
        group, link, folder = map(self.from_wire_guid, (group_id, link_id, folder_id))
        conn = self.bind(creds)
        self.assertEstablishConnection(conn, group_id, link_id)
        self.assertEstablishSession(conn, link_id, folder_id)
        self.request_vector(conn, link, folder, 1)
        state = tempfile.TemporaryDirectory()
        self.addCleanup(state.cleanup)
        with patch.object(frstrans, "frstrans"):
            client = DFSRReplicationClient("", self.lp, None, root, None, Path(state.name) / "state")
        self.addCleanup(client.close)
        path = client._journal_path(group, folder)
        self.addCleanup(Path(path).unlink, missing_ok=True)
        client._record_path((str(folder), 1), str(folder), "", client._local_file_id(root.stat()))
        client.db.commit()
        client._apply_metadata = lambda *_: None
        client._download = lambda *_args, **_kwargs: {"attributes": 16}
        remote = misc.GUID(str(uuid.uuid4()))
        update = frstrans.Update()
        update.content_set_guid = update.parent_db_guid = folder
        update.uid_db_guid = update.gsvn_db_guid = remote
        update.uid_version = update.gsvn_version = 52
        update.parent_version, update.name = 1, "from-windows"
        update.present, update.attributes = True, 16
        client._apply_update(update, link, path)
        (root / update.name / "new.bin").write_bytes(b"new")
        legacy = root / "legacy"
        legacy.mkdir()
        client._record_path((str(remote), 53), str(folder), "legacy", client._local_file_id(legacy.stat()))
        client.db.commit()
        (legacy / "older.bin").write_bytes(b"older")

        def rows(seq):
            vector = self.request_vector(conn, link, folder, seq)
            return {u.name: u for u in conn.RequestUpdates(link, folder, 256, False,
                    frstrans.FRSTRANS_UPDATE_REQUEST_ALL, vector.version_vector)[0]}

        initial = rows(2)
        self.assertEqual((remote, 52), (initial["new.bin"].parent_db_guid, initial["new.bin"].parent_version))
        client._bind_legacy_directories(group, folder, client._outbound_journal(group, folder))
        migrated = rows(3)
        self.assertEqual((remote, 53), (migrated["legacy"].uid_db_guid, migrated["legacy"].uid_version))
        self.assertEqual((remote, 53), (migrated["older.bin"].parent_db_guid, migrated["older.bin"].parent_version))
        self.assertGreater(migrated["older.bin"].gsvn_version, initial["older.bin"].gsvn_version)
        self.assertEqual(migrated["older.bin"].uid_version, initial["older.bin"].uid_version)

    def test_peer_moves_local_uid_and_reuses_its_name(self):
        root = Path(self.lp.get("path", "dfsr-source"))
        root.mkdir()
        self.addCleanup(shutil.rmtree, root)
        source, parent = root / "data.bin", root / "archive"
        source.write_bytes(b"original")
        inode = source.stat().st_ino
        parent.mkdir()
        creds, _, group_id, link_id, folder_id, _, _ = self.make_file_group(str(root))
        group, link, folder = map(self.from_wire_guid, (group_id, link_id, folder_id))
        conn = self.bind(creds)
        self.assertEstablishConnection(conn, group_id, link_id)
        self.assertEstablishSession(conn, link_id, folder_id)
        local = self.request_vector(conn, link, folder, 1).version_vector[0]
        rows = {u.name: u for u in self.updates(conn, link, folder, local)[0]}
        moved = rows[source.name]
        remote = misc.GUID(str(uuid.uuid4()))
        moved.gsvn_db_guid, moved.gsvn_version = remote, 51
        moved.parent_db_guid, moved.parent_version = local.db_guid, rows[parent.name].uid_version
        replacement = frstrans.Update()
        replacement.uid_db_guid = replacement.gsvn_db_guid = remote
        replacement.uid_version = replacement.gsvn_version = 52
        replacement.content_set_guid = replacement.parent_db_guid = folder
        replacement.parent_version, replacement.name = 1, source.name
        replacement.present, replacement.attributes = True, 32
        vector = frstrans.VersionVector()
        vector.db_guid, vector.low, vector.high = remote, 50, 52

        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        with patch.object(frstrans, "frstrans"):
            client = DFSRReplicationClient("", self.lp, None, root, None, Path(work.name) / "state")
        self.addCleanup(client.close)
        self.addCleanup(Path(client._journal_path(group, folder)).unlink, missing_ok=True)
        client._record_path((str(folder), 1), str(folder), "", client._local_file_id(root.stat()))
        client.db.commit()
        client._version_vector = lambda *_: [local, vector]
        client._live_records = lambda *_: {
            (str(u.uid_db_guid), u.uid_version): (str(remote), u.gsvn_version)
            for u in (moved, replacement)}
        client._peer_record = lambda *_: moved
        # Windows can return only the creation in its incremental reply.
        client._update_pages = lambda c, f, v, low: [([replacement], 52)] if v.db_guid == remote else []
        client._apply_metadata = lambda *_: None

        def download(update, connection, stream, require_version=False):
            self.assertTrue(require_version)
            stream.write(b"original" if update.uid_db_guid == local.db_guid else b"replacement")
            return {"attributes": 32}

        client._download = download
        self.assertEqual(client.sync_once(group, link, folder), 2)
        self.assertEqual((parent / source.name).stat().st_ino, inode)
        self.assertEqual((parent / source.name).read_bytes(), b"original")
        self.assertEqual(source.read_bytes(), b"replacement")
        versions = self.request_vector(conn, link, folder, 2).version_vector
        files = [(u.uid_db_guid, u.uid_version, u.parent_version, u.gsvn_db_guid, u.gsvn_version)
                 for v in versions for u in self.updates(conn, link, folder, v, low=v.low)[0]
                 if u.name == source.name and u.present]
        self.assertCountEqual(files, [(local.db_guid, moved.uid_version, moved.parent_version, remote, 51),
                                      (remote, 52, 1, remote, 52)])

    def test_peer_moves_directory_and_omits_replacement_from_updates(self):
        root = Path(self.lp.get("path", "dfsr-source"))
        src, dst = root / "tree", root / "moved"
        (src / "sub").mkdir(parents=True)
        self.addCleanup(shutil.rmtree, root)
        (src / "sub" / "data").write_bytes(b"original")
        levels = (Path("."), Path("sub"), Path("sub/data"))
        inodes = [(src / p).stat().st_ino for p in levels]
        creds, _, group_id, link_id, folder_id, _, _ = self.make_file_group(str(root))
        group, link, folder = map(self.from_wire_guid, (group_id, link_id, folder_id))
        conn = self.bind(creds)
        self.assertEstablishConnection(conn, group_id, link_id)
        self.assertEstablishSession(conn, link_id, folder_id)
        local = self.request_vector(conn, link, folder, 1).version_vector[0]
        original = {u.name: u for u in self.updates(conn, link, folder, local)[0]}
        moved = original[src.name]
        remote = misc.GUID(str(uuid.uuid4()))
        moved.name, moved.gsvn_db_guid, moved.gsvn_version = dst.name, remote, 50
        indexed = {(str(u.uid_db_guid), u.uid_version): u for u in original.values()}
        for i, name in enumerate((src.name, "sub", "data"), 51):
            u = frstrans.Update()
            u.name, u.present, u.attributes = name, True, 32 if i == 53 else 16
            u.content_set_guid = folder
            u.uid_db_guid = u.gsvn_db_guid = remote
            u.uid_version = u.gsvn_version = i
            u.parent_db_guid, u.parent_version = (folder, 1) if i == 51 else (remote, i - 1)
            indexed[str(remote), i] = u
        vector = frstrans.VersionVector()
        vector.db_guid, vector.low, vector.high = remote, 49, 53
        state = tempfile.TemporaryDirectory()
        self.addCleanup(state.cleanup)
        with patch.object(frstrans, "frstrans"):
            client = DFSRReplicationClient("", self.lp, None, root, None, Path(state.name) / "state")
        self.addCleanup(client.close)
        self.addCleanup(Path(client._journal_path(group, folder)).unlink, missing_ok=True)
        client._version_vector = lambda *_: [local, vector]
        client._live_records = lambda *_: {uid: (str(u.gsvn_db_guid), u.gsvn_version)
                                           for uid, u in indexed.items()}
        client._peer_record = lambda c, f, uid, v: indexed[uid]
        client._update_pages = lambda *_: []
        client._apply_metadata = lambda *_: None
        # Even a fully checkpointed vector must allow omitted live records.
        client._record_received_range(str(remote), 0, 53)

        def download(update, connection, stream, require_version=False):
            self.assertTrue(require_version)
            if stream is not None:
                stream.write(b"replacement")
            return {"attributes": update.attributes}

        client._download = download
        # Simulate a crash after file installation and before its SQLite commit.
        record = client._record_path

        def interrupt(uid, *args, **kwargs):
            if uid == (str(remote), 53):
                raise OSError("interrupted commit")
            return record(uid, *args, **kwargs)

        with patch.object(client, "_record_path", side_effect=interrupt):
            with self.assertRaisesRegex(OSError, "interrupted commit"):
                client.sync_once(group, link, folder)
        installed = (src / "sub/data").stat().st_ino
        client.sync_once(group, link, folder)
        self.assertEqual(client.sync_once(group, link, folder), 0)
        self.assertEqual([(dst / p).stat().st_ino for p in levels], inodes)
        self.assertEqual((dst / "sub/data").read_bytes(), b"original")
        self.assertEqual((src / "sub/data").read_bytes(), b"replacement")
        self.assertEqual((src / "sub/data").stat().st_ino, installed)
        bindings = {(guid, vsn): path for guid, vsn, path in client.db.execute(
            "SELECT uid_db_guid,uid_version,path FROM entries WHERE present=1")}
        for i, p in enumerate(levels):
            old = original[(src / p).name]
            self.assertEqual(bindings[str(old.uid_db_guid), old.uid_version], str(dst.relative_to(root) / p))
            self.assertEqual(bindings[str(remote), 51 + i], str(src.relative_to(root) / p))

    def test_same_uid_winner_keeps_its_gvsn(self):
        root = Path(self.lp.get("path", "dfsr-source"))
        root.mkdir()
        self.addCleanup(shutil.rmtree, root)
        path = root / "shared.bin"
        path.write_bytes(b"local edit")
        creds, _, group_id, link_id, folder_id, _, _ = self.make_file_group(str(root))
        group, link, folder = map(self.from_wire_guid, (group_id, link_id, folder_id))
        conn = self.bind(creds)
        self.assertEstablishConnection(conn, group_id, link_id)
        self.assertEstablishSession(conn, link_id, folder_id)
        vector = self.request_vector(conn, link, folder, 1).version_vector[0]
        updates, _, _, _ = self.updates(conn, link, folder, vector)
        winner = next(u for u in updates if u.name == path.name)
        uid = (str(winner.uid_db_guid), winner.uid_version)
        local_version = winner.gsvn_version
        winner.gsvn_db_guid, winner.gsvn_version = misc.GUID(str(uuid.uuid4())), 71
        version = (str(winner.gsvn_db_guid), winner.gsvn_version)
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        with patch.object(frstrans, "frstrans"):
            client = DFSRReplicationClient("", self.lp, None, root, None, Path(work.name) / "state")
        self.addCleanup(client.close)
        self.addCleanup(Path(client._journal_path(group, folder)).unlink, missing_ok=True)
        client._live_records = lambda *_: {uid: version}
        client._peer_record = lambda *_: winner
        client._apply_metadata = lambda *_: None

        def download(update, connection, stream, require_version=False):
            self.assertTrue(require_version)
            stream.write(b"peer edit")
            return {"attributes": 0}

        client._download = download
        journal = client._outbound_journal(group, folder)
        vector.low = local_version  # The peer has not acknowledged this edit.
        self.assertEqual(client._resolve_conflicts(group, link, folder, [vector], journal), 0)
        self.assertEqual(path.read_bytes(), b"local edit")
        vector.low = 0
        with patch("samba.dfsr.os.replace", side_effect=OSError("interrupted publication")):
            with self.assertRaises(OSError):
                client._resolve_conflicts(group, link, folder, [vector], journal)
        self.assertEqual(path.read_bytes(), b"local edit")
        self.assertEqual(client._resolve_conflicts(group, link, folder, [vector], journal), 1)
        self.assertEqual(path.read_bytes(), b"peer edit")
        archive = root / "DfsrPrivate" / "ConflictAndDeleted" / f"{uid[0]}-v{local_version}"
        self.assertEqual((archive / path.name).read_bytes(), b"local edit")

        advertised = self.request_vector(conn, link, folder, 2)
        remote = next(v for v in advertised.version_vector if v.db_guid == winner.gsvn_db_guid)
        self.assertEqual((remote.low, remote.high), (70, 71))
        updates, _, _, _ = self.updates(conn, link, folder, remote, low=remote.low)
        self.assertEqual([(str(u.uid_db_guid), u.uid_version, u.gsvn_version) for u in updates],
                         [(*uid, 71)])
        client.conn = conn
        self.assertEqual(DFSRReplicationClient._live_records(client, link, folder)[uid], version)
        journal = client._outbound_journal(group, folder)
        self.assertEqual(client._resolve_conflicts(group, link, folder, [vector], journal), 0)
        path.write_bytes(b"another local edit")
        latest = self.request_vector(conn, link, folder, 4)
        self.assertEqual([(v.low, v.high) for v in latest.version_vector
                          if v.db_guid == winner.gsvn_db_guid], [(70, 71)])
        local = next(v for v in latest.version_vector if str(v.db_guid) == uid[0])
        updates, _, _, _ = self.updates(conn, link, folder, local, low=local_version)
        edit = next(u for u in updates if u.name == path.name)
        self.assertEqual((str(edit.uid_db_guid), edit.uid_version), uid)
        self.assertEqual(str(edit.gsvn_db_guid), uid[0])
        self.assertGreater(edit.gsvn_version, local_version)

        # The next installed update disappears before an outbound scan sees
        # its inode. Its GVSN is still known; the intervening GVSN is not.
        winner.gsvn_version = 73
        version = (str(winner.gsvn_db_guid), 73)
        journal = client._outbound_journal(group, folder)
        self.assertEqual(client._resolve_conflicts(group, link, folder, [local], journal), 1)
        path.unlink()
        latest = self.request_vector(conn, link, folder, 5)
        self.assertEqual([(v.low, v.high) for v in latest.version_vector
                          if v.db_guid == winner.gsvn_db_guid], [(70, 71), (72, 73)])

    def test_delete_edit_conflicts_preserve_peer_versions(self):
        root = Path(self.lp.get("path", "dfsr-source"))
        root.mkdir()
        self.addCleanup(shutil.rmtree, root)
        deleted, restored = root / "delete.bin", root / "restore.bin"
        for path in (deleted, restored):
            path.write_bytes(b"baseline")
        creds, _, group_id, link_id, folder_id, _, _ = self.make_file_group(str(root))
        group, link, folder = map(self.from_wire_guid, (group_id, link_id, folder_id))
        conn = self.bind(creds)
        self.assertEstablishConnection(conn, group_id, link_id)
        self.assertEstablishSession(conn, link_id, folder_id)
        vector = self.request_vector(conn, link, folder, 1).version_vector[0]
        updates, _, _, _ = self.updates(conn, link, folder, vector)
        winners = {u.name: u for u in updates if u.name in (deleted.name, restored.name)}
        deleted.write_bytes(b"losing local edit")
        restored.unlink()
        local = self.request_vector(conn, link, folder, 2).version_vector[0]
        remote = frstrans.VersionVector()
        remote.db_guid, remote.low, remote.high = misc.GUID(str(uuid.uuid4())), 90, 94
        for name, present, vsn in ((deleted.name, False, 91), (restored.name, True, 94)):
            u = winners[name]
            u.present, u.gsvn_db_guid, u.gsvn_version = present, remote.db_guid, vsn
        peer = {(str(u.uid_db_guid), u.uid_version): u for u in winners.values()}
        with tempfile.TemporaryDirectory() as work, patch.object(frstrans, "frstrans"):
            client = DFSRReplicationClient("", self.lp, None, root, None, Path(work) / "state")
            self.addCleanup(client.close)
            self.addCleanup(Path(client._journal_path(group, folder)).unlink, missing_ok=True)
            client._live_records = lambda *_: {uid: (str(u.gsvn_db_guid), u.gsvn_version)
                                                for uid, u in peer.items() if u.present}
            client._peer_record = lambda c, f, uid, version: peer[uid]
            client._apply_metadata = lambda *_: None

            def download(update, connection, stream, require_version=False):
                self.assertTrue(require_version)
                stream.write(b"winning remote edit")
                return {"attributes": 0}

            client._download = download
            journal = client._outbound_journal(group, folder)
            self.assertEqual(client._resolve_conflicts(group, link, folder, [local, remote], journal), 2)
            self.assertFalse(deleted.exists())
            self.assertEqual(restored.read_bytes(), b"winning remote edit")
            preserved, = (root / "DfsrPrivate" / "ConflictAndDeleted").rglob(deleted.name)
            self.assertEqual(preserved.read_bytes(), b"losing local edit")
            for sequence in (3, 4):
                advertised = self.request_vector(conn, link, folder, sequence)
                self.assertTrue(any(v.db_guid == remote.db_guid for v in advertised.version_vector))
                updates, _, _, _ = self.updates(conn, link, folder, remote, low=remote.low)
                self.assertEqual({(u.name, u.present, u.uid_version, u.gsvn_version, u.clock) for u in updates},
                                 {(u.name, u.present, u.uid_version, u.gsvn_version, u.clock) for u in peer.values()})
            journal = client._outbound_journal(group, folder)
            self.assertEqual(client._resolve_conflicts(group, link, folder, [local, remote], journal), 0)
            # Simulate upgrading an existing snapshot just after its installed
            # file disappears. No scan on the new server has seen it alive.
            db = tdb.Tdb(client._journal_path(group, folder), 0, tdb.DEFAULT, os.O_RDWR)
            try:
                if b"known_versions\0" in db:
                    del db[b"known_versions\0"]
            finally:
                db.close()
            deleted.write_bytes(b"new generation")
            restored.unlink()
            vectors = self.request_vector(conn, link, folder, 5).version_vector
            self.assertEqual([(v.low, v.high) for v in vectors if v.db_guid == remote.db_guid],
                             [(90, 91), (93, 94)])
            current, _, _, _ = self.updates(conn, link, folder, remote, low=remote.low)
            self.assertEqual([u.gsvn_version for u in current], [91])
            new_local = next(v for v in vectors if v.db_guid == local.db_guid)
            updates, _, _, _ = self.updates(conn, link, folder, new_local, low=local.high)
            created, = [u for u in updates if u.name == deleted.name and u.present]
            removed, = [u for u in updates if u.name == restored.name and not u.present]
            self.assertNotEqual(created.uid_version, winners[deleted.name].uid_version)
            self.assertEqual(removed.uid_version, winners[restored.name].uid_version)
            client._live_records = lambda *_: {
                (str(created.uid_db_guid), created.uid_version):
                    (str(created.gsvn_db_guid), created.gsvn_version)}
            journal = client._outbound_journal(group, folder)
            self.assertEqual(client._resolve_conflicts(group, link, folder, vectors, journal), 0)
            self.assertEqual(client.db.execute("SELECT present FROM entries WHERE uid_db_guid=? "
                                               "AND uid_version=?", (str(removed.uid_db_guid),
                                                                     removed.uid_version)).fetchone(), (0,))

    def test_outbound_file_rename(self):
        root = Path(self.lp.get("path", "dfsr-source"))
        root.mkdir()
        self.addCleanup(shutil.rmtree, root)
        source = root / "source.bin"
        source.write_bytes(b"original")
        nested = root / "nested"
        nested.mkdir()
        creds, _, group_id, link_id, folder_id, _, _ = self.make_file_group(str(root))
        group, link, folder = map(self.from_wire_guid, (group_id, link_id, folder_id))
        journal = Path(self.lp.get("private dir")) / f"dfsr-{group}-{folder}.tdb"
        self.addCleanup(journal.unlink, missing_ok=True)
        conn = self.bind(creds)
        self.assertEstablishConnection(conn, group_id, link_id)
        self.assertEstablishSession(conn, link_id, folder_id)
        initial = self.request_vector(conn, link, folder, 1).version_vector[0]
        original = {u.name: u for u in self.updates(conn, link, folder, initial)[0]}

        # The original journal contained only the snapshot. Its first scan
        # after upgrading must learn identities without publishing new versions.
        db = tdb.Tdb(str(journal), 0, tdb.DEFAULT, os.O_RDWR)
        try:
            for key in list(db.keys()):
                if key != b"snapshot\0":
                    del db[key]
        finally:
            db.close()
        upgraded = self.request_vector(conn, link, folder, 2).version_vector[0]
        self.assertEqual(upgraded.high, initial.high)

        moved = nested / "moved.bin"
        source.rename(moved)
        source.write_bytes(b"replacement")
        waiting = self.request_vector(conn, link, folder, 3)
        moves = conn.RequestUpdates(link, folder, 256, False,
                                    frstrans.FRSTRANS_UPDATE_REQUEST_ALL,
                                    waiting.version_vector)[0]
        self.assertNotIn(source.name, {u.name for u in moves})
        self.acknowledge_moves(conn, link, folder, waiting, 4)
        latest = self.request_vector(conn, link, folder, 5).version_vector[0]
        changes = self.updates(conn, link, folder, latest, low=initial.high)[0]
        old = original[source.name]
        same_uid = [u for u in changes if (u.uid_db_guid, u.uid_version) ==
                    (old.uid_db_guid, old.uid_version)]
        self.assertEqual(len(same_uid), 1)
        renamed, = same_uid
        self.assertTrue(renamed.present)
        self.assertEqual(renamed.name, moved.name)
        self.assertEqual(renamed.parent_version, original[nested.name].uid_version)
        self.assertEqual(renamed.create_time, old.create_time)
        self.assertGreater(renamed.gsvn_version, old.gsvn_version)
        replacement, = [u for u in changes if u.name == source.name]
        self.assertTrue(replacement.present)
        self.assertNotEqual(replacement.uid_version, old.uid_version)

        # A second hard link is a separate replicated name; adding it must
        # neither move the existing UID nor take the replacement file's UID.
        alias = root / "alias.bin"
        os.link(moved, alias)
        vector = self.request_vector(conn, link, folder, 4).version_vector[0]
        updates = self.updates(conn, link, folder, vector)[0]
        live = {u.name: u.uid_version for u in updates if u.present}
        self.assertEqual(live[moved.name], old.uid_version)
        self.assertEqual(live[source.name], replacement.uid_version)
        self.assertNotIn(live[alias.name], (old.uid_version, replacement.uid_version))

        # Moving an ancestor changes only its own protocol coordinates. Even
        # its hard-linked child retains the UID of this particular name.
        container = root / "container"
        container.mkdir()
        nested.rename(container / "renamed")
        vector = self.request_vector(conn, link, folder, 5).version_vector[0]
        after_move = self.updates(conn, link, folder, vector)[0]
        moved_tree = {u.name: u for u in after_move if u.present}
        self.assertEqual(moved_tree["renamed"].uid_version, original["nested"].uid_version)
        self.assertEqual(moved_tree["renamed"].parent_version, moved_tree["container"].uid_version)
        self.assertEqual(moved_tree["moved.bin"].uid_version, old.uid_version)
        previous = next(u for u in updates if u.name == moved.name and u.present)
        self.assertEqual(moved_tree["moved.bin"].gsvn_version, previous.gsvn_version)

    def acknowledge_moves(self, conn, link, folder, processed, sequence):
        # A new normal round has an unused local VSN. The receiver has
        # processed the preceding vector and asks only for the difference.
        current = self.request_vector(conn, link, folder, sequence)
        prior_high = max(v.high for v in processed.version_vector)
        delta = next(v for v in current.version_vector if v.high > prior_high)
        delta.low = prior_high
        updates, _, _, _ = conn.RequestUpdates(link, folder, 256, False,
                                               frstrans.FRSTRANS_UPDATE_REQUEST_ALL, [delta])
        self.assertEqual([], updates)

    def test_move_precedes_replacement_across_pages(self):
        root = Path(self.lp.get("path", "dfsr-source"))
        root.mkdir()
        self.addCleanup(shutil.rmtree, root)
        left, right = root / "left", root / "right"
        for directory in (left, right):
            directory.mkdir()
            (directory / directory.name).write_bytes(b"initial")
        creds, _, group_id, link_id, folder_id, _, _ = self.make_file_group(str(root))
        group, link, folder = map(self.from_wire_guid, (group_id, link_id, folder_id))
        journal = Path(self.lp.get("private dir")) / f"dfsr-{group}-{folder}.tdb"
        self.addCleanup(journal.unlink, missing_ok=True)
        conn = self.bind(creds)
        self.assertEstablishConnection(conn, group_id, link_id)
        self.assertEstablishSession(conn, link_id, folder_id)
        initial = self.request_vector(conn, link, folder, 1).version_vector[0]
        old_uids = {u.name: u.uid_version
                    for u in self.updates(conn, link, folder, initial)[0]
                    if u.parent_version != 1 and u.name}

        # With moves in opposite directions, either traversal order visits
        # at least one replacement before the corresponding moved inode.
        for src, dst in ((left, right), (right, left)):
            path = src / src.name
            path.rename(dst / (src.name + ".moved"))
            path.write_bytes(b"replacement")
        waiting = self.request_vector(conn, link, folder, 2)
        # A one-credit continuation has a truncated difference. It must
        # never acknowledge the predecessor merely by advancing its cursor.
        for v in waiting.version_vector:
            cursor = max(initial.high, v.low)
            while cursor < v.high:
                page, status, _, next_cursor = self.updates(
                    conn, link, folder, v, low=cursor, credits=1)
                self.assertFalse(any(u.name in old_uids for u in page if not u.attributes & 0x10))
                if status == frstrans.FRSTRANS_UPDATE_STATUS_DONE:
                    break
                self.assertGreater(next_cursor, cursor)
                cursor = next_cursor
        conn = self.bind(creds)
        self.assertEstablishConnection(conn, group_id, link_id)
        self.assertEstablishSession(conn, link_id, folder_id)
        retry = self.request_vector(conn, link, folder, 3)
        retry_rows = conn.RequestUpdates(link, folder, 256, False,
                                         frstrans.FRSTRANS_UPDATE_REQUEST_ALL,
                                         retry.version_vector)[0]
        self.assertFalse(any(u.name in old_uids for u in retry_rows if not u.attributes & 0x10))
        self.acknowledge_moves(conn, link, folder, retry, 4)
        # A scheduled pull can close immediately after receiving the page.
        conn = self.bind(creds)
        self.assertEstablishConnection(conn, group_id, link_id)
        self.assertEstablishSession(conn, link_id, folder_id)
        latest = self.request_vector(conn, link, folder, 5)
        files = [u for u in conn.RequestUpdates(link, folder, 256, False,
                 frstrans.FRSTRANS_UPDATE_REQUEST_ALL, latest.version_vector)[0]
                 if not u.attributes & 0x10 and u.name]
        self.assertEqual(len(files), 4)
        for name, uid in old_uids.items():
            moved, new = [u for u in files if u.name in (name, name + ".moved")]
            self.assertEqual((moved.uid_version, moved.name), (uid, name + ".moved"))
            self.assertEqual(new.name, name)
            self.assertNotEqual(new.uid_version, uid)
            self.assertGreater(new.gsvn_version, moved.gsvn_version)

    def test_directory_reuse_defers_descendants_until_move_acknowledgement(self):
        root = Path(self.lp.get("path", "dfsr-source"))
        old = root / "tree"
        (old / "sub").mkdir(parents=True)
        self.addCleanup(shutil.rmtree, root)
        (old / "sub/file").write_bytes(b"before")
        creds, _, group_id, link_id, folder_id, _, _ = self.make_file_group(str(root))
        group, link, folder = map(self.from_wire_guid, (group_id, link_id, folder_id))
        journal = Path(self.lp.get("private dir")) / f"dfsr-{group}-{folder}.tdb"
        self.addCleanup(journal.unlink, missing_ok=True)
        conn = self.bind(creds)
        self.assertEstablishConnection(conn, group_id, link_id)
        self.assertEstablishSession(conn, link_id, folder_id)
        initial = self.request_vector(conn, link, folder, 1).version_vector[0]
        original = {u.name: u.uid_version for u in self.updates(conn, link, folder, initial)[0]}
        old.rename(root / "away")
        (old / "sub").mkdir(parents=True)
        (old / "sub/file").write_bytes(b"after")
        (root / "tree-other").mkdir()
        (root / "tree-other/independent").touch()
        waiting = self.request_vector(conn, link, folder, 2)

        def rows(vector):
            return conn.RequestUpdates(link, folder, 256, False,
                                       frstrans.FRSTRANS_UPDATE_REQUEST_ALL, vector.version_vector)[0]

        held = {u.name: u.uid_version for u in rows(waiting)}
        self.assertNotIn("tree", held)
        self.assertIn("independent", held)
        self.assertEqual(held["away"], original["tree"])
        for name in ("sub", "file"):
            self.assertEqual([u.uid_version for u in rows(waiting) if u.name == name], [original[name]])
        self.acknowledge_moves(conn, link, folder, waiting, 3)
        final = rows(self.request_vector(conn, link, folder, 4))
        new_tree, = [u.uid_version for u in final if u.name == "tree"]
        new_sub, = [u.uid_version for u in final if u.name == "sub" and u.parent_version == new_tree]
        new_file, = [u.uid_version for u in final if u.name == "file" and u.parent_version == new_sub]
        self.assertEqual(len({new_tree, new_sub, new_file} | {original[k] for k in ("tree", "sub", "file")}), 6)

    def test_peer_must_learn_move_before_name_reuse(self):
        root = Path(self.lp.get("path", "dfsr-source"))
        root.mkdir()
        self.addCleanup(shutil.rmtree, root)
        name = root / "original"
        name.write_bytes(b"original content")
        creds, _, group_id, link_id, folder_id, link_dn, _ = self.make_file_group(str(root))
        target = ldb.Dn(self.samdb, link_dn).parent()
        source = self.samdb.search(base=link_dn, scope=ldb.SCOPE_BASE, attrs=["fromServer"])[0]["fromServer"][0]
        self.add_object("CN=Return," + source.decode(), "msDFSR-Connection",
                        fromServer=str(target), **{"msDFSR-Enabled": "TRUE"})
        group, link, folder = map(self.from_wire_guid, (group_id, link_id, folder_id))
        filename = Path(self.lp.get("private dir")) / f"dfsr-{group}-{folder}.tdb"
        self.addCleanup(filename.unlink, missing_ok=True)
        conn = self.bind(creds)
        self.assertEstablishConnection(conn, group_id, link_id)
        self.assertEstablishSession(conn, link_id, folder_id)
        initial = self.request_vector(conn, link, folder, 1).version_vector[0]
        original, = [u for u in self.updates(conn, link, folder, initial)[0] if u.name == name.name]
        name.rename(root / "moved")
        after_move = self.request_vector(conn, link, folder, 2).version_vector[0]
        # The move and recreation can be observed in separate scans.
        name.write_bytes(b"new content")
        self.request_vector(conn, link, folder, 3)
        (root / "unrelated").write_bytes(b"later creation")
        waiting = self.request_vector(conn, link, folder, 4)
        def rows(response):
            return [u for v in response.version_vector
                    for u in self.updates(conn, link, folder, v, low=v.low)[0]]
        self.assertEqual({u.name for u in rows(waiting)}, {"", "moved", "unrelated"})
        # Reconnect before acknowledging the move.
        conn = self.bind(creds)
        self.assertEstablishConnection(conn, group_id, link_id)
        self.assertEstablishSession(conn, link_id, folder_id)
        retry = self.request_vector(conn, link, folder, 1)
        self.assertEqual(retry.vv_generation, waiting.vv_generation)
        self.assertEqual({u.name for u in rows(retry)}, {"", "moved", "unrelated"})

        account = self.samdb.search(base=str(target), scope=ldb.SCOPE_BASE,
                                    attrs=["msDFSR-ComputerReference"])[0]["msDFSR-ComputerReference"][0]
        sid = self.samdb.search(base=account.decode(), scope=ldb.SCOPE_BASE, attrs=["objectSid"])[0]["objectSid"][0]
        feedback = frstrans.JournalVector()
        feedback.count, feedback.ranges = 1, [after_move]
        db = tdb.Tdb(str(filename), 0, tdb.DEFAULT, os.O_RDWR)
        try:
            db[("peer-vector/" + str(ndr_unpack(security.dom_sid, sid))).encode() + b"\0"] = ndr_pack(feedback)
        finally:
            db.close()
        notified = self.request_vector(conn, link, folder, 2, waiting.vv_generation)
        self.assertGreater(notified.vv_generation, waiting.vv_generation)
        published = {u.name: u for u in rows(self.request_vector(conn, link, folder, 3))}
        self.assertEqual(published["moved"].uid_version, original.uid_version)
        self.assertNotEqual(published[name.name].uid_version, original.uid_version)

    def test_one_way_difference_during_transfer_is_not_a_receipt(self):
        root = Path(self.lp.get("path", "dfsr-source"))
        root.mkdir()
        self.addCleanup(shutil.rmtree, root)
        original = root / "old.txt"
        original.write_bytes(b"original")
        acl = xattr.NTACL()
        acl.version = 1
        acl.info = security.descriptor.from_sddl(
            "O:SYG:SYD:(A;;FA;;;SY)", security.dom_sid(self.samdb.get_domain_sid()))
        try:
            os.setxattr(original, xattr.XATTR_NTACL_NAME, ndr_pack(acl))
        except OSError as exc:
            if exc.errno in (errno.EPERM, errno.EACCES, errno.ENOTSUP):
                self.skipTest("source filesystem needs native NT ACL xattrs")
            raise
        creds, _, group_id, link_id, folder_id, _, _ = self.make_file_group(str(root))
        group, link, folder = map(self.from_wire_guid, (group_id, link_id, folder_id))
        journal = Path(self.lp.get("private dir")) / f"dfsr-{group}-{folder}.tdb"
        self.addCleanup(journal.unlink, missing_ok=True)
        conn = self.bind(creds)
        self.assertEstablishConnection(conn, group_id, link_id)
        self.assertEstablishSession(conn, link_id, folder_id)
        self.request_vector(conn, link, folder, 1)
        original.rename(root / "moved.txt")
        original.write_bytes(b"replacement")
        waiting = self.request_vector(conn, link, folder, 2)
        updates = conn.RequestUpdates(link, folder, 256, False,
                                      frstrans.FRSTRANS_UPDATE_REQUEST_ALL, waiting.version_vector)[0]
        moved, = [u for u in updates if u.name == "moved.txt"]
        offered = self.request_vector(conn, link, folder, 3)
        delta = offered.version_vector[-1]
        delta.low = max(v.high for v in waiting.version_vector)
        _, _, handle, _, _, eof = conn.InitializeFileTransferAsync(link, moved, False, 0, 1)
        try:
            self.assertFalse(eof)
            conn.RequestUpdates(link, folder, 256, False, frstrans.FRSTRANS_UPDATE_REQUEST_ALL, [delta])
        finally:
            conn.RdcClose(handle)
        retry = self.request_vector(conn, link, folder, 4)
        rows = conn.RequestUpdates(link, folder, 256, False,
                                   frstrans.FRSTRANS_UPDATE_REQUEST_ALL, retry.version_vector)[0]
        self.assertNotIn(original.name, {u.name for u in rows})
        self.acknowledge_moves(conn, link, folder, retry, 5)
        released = self.request_vector(conn, link, folder, 6)
        rows = conn.RequestUpdates(link, folder, 256, False,
                                   frstrans.FRSTRANS_UPDATE_REQUEST_ALL, released.version_vector)[0]
        self.assertIn(original.name, {u.name for u in rows})

    def test_large_file_transfer(self):
        root = Path(self.lp.get("path", "dfsr-source"))
        root.mkdir()
        self.addCleanup(shutil.rmtree, root)
        sid = self.samdb.get_domain_sid()
        acl = xattr.NTACL()
        acl.version = 1
        acl.info = security.descriptor.from_sddl(
            "O:SYG:SYD:(A;;FA;;;SY)", security.dom_sid(sid))
        try:
            os.setxattr(root, xattr.XATTR_NTACL_NAME, ndr_pack(acl))
        except OSError as exc:
            if exc.errno in (errno.EPERM, errno.EACCES, errno.ENOTSUP):
                self.skipTest("source filesystem needs native NT ACL xattrs")
            raise
        source = root / "large.bin"
        block = bytes(range(256)) * 4096
        expected = hashlib.sha256()
        with source.open("wb") as stream:
            for _ in range(9):
                stream.write(block)
                expected.update(block)
            stream.write(b"tail")
            expected.update(b"tail")
        os.setxattr(source, xattr.XATTR_NTACL_NAME, ndr_pack(acl))

        creds, _, group_id, link_id, folder_id, _, _ = self.make_file_group(str(root))
        group, link, folder = map(self.from_wire_guid, (group_id, link_id, folder_id))
        journal = Path(self.lp.get("private dir")) / f"dfsr-{group}-{folder}.tdb"
        self.addCleanup(journal.unlink, missing_ok=True)
        with tempfile.TemporaryDirectory() as work:
            replica = Path(work, "replica")
            replica.mkdir()
            binding = f"ncacn_ip_tcp:{os.environ['SERVER_IP']}[seal,ntlm]"
            client = DFSRReplicationClient(binding, self.lp, creds, replica, sid,
                                           Path(work, "state.db"))
            try:
                self.assertEqual(client.sync_once(str(group), str(link), str(folder)), 2)
                copied = replica / source.name
                self.assertEqual(copied.stat().st_size, source.stat().st_size)
                with copied.open("rb") as stream:
                    actual = hashlib.sha256()
                    for chunk in iter(lambda: stream.read(64 * 1024), b""):
                        actual.update(chunk)
                    self.assertEqual(actual.digest(), expected.digest())
            finally:
                client.close()

        conn = self.bind(creds)
        self.assertEstablishConnection(conn, group_id, link_id)
        self.assertEstablishSession(conn, link_id, folder_id)
        vector = self.request_vector(conn, link, folder, 1).version_vector[0]
        updates, _, _, _ = self.updates(conn, link, folder, vector, hash_requested=True)
        update = next(item for item in updates if item.name == source.name)
        requested = frstrans.Update()
        requested.content_set_guid = folder
        requested.uid_db_guid = update.uid_db_guid
        requested.uid_version = update.uid_version
        requested.name = ""
        # Split the FRSX signature, then change the pinned inode mid-transfer.
        current, _, handle, info, first, eof = conn.InitializeFileTransferAsync(
            link, requested, False, frstrans.FRSTRANS_STAGING_POLICY_SERVER_DEFAULTY, 1)
        try:
            self.assertFalse(eof)
            self.assertTrue(any(update.sha1_hash))
            self.assertEqual(bytes(current.sha1_hash), bytes(update.sha1_hash))
            self.assertEqual(bytes(first), b"F")
            self.assertEqual(current.name, source.name)
            self.assertEqual(info.file_size_estimate, source.stat().st_size)
            self.assertGreater(info.on_disk_file_size, source.stat().st_size)
            self.assertEqual(info.rdc_version, frstrans.FRSTRANS_RDC_VERSION)
            self.assertEqual(info.rdc_minimum_compatible_version, frstrans.FRSTRANS_RDC_VERSION_COMPATIBLE)
            self.assertEqual(info.compression_algorithm, frstrans.FRSTRANS_RDC_UNCOMPRESSED)
            handle, chunk, eof = conn.RawGetFileData(handle, 3)
            self.assertEqual(bytes(chunk), b"RSX")
            with source.open("ab") as stream:
                stream.write(b"new version")
            with self.assertRaises(samba.WERRORError) as changed:
                conn.RawGetFileData(handle, 8192)
            self.assertEqual(changed.exception.args[0], werror.WERR_RETRY)
        finally:
            conn.RdcClose(handle)
