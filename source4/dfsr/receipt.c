/* Share canonical UID/GVSN bindings with the RPC server's native journal.
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include "includes.h"
#include "system/filesys.h"
#include "lib/util/byteorder.h"
#include "lib/util/util_tdb.h"
#include "lib/tdb_wrap/tdb_wrap.h"
#include "libcli/smb/smb_constants.h"
#include "librpc/gen_ndr/ndr_frstrans.h"
#include "param/param.h"
#include "dfsr/receipt.h"

static NTSTATUS fetch(struct tdb_context *db,
		      TDB_DATA key,
		      TALLOC_CTX *ctx,
		      void *dest,
		      ndr_pull_flags_fn_t pull,
		      bool *found)
{
	TDB_DATA raw = tdb_fetch(db, key);
	DATA_BLOB blob;
	enum ndr_err_code err;
	*found = raw.dptr != NULL;
	if (!*found) {
		return tdb_error(db) == TDB_ERR_NOEXIST
			       ? NT_STATUS_OK
			       : map_nt_error_from_tdb(tdb_error(db));
	}
	blob = data_blob_const(raw.dptr, raw.dsize);
	err = ndr_pull_struct_blob_all(&blob, ctx, dest, pull);
	SAFE_FREE(raw.dptr);
	return ndr_map_error2ntstatus(err);
}

static NTSTATUS store(struct tdb_context *db,
		      TDB_DATA key,
		      const void *value,
		      ndr_push_flags_fn_t push)
{
	TALLOC_CTX *frame = talloc_stackframe();
	DATA_BLOB blob;
	enum ndr_err_code err = ndr_push_struct_blob(&blob,
						     frame,
						     value,
						     push);
	NTSTATUS status = ndr_map_error2ntstatus(err);
	if (NT_STATUS_IS_OK(status) &&
	    tdb_store(db,
		      key,
		      make_tdb_data(blob.data, blob.length),
		      TDB_REPLACE))
	{
		status = map_nt_error_from_tdb(tdb_error(db));
	}
	TALLOC_FREE(frame);
	return status;
}

NTSTATUS dfsr_open_journal(struct dfsr_client *c)
{
	struct GUID_txt_buf group;
	char *leaf = talloc_asprintf(c,
				     "dfsr-%s-%s.tdb",
				     GUID_buf_string(&c->target->group,
						     &group),
				     c->folder_text);
	char *path;
	struct tdb_wrap *wrap;
	struct frstrans_Journal *j = talloc_zero(c, struct frstrans_Journal);
	bool found;
	uint32_t i;
	NTSTATUS status;
	if (!leaf || !j) {
		return NT_STATUS_NO_MEMORY;
	}
	path = lpcfg_private_path(c, c->lp, leaf);
	if (path == NULL) {
		return NT_STATUS_NO_MEMORY;
	}
	wrap = tdb_wrap_open(
		c, path, 0, TDB_DEFAULT, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
	if (!wrap) {
		return map_nt_error_from_unix_common(errno);
	}
	c->tdb = wrap->tdb;
	if (tdb_transaction_start(c->tdb)) {
		return map_nt_error_from_tdb(tdb_error(c->tdb));
	}
	status = fetch(c->tdb,
		       string_term_tdb_data("snapshot"),
		       j,
		       j,
		       (ndr_pull_flags_fn_t)ndr_pull_frstrans_Journal,
		       &found);
	if (!NT_STATUS_IS_OK(status) || !found) {
		goto out;
	}
	if (strcmp(j->root, c->target->root) != 0) {
		tdb_transaction_cancel(c->tdb);
		c->tdb = NULL;
		return NT_STATUS_OK;
	}
	if (j->root_device != c->root.st_dev ||
	    j->root_inode != c->root.st_ino)
	{
		status = NT_STATUS_WRONG_VOLUME;
		goto out;
	}
	for (i = 0; i < j->count; i++) {
		struct frstrans_JournalRecord *r = &j->records[i];
		uint8_t key[17];
		struct frstrans_ReplicaId *id = talloc(
			j, struct frstrans_ReplicaId);
		struct frstrans_InstalledVersion *v = talloc(
			j, struct frstrans_InstalledVersion);
		if (!id || !v) {
			status = NT_STATUS_NO_MEMORY;
			goto out;
		}
		key[0] = 'U';
		SBVAL(key, 1, r->uid);
		status = fetch(c->tdb,
			       make_tdb_data(key, 9),
			       id,
			       id,
			       (ndr_pull_flags_fn_t)
				       ndr_pull_frstrans_ReplicaId,
			       &found);
		if (!NT_STATUS_IS_OK(status)) {
			goto out;
		}
		r->origin = found ? id : NULL;
		key[0] = 'W';
		SBVAL(key, 9, r->present ? r->inode : 0);
		status = fetch(c->tdb,
			       make_tdb_data(key, sizeof(key)),
			       v,
			       v,
			       (ndr_pull_flags_fn_t)
				       ndr_pull_frstrans_InstalledVersion,
			       &found);
		if (!NT_STATUS_IS_OK(status)) {
			goto out;
		}
		if (found && v->local_version == r->version &&
		    v->inode == r->inode && v->size == r->size &&
		    v->mtime == r->mtime)
		{
			r->installed = v;
		}
	}
	c->journal = j;
out:
	tdb_transaction_cancel(c->tdb);
	return status;
}

NTSTATUS dfsr_feedback(struct dfsr_client *c)
{
	const struct frstrans_JournalVector v = {
		.count = c->vector.version_vector_count,
		.ranges = c->vector.version_vector};
	const char *key;
	if (!c->tdb || !c->target->peer_sid || !v.count) {
		return NT_STATUS_OK;
	}
	key = talloc_asprintf(c, "peer-vector/%s", c->target->peer_sid);
	if (!key) {
		return NT_STATUS_NO_MEMORY;
	}
	return store(c->tdb,
		     string_term_tdb_data(key),
		     &v,
		     (ndr_push_flags_fn_t)ndr_push_frstrans_JournalVector);
}

static NTSTATUS accept_version(struct dfsr_client *c,
			       const struct frstrans_InstalledVersion *v)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct frstrans_JournalVector range = {0};
	TDB_DATA key = string_term_tdb_data("accepted_versions");
	bool found;
	NTSTATUS status = fetch(c->tdb,
				key,
				frame,
				&range,
				(ndr_pull_flags_fn_t)
					ndr_pull_frstrans_JournalVector,
				&found);
	if (NT_STATUS_IS_OK(status) && v->version != 0) {
		range.ranges = talloc_realloc(frame,
					      range.ranges,
					      struct frstrans_VersionVector,
					      range.count + 1);
		if (!range.ranges) {
			status = NT_STATUS_NO_MEMORY;
		} else {
			range.ranges[range.count++] =
				(struct frstrans_VersionVector){
					.db_guid = v->db_guid,
					.low = v->version - 1,
					.high = v->version};
			status = store(
				c->tdb,
				key,
				&range,
				(ndr_push_flags_fn_t)
					ndr_push_frstrans_JournalVector);
		}
	}
	TALLOC_FREE(frame);
	return status;
}

static struct frstrans_InstalledVersion installed(
	const struct frstrans_Update *u)
{
	return (struct frstrans_InstalledVersion){
		.db_guid = u->gsvn_db_guid,
		.version = u->gsvn_version,
		.clock = u->clock,
		.fence = u->fence,
		.create_time = u->create_time,
		.attributes = u->attributes};
}

/* A pathname can be reused while the SQLite transaction is outstanding.
 * Only adopt the inode if the private journal proves this exact publication.
 */
NTSTATUS dfsr_recover_receipt(struct dfsr_client *c,
			      const struct frstrans_Update *u,
			      const char *path,
			      int fd,
			      bool *recovered)
{
	struct stat st;
	uint8_t key[25] = {'P'}, zero[16] = {0};
	struct frstrans_FileReceipt r = {0};
	bool found;
	NTSTATUS status;
	TALLOC_CTX *frame = talloc_stackframe();
	*recovered = false;
	if (!c->tdb || fstat(fd, &st) ||
	    ((u->attributes & FILE_ATTRIBUTE_DIRECTORY)
		     ? !S_ISDIR(st.st_mode)
		     : !S_ISREG(st.st_mode)) ||
	    st.st_dev != c->root.st_dev)
	{
		status = NT_STATUS_OK;
		goto out;
	}
	SBVAL(key, 1, st.st_dev);
	SBVAL(key, 9, c->root.st_ino);
	SBVAL(key, 17, st.st_ino);
	status = fetch(c->tdb,
		       make_tdb_data(key, sizeof(key)),
		       frame,
		       &r,
		       (ndr_pull_flags_fn_t)ndr_pull_frstrans_FileReceipt,
		       &found);
	if (!NT_STATUS_IS_OK(status) || !found || strcmp(r.path, path) ||
	    !GUID_equal(&r.uid.db_guid, &u->uid_db_guid) ||
	    r.uid.version != u->uid_version ||
	    !GUID_equal(&r.installed.db_guid, &u->gsvn_db_guid) ||
	    r.installed.version != u->gsvn_version ||
	    r.installed.inode != st.st_ino ||
	    (S_ISREG(st.st_mode) &&
	     (r.installed.size != st.st_size ||
	      r.installed.mtime !=
		      unix_timespec_to_nt_time(get_mtimespec(&st)))))
	{
		goto out;
	}
	if (memcmp(r.token, zero, sizeof(r.token)) == 0) {
		*recovered = r.published_ctime &&
			     r.published_ctime == unix_timespec_to_nt_time(
							  get_ctimespec(&st));
	} else {
#ifdef HAVE_SYS_XATTR_H
		uint8_t token[sizeof(r.token)];
		ssize_t n = fgetxattr(fd,
				      "user.samba.dfsr.install",
				      token,
				      sizeof(token));
		*recovered = n == sizeof(token) &&
			     !memcmp(token, r.token, sizeof(token));
		if (n < 0 && errno != ENOATTR && errno != EACCES &&
		    errno != EPERM && errno != ENOTSUP && errno != ERANGE)
		{
			status = map_nt_error_from_unix_common(errno);
		}
#endif
	}
	if (*recovered) {
		status = dfsr_state_record(c, &r.uid, path, fd);
	}
out:
	TALLOC_FREE(frame);
	return status;
}

NTSTATUS dfsr_prepare_receipt(struct dfsr_client *c,
			      const struct frstrans_Update *u,
			      const char *path,
			      int fd,
			      struct dfsr_publication *pub)
{
	struct stat st;
	struct frstrans_FileReceipt *r = &pub->receipt;
	struct GUID_txt_buf guid;
	char cookie[128];
	NTSTATUS status;
	ZERO_STRUCTP(pub);
	if (!*path) {
		return NT_STATUS_OK;
	}
	if (fstat(fd, &st)) {
		return map_nt_error_from_unix_common(errno);
	}
	snprintf(cookie,
		 sizeof(cookie),
		 "%s:%s:%" PRIu64,
		 c->folder_text,
		 GUID_buf_string(&u->uid_db_guid, &guid),
		 u->uid_version);
#ifdef HAVE_SYS_XATTR_H
	if (fsetxattr(fd, "user.samba.dfsr.uid", cookie, strlen(cookie), 0) &&
	    errno != EPERM && errno != EACCES && errno != ENOTSUP)
	{
		return map_nt_error_from_unix_common(errno);
	}
#endif
	if (!c->tdb) {
		return NT_STATUS_OK;
	}
	r->uid.db_guid = u->uid_db_guid;
	r->uid.version = u->uid_version;
	r->installed = installed(u);
	r->installed.inode = st.st_ino;
	r->installed.size = st.st_size;
	r->installed.mtime = unix_timespec_to_nt_time(get_mtimespec(&st));
	r->path = path;
	generate_random_buffer(r->token, sizeof(r->token));
	pub->key[0] = 'P';
	SBVAL(pub->key, 1, c->root.st_dev);
	SBVAL(pub->key, 9, c->root.st_ino);
	SBVAL(pub->key, 17, st.st_ino);
	status = store(c->tdb,
		       make_tdb_data(pub->key, sizeof(pub->key)),
		       r,
		       (ndr_push_flags_fn_t)ndr_push_frstrans_FileReceipt);
	NT_STATUS_NOT_OK_RETURN(status);
	if (tdb_transaction_start(c->tdb)) {
		return map_nt_error_from_tdb(tdb_error(c->tdb));
	}
	pub->locked = true;
#ifdef HAVE_SYS_XATTR_H
	if (fsetxattr(fd,
		      "user.samba.dfsr.install",
		      r->token,
		      sizeof(r->token),
		      0) == 0)
	{
		return NT_STATUS_OK;
	}
	if (errno != EPERM && errno != EACCES && errno != ENOTSUP) {
		status = map_nt_error_from_unix_common(errno);
		dfsr_cancel_receipt(c, pub);
		return status;
	}
#endif
	ZERO_STRUCT(r->token);
	return NT_STATUS_OK;
}

void dfsr_cancel_receipt(struct dfsr_client *c, struct dfsr_publication *pub)
{
	if (pub->locked) {
		tdb_transaction_cancel(c->tdb);
		pub->locked = false;
	}
}

NTSTATUS dfsr_commit_receipt(struct dfsr_client *c,
			     struct dfsr_publication *pub,
			     int fd)
{
	struct stat st;
	NTSTATUS status;
	if (!pub->locked) {
		return NT_STATUS_OK;
	}
	if (fstat(fd, &st) || st.st_ino != pub->receipt.installed.inode) {
		dfsr_cancel_receipt(c, pub);
		return NT_STATUS_RETRY;
	}
	pub->receipt.published_ctime = unix_timespec_to_nt_time(
		get_ctimespec(&st));
	status = store(c->tdb,
		       make_tdb_data(pub->key, sizeof(pub->key)),
		       &pub->receipt,
		       (ndr_push_flags_fn_t)ndr_push_frstrans_FileReceipt);
	if (NT_STATUS_IS_OK(status)) {
		status = accept_version(c, &pub->receipt.installed);
	}
	if (!NT_STATUS_IS_OK(status)) {
		dfsr_cancel_receipt(c, pub);
		return status;
	}
	pub->locked = false;
	return tdb_transaction_commit(c->tdb)
		       ? map_nt_error_from_tdb(tdb_error(c->tdb))
		       : NT_STATUS_OK;
}

NTSTATUS dfsr_accept_deletion(struct dfsr_client *c,
			      const struct frstrans_Update *u,
			      const struct frstrans_JournalRecord *old,
			      int parent,
			      const char *name)
{
	struct frstrans_InstalledVersion v = installed(u);
	uint8_t key[17] = {'W'};
	struct stat current;
	NTSTATUS status;
	if (tdb_transaction_start(c->tdb)) {
		return map_nt_error_from_tdb(tdb_error(c->tdb));
	}
	if (fstatat(parent, name, &current, AT_SYMLINK_NOFOLLOW) ||
	    current.st_dev != c->root.st_dev || current.st_ino != old->inode ||
	    unix_timespec_to_nt_time(get_ctimespec(&current)) != old->ctime)
	{
		status = NT_STATUS_RETRY;
		goto cancel;
	}
	v.local_version = old->version;
	v.inode = old->inode;
	v.size = old->size;
	v.mtime = old->mtime;
	SBVAL(key, 1, old->uid);
	status = store(c->tdb,
		       make_tdb_data(key, sizeof(key)),
		       &v,
		       (ndr_push_flags_fn_t)
			       ndr_push_frstrans_InstalledVersion);
	if (!NT_STATUS_IS_OK(status)) {
		goto cancel;
	}
	if (tdb_transaction_commit(c->tdb) || tdb_transaction_start(c->tdb)) {
		return map_nt_error_from_tdb(tdb_error(c->tdb));
	}
	if (fstatat(parent, name, &current, AT_SYMLINK_NOFOLLOW) ||
	    current.st_ino != old->inode ||
	    unix_timespec_to_nt_time(get_ctimespec(&current)) != old->ctime)
	{
		status = NT_STATUS_RETRY;
		goto cancel;
	}
	if (unlinkat(parent, name, 0)) {
		status = map_nt_error_from_unix_common(errno);
		goto cancel;
	}
	status = accept_version(c, &v);
	if (!NT_STATUS_IS_OK(status)) {
		goto cancel;
	}
	return tdb_transaction_commit(c->tdb)
		       ? map_nt_error_from_tdb(tdb_error(c->tdb))
		       : NT_STATUS_OK;
cancel:
	tdb_transaction_cancel(c->tdb);
	return status;
}
