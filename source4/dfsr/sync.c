/* Pull incremental GVSN ranges and reconcile Windows slow-sync decisions.
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include "includes.h"
#include "system/filesys.h"
#include "lib/util/byteorder.h"
#include "lib/compression/lzxpress_huffman.h"
#include "libcli/smb/smb_constants.h"
#include "librpc/gen_ndr/ndr_frstrans_c.h"
#include "librpc/rpc/dcerpc.h"
#include "param/param.h"
#include "dfsr/files.h"
#include "dfsr/receipt.h"

struct remote_entry {
	struct frstrans_ReplicaId uid, version;
	struct frstrans_Update *update;
	bool applied, local_known;
};
struct remote_index {
	uint32_t count;
	struct remote_entry *items;
};

static NTSTATUS rpc_status(NTSTATUS transport, WERROR result)
{
	return NT_STATUS_IS_OK(transport) ? werror_to_ntstatus(result)
					  : transport;
}

static bool same_id(const struct frstrans_ReplicaId *a,
		    const struct GUID *db,
		    uint64_t version)
{
	return a->version == version && GUID_equal(&a->db_guid, db);
}

static bool covers(struct dfsr_client *c,
		   const struct GUID *db,
		   uint64_t version)
{
	uint32_t i;
	for (i = 0; i < c->vector.version_vector_count; i++) {
		struct frstrans_VersionVector *r = &c->vector
							    .version_vector[i];
		if (GUID_equal(&r->db_guid, db) && version > r->low &&
		    version <= r->high)
		{
			return true;
		}
	}
	return false;
}

static bool same_name(struct dfsr_client *c,
		      const struct frstrans_JournalRecord *r,
		      const struct frstrans_Update *u)
{
	const char *base = strrchr(r->path, '/');
	struct frstrans_ReplicaId id = dfsr_parent_uid(c, r);
	return !((r->attributes ^ u->attributes) & FILE_ATTRIBUTE_DIRECTORY) &&
	       same_id(&id, &u->parent_db_guid, u->parent_version) &&
	       !strcmp(base ? base + 1 : r->path, u->name);
}

static NTSTATUS version_vector(
	TALLOC_CTX *ctx,
	struct dfsr_client *c,
	enum frstrans_VersionRequestType mode,
	struct frstrans_AsyncVersionVectorResponse *vectors)
{
	struct frstrans_AsyncResponseContext poll = {0};
	sqlite3_stmt *q = NULL;
	WERROR result = WERR_OK;
	uint32_t sequence;
	NTSTATUS status = dfsr_exec(c, "BEGIN IMMEDIATE");
	NT_STATUS_NOT_OK_RETURN(status);
	status = dfsr_query(c,
			    &q,
			    "INSERT INTO vectors VALUES('__sequence__',1) ON "
			    "CONFLICT(db_guid) "
			    "DO UPDATE SET high_version=(high_version %% "
			    "4294967295)+1 RETURNING high_version");
	if (NT_STATUS_IS_OK(status) && sqlite3_step(q) == SQLITE_ROW) {
		sequence = sqlite3_column_int64(q, 0);
	} else {
		status = NT_STATUS_INTERNAL_DB_ERROR;
	}
	sqlite3_finalize(q);
	if (!NT_STATUS_IS_OK(status)) {
		dfsr_exec(c, "ROLLBACK");
		return status;
	}
	status = dfsr_exec(c, "COMMIT");
	NT_STATUS_NOT_OK_RETURN(status);
	status = dcerpc_frstrans_RequestVersionVector(
		c->binding,
		ctx,
		sequence,
		c->target->connection,
		c->target->folder,
		mode,
		FRSTRANS_VERSION_CHANGE_ALL,
		0,
		&result);
	status = rpc_status(status, result);
	NT_STATUS_NOT_OK_RETURN(status);
	status = dcerpc_frstrans_AsyncPoll(
		c->binding, ctx, c->target->connection, &poll, &result);
	status = rpc_status(status, result);
	NT_STATUS_NOT_OK_RETURN(status);
	if (poll.sequence_number != sequence || !W_ERROR_IS_OK(poll.status)) {
		return NT_STATUS_INVALID_NETWORK_RESPONSE;
	}
	*vectors = poll.response;
	return NT_STATUS_OK;
}

static struct frstrans_ReplicaId unpack_id(const uint8_t *data)
{
	struct frstrans_ReplicaId id = {0};
	id.db_guid.time_low = PULL_BE_U32(data, 0);
	id.db_guid.time_mid = PULL_BE_U16(data, 4);
	id.db_guid.time_hi_and_version = PULL_BE_U16(data, 6);
	memcpy(id.db_guid.clock_seq, data + 8, 2);
	memcpy(id.db_guid.node, data + 10, 6);
	id.version = PULL_BE_U32(data, 16) |
		     ((uint64_t)PULL_BE_U32(data, 20) << 32);
	return id;
}

static int by_uid(const void *pa, const void *pb)
{
	const struct remote_entry *a = pa, *b = pb;
	int cmp = GUID_compare(&a->uid.db_guid, &b->uid.db_guid);
	if (cmp) {
		return cmp;
	}
	return a->uid.version < b->uid.version
		       ? -1
		       : a->uid.version > b->uid.version;
}

static struct remote_entry *find_record(struct remote_index *idx,
					const struct GUID *db,
					uint64_t v)
{
	struct remote_entry key = {.uid = {.db_guid = *db, .version = v}};
	return idx->count ? bsearch(&key,
				    idx->items,
				    idx->count,
				    sizeof(key),
				    by_uid)
			  : NULL;
}

static NTSTATUS read_records(TALLOC_CTX *ctx,
			     struct dfsr_client *c,
			     struct remote_index *index)
{
	struct frstrans_AsyncVersionVectorResponse vector;
	struct frstrans_ReplicaId cursor = {0};
	enum frstrans_RecordsStatus more;
	NTSTATUS status = version_vector(ctx,
					 c,
					 FRSTRANS_VERSION_REQUEST_SLOW_SYNC,
					 &vector);
	uint32_t i;
	NT_STATUS_NOT_OK_RETURN(status);
	do {
		TALLOC_CTX *page = talloc_new(ctx);
		uint32_t max = 1024, count = 0, size = 0;
		uint8_t *data = NULL;
		WERROR result = WERR_OK;
		struct remote_entry *items;
		status = dcerpc_frstrans_RequestRecords(c->binding,
							page,
							c->target->connection,
							c->target->folder,
							cursor.db_guid,
							cursor.version,
							&max,
							&count,
							&size,
							&data,
							&more,
							&result);
		status = rpc_status(status, result);
		NT_STATUS_NOT_OK_RETURN(status);
		if (count > 1024 || size > 48 * count || (size && !data) ||
		    (more != FRSTRANS_RECORDS_STATUS_DONE &&
		     (more != FRSTRANS_RECORDS_STATUS_MORE || !count)) ||
		    index->count > UINT32_MAX - count)
		{
			return NT_STATUS_INVALID_NETWORK_RESPONSE;
		}
		if (!count) {
			TALLOC_FREE(page);
			break;
		}
		if (size < 48 * count) {
			data = lzxpress_huffman_decompress_talloc(page,
								  data,
								  size,
								  48 * count);
			if (!data) {
				return NT_STATUS_INVALID_NETWORK_RESPONSE;
			}
		}
		items = talloc_realloc(ctx,
				       index->items,
				       struct remote_entry,
				       index->count + count);
		if (!items) {
			return NT_STATUS_NO_MEMORY;
		}
		index->items = items;
		for (i = 0; i < count; i++) {
			struct remote_entry *e = &items[index->count++];
			*e = (struct remote_entry){
				.uid = unpack_id(data + 48 * i),
				.version = unpack_id(data + 48 * i + 24)};
			if (!e->uid.version ||
			    same_id(&e->uid, &cursor.db_guid, cursor.version))
			{
				return NT_STATUS_INVALID_NETWORK_RESPONSE;
			}
			cursor = e->uid;
		}
		TALLOC_FREE(page);
	} while (more == FRSTRANS_RECORDS_STATUS_MORE);
	if (index->count) {
		qsort(index->items,
		      index->count,
		      sizeof(*index->items),
		      by_uid);
	}
	for (i = 1; i < index->count; i++) {
		if (!by_uid(&index->items[i - 1], &index->items[i])) {
			return NT_STATUS_INVALID_NETWORK_RESPONSE;
		}
	}
	return NT_STATUS_OK;
}

static NTSTATUS metadata(TALLOC_CTX *ctx,
			 struct dfsr_client *c,
			 struct remote_entry *e,
			 bool exact)
{
	struct policy_handle handle = {0};
	struct frstrans_RdcFileInfo *info = NULL;
	enum frstrans_RequestedStagingPolicy policy =
		FRSTRANS_STAGING_POLICY_SERVER_DEFAULTY;
	uint32_t size = 0, eof = 0;
	uint8_t empty = 0;
	WERROR result = WERR_OK;
	struct frstrans_Update *u;
	NTSTATUS status;
	if (e->update) {
		return NT_STATUS_OK;
	}
	u = talloc_zero(ctx, struct frstrans_Update);
	if (!u) {
		return NT_STATUS_NO_MEMORY;
	}
	u->present = true;
	u->content_set_guid = c->target->folder;
	u->uid_db_guid = e->uid.db_guid;
	u->uid_version = e->uid.version;
	u->gsvn_db_guid = e->version.db_guid;
	u->gsvn_version = e->version.version;
	u->name = "";
	status = dcerpc_frstrans_InitializeFileTransferAsync(
		c->binding,
		ctx,
		c->target->connection,
		u,
		false,
		&policy,
		&handle,
		&info,
		&empty,
		0,
		&size,
		&eof,
		&result);
	if (NT_STATUS_IS_OK(status) && W_ERROR_V(result) == 9059) {
		status = NT_STATUS_OBJECT_NAME_NOT_FOUND;
	} else {
		status = rpc_status(status, result);
	}
	if (is_valid_policy_hnd(&handle)) {
		NTSTATUS closed = dcerpc_frstrans_RdcClose(c->binding,
							   ctx,
							   &handle,
							   &result);
		if (NT_STATUS_IS_OK(status)) {
			status = rpc_status(closed, result);
		}
	}
	NT_STATUS_NOT_OK_RETURN(status);
	if (!GUID_equal(&u->content_set_guid, &c->target->folder) ||
	    !same_id(&e->uid, &u->uid_db_guid, u->uid_version) ||
	    (exact &&
	     !same_id(&e->version, &u->gsvn_db_guid, u->gsvn_version)))
	{
		return NT_STATUS_RETRY;
	}
	e->update = u;
	return NT_STATUS_OK;
}

static NTSTATUS recover_tree(TALLOC_CTX *ctx,
			     struct dfsr_client *c,
			     struct remote_index *idx)
{
	struct {
		const char *path;
	} *roots = NULL;
	uint32_t nroot = 0, i, k;
	sqlite3_stmt *q = NULL;
	bool progress;
	int rc;
	NTSTATUS status = dfsr_query(
		c,
		&q,
		"SELECT parent_guid,parent_version,name FROM "
		"vacated_directories WHERE folder=%Q",
		c->folder_text);
	NT_STATUS_NOT_OK_RETURN(status);
	while ((rc = sqlite3_step(q)) == SQLITE_ROW) {
		struct GUID db;
		char *parent = NULL;
		uint64_t v = sqlite3_column_int64(q, 1);
		const char *name = (const char *)sqlite3_column_text(q, 2);
		status = GUID_from_string((const char *)sqlite3_column_text(q,
									    0),
					  &db);
		if (!NT_STATUS_IS_OK(status)) {
			break;
		}
		if (!(v == 1 && GUID_equal(&db, &c->target->folder)) &&
		    !find_record(idx, &db, v))
		{
			continue;
		}
		status = dfsr_location(ctx, c, &db, v, true, &parent);
		if (!NT_STATUS_IS_OK(status)) {
			break;
		}
		if (!parent) {
			continue;
		}
		roots = talloc_realloc_size(ctx,
					    roots,
					    (nroot + 1) * sizeof(*roots));
		if (!roots) {
			status = NT_STATUS_NO_MEMORY;
			break;
		}
		roots[nroot].path = *parent ? talloc_asprintf(ctx,
							      "%s/%s",
							      parent,
							      name)
					    : talloc_strdup(ctx, name);
		if (!roots[nroot].path) {
			status = NT_STATUS_NO_MEMORY;
			break;
		}
		nroot++;
	}
	sqlite3_finalize(q);
	NT_STATUS_NOT_OK_RETURN(status);
	if (rc != SQLITE_DONE) {
		return NT_STATUS_INTERNAL_DB_ERROR;
	}
	if (!nroot) {
		return NT_STATUS_OK;
	}
	do {
		progress = false;
		for (i = 0; i < idx->count; i++) {
			struct remote_entry *e = &idx->items[i];
			struct dfsr_identity id;
			struct frstrans_Update *u;
			char *parent = NULL, *path;
			struct dfsr_name *name = NULL;
			struct stat st;
			if (e->applied || e->local_known ||
			    e->uid.version < 9 ||
			    GUID_equal(&e->uid.db_guid,
				       &c->journal->database_id))
			{
				continue;
			}
			status = dfsr_state_identity(
				ctx, c, &e->uid.db_guid, e->uid.version, &id);
			NT_STATUS_NOT_OK_RETURN(status);
			if (id.path ||
			    dfsr_local(c, &e->uid.db_guid, e->uid.version))
			{
				e->local_known = true;
				continue;
			}
			status = metadata(ctx, c, e, true);
			NT_STATUS_NOT_OK_RETURN(status);
			u = e->update;
			if (!u->present || u->name_conflict) {
				continue;
			}
			status = dfsr_location(ctx,
					       c,
					       &u->parent_db_guid,
					       u->parent_version,
					       true,
					       &parent);
			NT_STATUS_NOT_OK_RETURN(status);
			if (!parent) {
				continue;
			}
			path = *parent ? talloc_asprintf(ctx,
							 "%s/%s",
							 parent,
							 u->name)
				       : talloc_strdup(ctx, u->name);
			if (!path) {
				return NT_STATUS_NO_MEMORY;
			}
			for (k = 0; k < nroot; k++) {
				size_t n = strlen(roots[k].path);
				if (!strncmp(path, roots[k].path, n) &&
				    (!path[n] || path[n] == '/'))
				{
					break;
				}
			}
			if (k == nroot) {
				continue;
			}
			status = dfsr_open_name(ctx, c, path, &name);
			NT_STATUS_NOT_OK_RETURN(status);
			if (fstatat(name->dir,
				    name->base,
				    &st,
				    AT_SYMLINK_NOFOLLOW) == 0)
			{
				bool recovered = false;
				int fd = openat(name->dir,
						name->base,
						O_RDONLY | O_NONBLOCK |
							O_NOFOLLOW |
							O_CLOEXEC);
				if (fd < 0) {
					if (errno == ENOENT || errno == ELOOP)
					{
						continue;
					}
					return map_nt_error_from_unix_common(
						errno);
				}
				status = dfsr_recover_receipt(
					c, u, path, fd, &recovered);
				close(fd);
				NT_STATUS_NOT_OK_RETURN(status);
				if (recovered) {
					progress = true;
					e->applied = true;
				}
				continue;
			}
			if (errno != ENOENT) {
				return map_nt_error_from_unix_common(errno);
			}
			status = dfsr_apply(c, u, NULL, false, true);
			NT_STATUS_NOT_OK_RETURN(status);
			e->applied = true;
			progress = true;
		}
	} while (progress);
	return NT_STATUS_OK;
}

static NTSTATUS reconcile(TALLOC_CTX *ctx,
			  struct dfsr_client *c,
			  struct remote_index *idx)
{
	uint32_t i, k;
	bool knows_local = false;
	sqlite3_stmt *q = NULL;
	struct GUID_txt_buf linkbuf, dbbuf;
	const char *link = GUID_buf_string(&c->target->connection, &linkbuf);
	char *revision;
	NTSTATUS status;
	if (!c->journal) {
		return NT_STATUS_OK;
	}
	revision = talloc_asprintf(ctx,
				   "native-moves-v1/%s/%" PRIu64,
				   GUID_buf_string(&c->journal->database_id,
						   &dbbuf),
				   c->journal->high_version);
	if (!revision) {
		return NT_STATUS_NO_MEMORY;
	}
	for (i = 0; i < c->vector.version_vector_count; i++) {
		struct frstrans_VersionVector *v = &c->vector
							    .version_vector[i];
		struct GUID_txt_buf g;
		if (GUID_equal(&v->db_guid, &c->journal->database_id)) {
			knows_local = true;
		}
		revision = talloc_asprintf_append_buffer(
			revision,
			"/%s/%" PRIu64 "/%" PRIu64,
			GUID_buf_string(&v->db_guid, &g),
			v->low,
			v->high);
		if (!revision) {
			return NT_STATUS_NO_MEMORY;
		}
	}
	if (!knows_local) {
		return NT_STATUS_OK;
	}
	status = dfsr_query(c,
			    &q,
			    "SELECT 1 FROM conflict_scans WHERE connection=%Q "
			    "AND folder=%Q AND revision=%Q",
			    link,
			    c->folder_text,
			    revision);
	NT_STATUS_NOT_OK_RETURN(status);
	int rc = sqlite3_step(q);
	sqlite3_finalize(q);
	if (rc == SQLITE_ROW) {
		return NT_STATUS_OK;
	}
	if (rc != SQLITE_DONE) {
		return NT_STATUS_INTERNAL_DB_ERROR;
	}
	status = read_records(ctx, c, idx);
	NT_STATUS_NOT_OK_RETURN(status);
	for (i = 0; i < c->journal->count; i++) {
		struct frstrans_JournalRecord *r = &c->journal->records[i];
		struct frstrans_ReplicaId id = dfsr_uid(c, r);
		struct frstrans_ReplicaId ver =
			r->installed
				? (struct
				   frstrans_ReplicaId){.db_guid =
							       r->installed
								       ->db_guid,
						       .version =
							       r->installed
								       ->version}
				: (struct frstrans_ReplicaId){
					  .db_guid = c->journal->database_id,
					  .version = r->version};
		struct remote_entry *e = find_record(idx,
						     &id.db_guid,
						     id.version);
		bool directory = (r->attributes & FILE_ATTRIBUTE_DIRECTORY) !=
				 0;
		struct frstrans_Update *u;
		struct remote_entry gone = {.uid = id, .version = ver};
		if (!*r->path || !covers(c, &ver.db_guid, ver.version)) {
			continue;
		}
		if (e) {
			bool moved;
			if ((same_id(&e->version, &ver.db_guid, ver.version) &&
			     r->present) ||
			    GUID_equal(&e->version.db_guid,
				       &c->journal->database_id))
			{
				continue;
			}
			status = metadata(ctx, c, e, true);
			NT_STATUS_NOT_OK_RETURN(status);
			u = e->update;
			if (!u->present || u->name_conflict ||
			    ((u->attributes ^ r->attributes) &
			     FILE_ATTRIBUTE_DIRECTORY))
			{
				continue;
			}
			moved = !same_name(c, r, u);
			if (moved) {
				char *parent = NULL;
				status = dfsr_location(ctx,
						       c,
						       &u->parent_db_guid,
						       u->parent_version,
						       true,
						       &parent);
				NT_STATUS_NOT_OK_RETURN(status);
				if (!parent) {
					continue;
				}
			} else if (directory || (r->origin && r->installed)) {
				continue;
			}
			status = dfsr_apply(
				c, u, r, !moved && !r->installed, false);
			NT_STATUS_NOT_OK_RETURN(status);
			e->applied = true;
			continue;
		}
		if (directory || (r->origin && r->installed)) {
			continue;
		}
		if (!r->present) {
			struct dfsr_identity idrow;
			char *present = NULL;
			status = dfsr_state_identity(
				ctx, c, &id.db_guid, id.version, &idrow);
			NT_STATUS_NOT_OK_RETURN(status);
			if (!idrow.present || !idrow.path ||
			    strcmp(idrow.path, r->path) != 0)
			{
				continue;
			}
			status = dfsr_location(ctx,
					       c,
					       &id.db_guid,
					       id.version,
					       false,
					       &present);
			NT_STATUS_NOT_OK_RETURN(status);
			if (!present) {
				struct GUID_txt_buf g;
				status = dfsr_exec(
					c,
					"UPDATE entries SET present=0 WHERE "
					"uid_db_guid=%Q "
					"AND uid_version=%lld AND path=%Q AND "
					"content_set=%Q",
					GUID_buf_string(&id.db_guid, &g),
					(sqlite3_int64)id.version,
					r->path,
					c->folder_text);
				NT_STATUS_NOT_OK_RETURN(status);
			}
			continue;
		}
		status = metadata(ctx, c, &gone, false);
		if (NT_STATUS_EQUAL(status, NT_STATUS_OBJECT_NAME_NOT_FOUND)) {
			continue;
		}
		NT_STATUS_NOT_OK_RETURN(status);
		u = gone.update;
		if (u->present) {
			continue;
		}
		if (!u->name_conflict) {
			if (!GUID_equal(&u->gsvn_db_guid,
					&c->journal->database_id) &&
			    covers(c, &u->gsvn_db_guid, u->gsvn_version) &&
			    same_name(c, r, u))
			{
				status = dfsr_apply(
					c, u, r, r->installed == NULL, false);
				NT_STATUS_NOT_OK_RETURN(status);
			}
			continue;
		}
		for (k = 0; k < idx->count; k++) {
			struct remote_entry *winner = &idx->items[k];
			struct frstrans_Update *w;
			if (winner->uid.version < 9 || winner->applied) {
				continue;
			}
			status = metadata(ctx, c, winner, true);
			NT_STATUS_NOT_OK_RETURN(status);
			w = winner->update;
			if (!w->present ||
			    (w->attributes & FILE_ATTRIBUTE_DIRECTORY) ||
			    !GUID_equal(&w->parent_db_guid,
					&u->parent_db_guid) ||
			    w->parent_version != u->parent_version ||
			    !strequal(w->name, u->name))
			{
				continue;
			}
			/* A different UID won the same name. Preserve the
			 * local bytes before the incoming identity replaces
			 * this directory entry. */
			if (!r->installed) {
				struct dfsr_name *n = NULL;
				int fd;
				status = dfsr_open_name(ctx, c, r->path, &n);
				NT_STATUS_NOT_OK_RETURN(status);
				fd = openat(n->dir,
					    n->base,
					    O_RDONLY | O_NONBLOCK |
						    O_NOFOLLOW | O_CLOEXEC);
				if (fd < 0) {
					return map_nt_error_from_unix_common(
						errno);
				}
				status = dfsr_archive(c, r, fd);
				close(fd);
				NT_STATUS_NOT_OK_RETURN(status);
			}
			status = dfsr_apply(c, w, NULL, false, false);
			NT_STATUS_NOT_OK_RETURN(status);
			winner->applied = true;
			break;
		}
	}
	status = recover_tree(ctx, c, idx);
	NT_STATUS_NOT_OK_RETURN(status);
	return dfsr_exec(
		c,
		"INSERT OR REPLACE INTO conflict_scans VALUES(%Q,%Q,%Q)",
		link,
		c->folder_text,
		revision);
}

static NTSTATUS apply_range(struct dfsr_client *c,
			    struct remote_index *idx,
			    struct frstrans_VersionVector range)
{
	while (range.low < range.high) {
		TALLOC_CTX *page = talloc_new(c);
		uint32_t count = 0, i;
		struct frstrans_Update *updates = talloc_zero_array(
			page, struct frstrans_Update, 256);
		struct GUID db;
		uint64_t cursor = 0;
		enum frstrans_UpdateStatus more;
		struct frstrans_VersionVector finished = range;
		WERROR result = WERR_OK;
		NTSTATUS status;
		if (!updates) {
			return NT_STATUS_NO_MEMORY;
		}
		status = dcerpc_frstrans_RequestUpdates(
			c->binding,
			page,
			c->target->connection,
			c->target->folder,
			256,
			false,
			FRSTRANS_UPDATE_REQUEST_ALL,
			1,
			&range,
			updates,
			&count,
			&more,
			&db,
			&cursor,
			&result);
		status = rpc_status(status, result);
		NT_STATUS_NOT_OK_RETURN(status);
		if (count > 256 ||
		    (more != FRSTRANS_UPDATE_STATUS_DONE &&
		     (more != FRSTRANS_UPDATE_STATUS_MORE || !count ||
		      !GUID_equal(&db, &range.db_guid) ||
		      cursor <= range.low || cursor > range.high)))
		{
			return NT_STATUS_INVALID_NETWORK_RESPONSE;
		}
		if (more == FRSTRANS_UPDATE_STATUS_MORE) {
			finished.high = cursor;
		}
		for (i = 0; i < count; i++) {
			struct frstrans_Update *u = &updates[i];
			struct remote_entry *e = find_record(idx,
							     &u->uid_db_guid,
							     u->uid_version);
			struct frstrans_JournalRecord *r = dfsr_local(
				c, &u->uid_db_guid, u->uid_version);
			if (e && e->applied &&
			    same_id(&e->version,
				    &u->gsvn_db_guid,
				    u->gsvn_version))
			{
				continue;
			}
			if (r && !(r->attributes & FILE_ATTRIBUTE_DIRECTORY) &&
			    !u->name_conflict && same_name(c, r, u))
			{
				if (!r->origin || !r->installed ||
				    (r->present == u->present &&
				     r->installed->version ==
					     u->gsvn_version &&
				     GUID_equal(&r->installed->db_guid,
						&u->gsvn_db_guid)))
				{
					continue;
				}
			}
			status = dfsr_apply(c, u, r, false, false);
			NT_STATUS_NOT_OK_RETURN(status);
		}
		status = dfsr_state_range(c, &finished);
		NT_STATUS_NOT_OK_RETURN(status);
		range.low = finished.high;
		TALLOC_FREE(page);
	}
	return NT_STATUS_OK;
}

static int close_client(struct dfsr_client *c)
{
	if (c->sql) {
		sqlite3_close_v2(c->sql);
	}
	if (c->rootfd >= 0) {
		close(c->rootfd);
	}
	return 0;
}

NTSTATUS dfsr_sync(TALLOC_CTX *ctx,
		   struct loadparm_context *lp,
		   struct cli_credentials *creds,
		   struct tevent_context *ev,
		   struct dfsr_target *target,
		   const char *state_path,
		   uint32_t *applied)
{
	struct dfsr_client *c = talloc_zero(ctx, struct dfsr_client);
	struct dcerpc_pipe *pipe = NULL;
	struct remote_index idx = {0};
	char *binding;
	enum frstrans_ProtocolVersion protocol;
	uint32_t flags, i, k;
	WERROR result = WERR_OK;
	NTSTATUS status;
	if (!c) {
		return NT_STATUS_NO_MEMORY;
	}
	c->target = target;
	c->lp = lp;
	c->rootfd = -1;
	talloc_set_destructor(c, close_client);
	c->folder_text = GUID_string(c, &target->folder);
	binding = talloc_asprintf(c,
				  "5bc1ed07-f5f5-485f-9dfd-6fd0acf9a23c@ncacn_"
				  "ip_tcp:%s[seal,krb5]",
				  target->server);
	if (!binding || !c->folder_text) {
		return NT_STATUS_NO_MEMORY;
	}
	c->rootfd = open(target->root,
			 O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (c->rootfd < 0 || fstat(c->rootfd, &c->root) != 0) {
		return map_nt_error_from_unix_common(errno);
	}
	status = dfsr_state_open(c, state_path);
	NT_STATUS_NOT_OK_RETURN(status);
	status = dcerpc_pipe_connect(
		c, &pipe, binding, &ndr_table_frstrans, creds, ev, lp);
	NT_STATUS_NOT_OK_RETURN(status);
	c->binding = pipe->binding_handle;
	status = dcerpc_frstrans_EstablishConnection(
		c->binding,
		c,
		target->group,
		target->connection,
		FRSTRANS_PROTOCOL_VERSION_W2K12R2,
		0,
		&protocol,
		&flags,
		&result);
	status = rpc_status(status, result);
	NT_STATUS_NOT_OK_RETURN(status);
	status = dcerpc_frstrans_EstablishSession(
		c->binding, c, target->connection, target->folder, &result);
	status = rpc_status(status, result);
	NT_STATUS_NOT_OK_RETURN(status);
	status = version_vector(c,
				c,
				FRSTRANS_VERSION_REQUEST_NORMAL_SYNC,
				&c->vector);
	NT_STATUS_NOT_OK_RETURN(status);
	status = dfsr_open_journal(c);
	NT_STATUS_NOT_OK_RETURN(status);
	status = dfsr_feedback(c);
	NT_STATUS_NOT_OK_RETURN(status);
	status = reconcile(c, c, &idx);
	NT_STATUS_NOT_OK_RETURN(status);
	for (i = 0; i < c->vector.version_vector_count; i++) {
		struct frstrans_JournalVector missing = {0};
		status = dfsr_missing_ranges(c,
					     c,
					     &c->vector.version_vector[i],
					     &missing);
		NT_STATUS_NOT_OK_RETURN(status);
		for (k = 0; k < missing.count; k++) {
			status = apply_range(c, &idx, missing.ranges[k]);
			NT_STATUS_NOT_OK_RETURN(status);
		}
	}
	*applied = c->applied;
	return NT_STATUS_OK;
}
