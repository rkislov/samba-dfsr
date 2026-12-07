/* Durable client catalog shared with earlier DFS-R builds.
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include "includes.h"
#include "system/filesys.h"
#include "dfsr/client.h"

static NTSTATUS db_error(sqlite3 *db, int rc)
{
	DBG_ERR("DFS-R catalog: %s\n", sqlite3_errmsg(db));
	switch (rc) {
	case SQLITE_NOMEM:
		return NT_STATUS_NO_MEMORY;
	case SQLITE_BUSY:
	case SQLITE_LOCKED:
		return NT_STATUS_RETRY;
	case SQLITE_FULL:
		return NT_STATUS_DISK_FULL;
	case SQLITE_CORRUPT:
		return NT_STATUS_INTERNAL_DB_CORRUPTION;
	default:
		return NT_STATUS_UNSUCCESSFUL;
	}
}

NTSTATUS dfsr_query(struct dfsr_client *c,
		    sqlite3_stmt **statement,
		    const char *format,
		    ...)
{
	va_list ap;
	char *sql = NULL;
	int rc;
	va_start(ap, format);
	sql = sqlite3_vmprintf(format, ap);
	va_end(ap);
	if (sql == NULL) {
		return NT_STATUS_NO_MEMORY;
	}
	rc = sqlite3_prepare_v2(c->sql, sql, -1, statement, NULL);
	sqlite3_free(sql);
	return rc == SQLITE_OK ? NT_STATUS_OK : db_error(c->sql, rc);
}

NTSTATUS dfsr_exec(struct dfsr_client *c, const char *format, ...)
{
	va_list ap;
	char *sql = NULL;
	int rc;
	va_start(ap, format);
	sql = sqlite3_vmprintf(format, ap);
	va_end(ap);
	if (sql == NULL) {
		return NT_STATUS_NO_MEMORY;
	}
	rc = sqlite3_exec(c->sql, sql, NULL, NULL, NULL);
	sqlite3_free(sql);
	return rc == SQLITE_OK ? NT_STATUS_OK : db_error(c->sql, rc);
}

NTSTATUS dfsr_state_open(struct dfsr_client *c, const char *filename)
{
	static const struct {
		const char *name, *type;
	} extra[] = {{"local_file_id", "TEXT"},
		     {"content_set", "TEXT"},
		     {"local_mtime_ns", "INTEGER"},
		     {"local_cookie", "BLOB"}};
	NTSTATUS status;
	size_t i;
	int rc = sqlite3_open_v2(filename,
				 &c->sql,
				 SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
				 NULL);
	if (rc != SQLITE_OK) {
		return db_error(c->sql, rc);
	}
	sqlite3_busy_timeout(c->sql, 5000);
	status = dfsr_exec(c, "BEGIN IMMEDIATE");
	NT_STATUS_NOT_OK_RETURN(status);
	status = dfsr_exec(
		c,
		"CREATE TABLE IF NOT EXISTS entries (uid_db_guid TEXT NOT "
		"NULL,"
		"uid_version INTEGER NOT NULL,path TEXT NOT NULL,present "
		"INTEGER NOT NULL,"
		"local_file_id TEXT,content_set TEXT,local_mtime_ns "
		"INTEGER,local_cookie BLOB,"
		"PRIMARY KEY(uid_db_guid,uid_version));"
		"CREATE TABLE IF NOT EXISTS vectors(db_guid TEXT PRIMARY "
		"KEY,high_version INTEGER NOT NULL);"
		"CREATE TABLE IF NOT EXISTS received_ranges(db_guid TEXT NOT "
		"NULL,low INTEGER NOT NULL,"
		"high INTEGER NOT NULL,PRIMARY KEY(db_guid,low));"
		"CREATE TABLE IF NOT EXISTS conflict_scans(connection TEXT "
		"NOT NULL,folder TEXT NOT NULL,"
		"revision TEXT NOT NULL,PRIMARY KEY(connection,folder));"
		"CREATE TABLE IF NOT EXISTS vacated_directories(folder TEXT "
		"NOT NULL,parent_guid TEXT NOT NULL,"
		"parent_version INTEGER NOT NULL,name TEXT NOT NULL,PRIMARY "
		"KEY(folder,parent_guid,parent_version,name))");
	for (i = 0; NT_STATUS_IS_OK(status) && i < ARRAY_SIZE(extra); i++) {
		if (sqlite3_table_column_metadata(c->sql,
						  NULL,
						  "entries",
						  extra[i].name,
						  NULL,
						  NULL,
						  NULL,
						  NULL,
						  NULL) == SQLITE_OK)
		{
			continue;
		}
		status = dfsr_exec(c,
				   "ALTER TABLE entries ADD COLUMN %s %s",
				   extra[i].name,
				   extra[i].type);
		if (NT_STATUS_IS_OK(status) &&
		    strcmp(extra[i].name, "content_set") == 0)
		{
			status = dfsr_exec(
				c,
				"UPDATE entries SET content_set=(SELECT "
				"uid_db_guid FROM entries "
				"WHERE path='' AND uid_version=1) WHERE "
				"1=(SELECT count(*) FROM entries "
				"WHERE path='' AND uid_version=1)");
		}
	}
	if (!NT_STATUS_IS_OK(status)) {
		dfsr_exec(c, "ROLLBACK");
		return status;
	}
	return dfsr_exec(c, "COMMIT");
}

NTSTATUS dfsr_state_identity(TALLOC_CTX *ctx,
			     struct dfsr_client *c,
			     const struct GUID *db,
			     uint64_t version,
			     struct dfsr_identity *id)
{
	struct GUID_txt_buf guid;
	sqlite3_stmt *q = NULL;
	int rc;
	NTSTATUS status = dfsr_query(
		c,
		&q,
		"SELECT path,local_file_id,local_cookie,present FROM entries "
		"WHERE uid_db_guid=%Q AND uid_version=%lld AND "
		"(content_set=%Q OR content_set IS NULL)",
		GUID_buf_string(db, &guid),
		(sqlite3_int64)version,
		c->folder_text);
	NT_STATUS_NOT_OK_RETURN(status);
	ZERO_STRUCTP(id);
	rc = sqlite3_step(q);
	if (rc == SQLITE_ROW) {
		const char *fid = (const char *)sqlite3_column_text(q, 1);
		id->path = talloc_strdup(ctx,
					 (const char *)sqlite3_column_text(q,
									   0));
		id->file_id = fid ? talloc_strdup(ctx, fid) : NULL;
		id->cookie = data_blob_talloc(ctx,
					      sqlite3_column_blob(q, 2),
					      sqlite3_column_bytes(q, 2));
		id->present = sqlite3_column_int(q, 3) != 0;
		if (!id->path || (fid && !id->file_id) ||
		    (sqlite3_column_bytes(q, 2) && !id->cookie.data))
		{
			status = NT_STATUS_NO_MEMORY;
		}
	} else if (rc != SQLITE_DONE) {
		status = db_error(c->sql, rc);
	}
	sqlite3_finalize(q);
	return status;
}

NTSTATUS dfsr_state_record(struct dfsr_client *c,
			   const struct frstrans_ReplicaId *uid,
			   const char *relative,
			   int fd)
{
	struct GUID_txt_buf guid;
	struct stat st;
	struct timespec mt;
	char buf[160];
	ssize_t n = -1;
	sqlite3_stmt *q = NULL;
	int rc;
	NTSTATUS status;
	if (fstat(fd, &st) != 0) {
		return map_nt_error_from_unix_common(errno);
	}
	mt = get_mtimespec(&st);
#ifdef HAVE_SYS_XATTR_H
	n = fgetxattr(fd, "user.samba.dfsr.uid", buf, sizeof(buf));
	if (n < 0 && errno != ENOATTR && errno != EACCES && errno != EPERM &&
	    errno != ERANGE && errno != ENOTSUP)
	{
		return map_nt_error_from_unix_common(errno);
	}
#endif
	status = dfsr_query(c,
			    &q,
			    "INSERT OR REPLACE INTO "
			    "entries(uid_db_guid,uid_version,path,present,"
			    "local_file_id,content_set,local_mtime_ns,local_"
			    "cookie) VALUES(%Q,%lld,%Q,1,"
			    "'%llu:%llu',%Q,?1,?2)",
			    GUID_buf_string(&uid->db_guid, &guid),
			    (sqlite3_int64)uid->version,
			    relative,
			    (sqlite3_uint64)st.st_dev,
			    (sqlite3_uint64)st.st_ino,
			    c->folder_text);
	NT_STATUS_NOT_OK_RETURN(status);
	if (S_ISREG(st.st_mode)) {
		sqlite3_bind_int64(
			q, 1, (int64_t)mt.tv_sec * 1000000000 + mt.tv_nsec);
	}
	if (n > 0) {
		sqlite3_bind_blob(q, 2, buf, n, SQLITE_TRANSIENT);
	}
	rc = sqlite3_step(q);
	sqlite3_finalize(q);
	return rc == SQLITE_DONE ? NT_STATUS_OK : db_error(c->sql, rc);
}

NTSTATUS dfsr_missing_ranges(TALLOC_CTX *ctx,
			     struct dfsr_client *c,
			     const struct frstrans_VersionVector *v,
			     struct frstrans_JournalVector *missing)
{
	struct GUID_txt_buf buf;
	const char *db = GUID_buf_string(&v->db_guid, &buf);
	sqlite3_stmt *q = NULL;
	uint64_t cursor = v->low;
	int rc;
	NTSTATUS status;
	ZERO_STRUCTP(missing);
	status = dfsr_query(
		c,
		&q,
		"SELECT low,high FROM (SELECT 0 AS low,high_version AS high "
		"FROM vectors WHERE db_guid=%Q UNION ALL SELECT low,high FROM "
		"received_ranges WHERE db_guid=%Q "
		"UNION ALL SELECT %lld,%lld) WHERE high>%lld AND low<=%lld "
		"ORDER BY low,high",
		db,
		db,
		(sqlite3_int64)v->high,
		(sqlite3_int64)v->high,
		(sqlite3_int64)cursor,
		(sqlite3_int64)v->high);
	NT_STATUS_NOT_OK_RETURN(status);
	while ((rc = sqlite3_step(q)) == SQLITE_ROW) {
		uint64_t low = sqlite3_column_int64(q, 0),
			 high = sqlite3_column_int64(q, 1);
		if (cursor < low) {
			struct frstrans_VersionVector *ranges = talloc_realloc(
				ctx,
				missing->ranges,
				struct frstrans_VersionVector,
				missing->count + 1);
			if (!ranges) {
				status = NT_STATUS_NO_MEMORY;
				break;
			}
			missing->ranges = ranges;
			ranges[missing->count++] =
				(struct frstrans_VersionVector){
					.db_guid = v->db_guid,
					.low = cursor,
					.high = low};
		}
		cursor = MAX(cursor, high);
	}
	if (NT_STATUS_IS_OK(status) && rc != SQLITE_DONE) {
		status = db_error(c->sql, rc);
	}
	sqlite3_finalize(q);
	return status;
}

NTSTATUS dfsr_state_range(struct dfsr_client *c,
			  const struct frstrans_VersionVector *v)
{
	struct GUID_txt_buf buf;
	const char *db = GUID_buf_string(&v->db_guid, &buf);
	sqlite3_stmt *q = NULL;
	sqlite3_int64 low = v->low, high = v->high;
	NTSTATUS status = dfsr_exec(c, "BEGIN IMMEDIATE");
	NT_STATUS_NOT_OK_RETURN(status);
	status = dfsr_query(c,
			    &q,
			    "SELECT min(low),max(high) FROM (SELECT 0 AS "
			    "low,high_version AS high "
			    "FROM vectors WHERE db_guid=%Q UNION ALL SELECT "
			    "low,high FROM received_ranges WHERE db_guid=%Q) "
			    "WHERE low<=%lld AND high>=%lld",
			    db,
			    db,
			    high,
			    low);
	if (NT_STATUS_IS_OK(status)) {
		int rc = sqlite3_step(q);
		if (rc != SQLITE_ROW) {
			status = db_error(c->sql, rc);
		} else if (sqlite3_column_type(q, 0) != SQLITE_NULL) {
			low = MIN(low, sqlite3_column_int64(q, 0));
			high = MAX(high, sqlite3_column_int64(q, 1));
		}
		sqlite3_finalize(q);
	}
	if (NT_STATUS_IS_OK(status)) {
		status = dfsr_exec(c,
				   "DELETE FROM received_ranges WHERE "
				   "db_guid=%Q AND low<=%lld AND high>=%lld",
				   db,
				   high,
				   low);
	}
	if (NT_STATUS_IS_OK(status)) {
		status = low == 0 ? dfsr_exec(c,
					      "INSERT OR REPLACE INTO vectors "
					      "VALUES(%Q,%lld)",
					      db,
					      high)
				  : dfsr_exec(c,
					      "INSERT INTO received_ranges "
					      "VALUES(%Q,%lld,%lld)",
					      db,
					      low,
					      high);
	}
	if (!NT_STATUS_IS_OK(status)) {
		dfsr_exec(c, "ROLLBACK");
		return status;
	}
	return dfsr_exec(c, "COMMIT");
}
