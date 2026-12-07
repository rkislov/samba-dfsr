/*
   Unix SMB/CIFS implementation.
   MS-FRS2 local version journal.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.
*/

#include "includes.h"
#include "system/filesys.h"
#include "system/dir.h"
#include "lib/util/byteorder.h"
#include "lib/util/charset/charset.h"
#include "lib/util/tsort.h"
#include "lib/util/util_tdb.h"
#include "lib/tdb_wrap/tdb_wrap.h"
#include "libcli/smb/smb_constants.h"
#include "librpc/gen_ndr/ndr_frstrans.h"
#include "param/param.h"
#include "rpc_server/frstrans/journal.h"
#include <fnmatch.h>

#define FRSTRANS_JOURNAL_FORMAT 2
#define FRSTRANS_FIRST_FILE_VSN 9
#define FRSTRANS_MAX_DEPTH 64
#define FRSTRANS_MAX_PATH 4096
#define FRSTRANS_MAX_VISITED (4 * FRSTRANS_JOURNAL_MAX_RECORDS)

struct frstrans_path_index {
	uint64_t parent;
	const char *name;
	uint32_t record;
	DATA_BLOB identity;
};

struct frstrans_scan {
	struct frstrans_Journal *journal;
	const struct frstrans_source *source;
	struct frstrans_path_index *live_paths;
	struct frstrans_path_index *live_ids;
	struct tdb_context *db;
	uint32_t id_count;
	bool *seen;
	uint32_t live_count;
	uint32_t old_count;
	uint32_t capacity;
	uint32_t visited;
};

/* Takes ownership of dirfd. Every path component must be a real entry. */
static int open_replication_path(TALLOC_CTX *mem_ctx,
				 int dirfd,
				 const char *path,
				 bool directory)
{
	char *component = NULL;
	char *cursor = NULL;
	int fd;

	if (path[0] == '\0' || strlen(path) >= FRSTRANS_MAX_PATH) {
		close(dirfd);
		errno = EINVAL;
		return -1;
	}

	cursor = talloc_strdup(mem_ctx, path);
	if (cursor == NULL) {
		close(dirfd);
		errno = ENOMEM;
		return -1;
	}

	fd = dirfd;
	while (fd >= 0 && (component = strsep(&cursor, "/")) != NULL) {
		int next_fd;
		int saved_errno;

		if (component[0] == '\0' || strequal(component, ".") ||
		    strequal(component, "..")) {
			close(fd);
			errno = EINVAL;
			return -1;
		}

		int flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;

		if (cursor != NULL || directory) {
			flags |= O_DIRECTORY;
		}
		next_fd = openat(fd, component, flags);
		saved_errno = errno;
		close(fd);
		errno = saved_errno;
		fd = next_fd;
	}
	return fd;
}

static int open_replication_root(TALLOC_CTX *mem_ctx, const char *path)
{
	int fd;

	if (path[0] != '/') {
		errno = EINVAL;
		return -1;
	}
	fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0) {
		return -1;
	}
	return open_replication_path(mem_ctx, fd, path + 1, true);
}

bool frstrans_journal_stat_matches(const struct frstrans_Journal *journal,
				  const struct frstrans_JournalRecord *entry,
				  const struct stat *st)
{
	bool directory = (entry->attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;

	return st->st_dev == journal->root_device &&
	       st->st_ino == entry->inode &&
	       (directory ? S_ISDIR(st->st_mode) : S_ISREG(st->st_mode)) &&
	       st->st_size == entry->size &&
	       unix_timespec_to_nt_time(get_mtimespec(st)) == entry->mtime &&
	       unix_timespec_to_nt_time(get_ctimespec(st)) == entry->ctime;
}

NTSTATUS frstrans_journal_open_entry(TALLOC_CTX *mem_ctx,
				    const struct frstrans_Journal *journal,
				    const struct frstrans_JournalRecord *entry,
				    int *result,
				    struct stat *st)
{
	bool directory = (entry->attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
	int fd = open_replication_root(mem_ctx, journal->root);
	NTSTATUS status;

	if (fd < 0) {
		return map_nt_error_from_unix_common(errno);
	}
	if (fstat(fd, st) != 0) {
		status = map_nt_error_from_unix_common(errno);
		close(fd);
		return status;
	}
	if (st->st_dev != journal->root_device || st->st_ino != journal->root_inode) {
		close(fd);
		return NT_STATUS_WRONG_VOLUME;
	}
	if (entry->path[0] != '\0') {
		fd = open_replication_path(mem_ctx, fd, entry->path, directory);
		if (fd < 0) {
			return map_nt_error_from_unix_common(errno);
		}
		if (fstat(fd, st) != 0) {
			status = map_nt_error_from_unix_common(errno);
			close(fd);
			return status;
		}
	}
	if (!frstrans_journal_stat_matches(journal, entry, st)) {
		close(fd);
		return NT_STATUS_RETRY;
	}
	*result = fd;
	return NT_STATUS_OK;
}

static const char *entry_name(const char *path)
{
	const char *slash = strrchr(path, '/');

	return slash == NULL ? path : slash + 1;
}

static int compare_paths(const void *p1, const void *p2)
{
	const struct frstrans_path_index *a = p1;
	const struct frstrans_path_index *b = p2;

	int cmp = NUMERIC_CMP(a->parent, b->parent);

	return cmp != 0 ? cmp : strcmp(a->name, b->name);
}

static int compare_ids(const void *p1, const void *p2)
{
	const struct frstrans_path_index *a = p1;
	const struct frstrans_path_index *b = p2;

	return data_blob_cmp(&a->identity, &b->identity);
}

/* An inode number alone can be reused between successive scans. Prefer the
 * filesystem's opaque export handle, which includes the inode generation.
 * Where export handles are unavailable, pair birth time with the inode. */
static NTSTATUS file_identity(TALLOC_CTX *mem_ctx, int fd, const char *name,
			      const struct stat *st, DATA_BLOB *id)
{
	struct timespec birth = {0};

	if (!S_ISDIR(st->st_mode) && (!S_ISREG(st->st_mode) || st->st_nlink != 1)) {
		return NT_STATUS_OK;
	}
#if defined(__linux__) && defined(MAX_HANDLE_SZ)
	{
		union {
			struct file_handle handle;
			uint8_t buffer[sizeof(struct file_handle) + MAX_HANDLE_SZ];
		} h = {.handle.handle_bytes = MAX_HANDLE_SZ};
		int mount_id;

		int ret = name_to_handle_at(fd, name, &h.handle, &mount_id, 0);

		if (ret == 0 &&
		    h.handle.handle_bytes > 0 && h.handle.handle_bytes <= MAX_HANDLE_SZ) {
			*id = data_blob_talloc(mem_ctx, NULL, 5 + h.handle.handle_bytes);
			if (id->data == NULL) {
				return NT_STATUS_NO_MEMORY;
			}
			id->data[0] = 'H';
			SIVAL(id->data, 1, h.handle.handle_type);
			memcpy(id->data + 5, h.handle.f_handle, h.handle.handle_bytes);
			return NT_STATUS_OK;
		}
		if (ret < 0 && errno != ENOSYS && errno != EOPNOTSUPP &&
		    errno != EOVERFLOW && errno != EINVAL &&
		    errno != EPERM && errno != EACCES) {
			return map_nt_error_from_unix_common(errno);
		}
	}
#endif
#if defined(__linux__) && defined(STATX_BTIME)
	{
		struct statx sx;

		if (statx(fd, name, AT_SYMLINK_NOFOLLOW, STATX_BTIME | STATX_INO, &sx) == 0 &&
		    (sx.stx_mask & STATX_BTIME) && sx.stx_ino == st->st_ino) {
			birth.tv_sec = sx.stx_btime.tv_sec;
			birth.tv_nsec = sx.stx_btime.tv_nsec;
		}
	}
#elif defined(HAVE_STRUCT_STAT_ST_BIRTHTIMESPEC_TV_NSEC)
	birth = st->st_birthtimespec;
#elif defined(HAVE_STRUCT_STAT_ST_BIRTHTIMENSEC)
	birth.tv_sec = st->st_birthtime;
	birth.tv_nsec = st->st_birthtimenspec;
#endif
	if (birth.tv_sec != 0 || birth.tv_nsec != 0) {
		*id = data_blob_talloc(mem_ctx, NULL, 21);
		if (id->data == NULL) {
			return NT_STATUS_NO_MEMORY;
		}
		id->data[0] = 'B';
		SBVAL(id->data, 1, st->st_ino);
		SBVAL(id->data, 9, birth.tv_sec);
		SIVAL(id->data, 17, birth.tv_nsec);
	}
	return NT_STATUS_OK;
}

/* Optional records in the snapshot transaction. Old journals acquire them
 * on their next scan without changing existing UIDs or advertising edits. */
static TDB_DATA identity_key(uint8_t key[9], uint64_t uid)
{
	key[0] = 'I';
	SBVAL(key, 1, uid);
	return make_tdb_data(key, 9);
}

static NTSTATUS save_identity(struct tdb_context *db, uint64_t uid, DATA_BLOB id)
{
	uint8_t key_buf[9];
	TDB_DATA key = identity_key(key_buf, uid);
	int ret;

	if (id.length == 0) {
		ret = tdb_delete(db, key);
		if (ret < 0 && tdb_error(db) == TDB_ERR_NOEXIST) {
			return NT_STATUS_OK;
		}
	} else {
		ret = tdb_store(db, key, make_tdb_data(id.data, id.length), TDB_REPLACE);
	}
	return ret == 0 ? NT_STATUS_OK : map_nt_error_from_tdb(tdb_error(db));
}

static int compare_versions(const void *p1, const void *p2)
{
	const struct frstrans_JournalRecord *a = p1;
	const struct frstrans_JournalRecord *b = p2;

	return NUMERIC_CMP(a->version, b->version);
}

/* Earlier journals assigned ordinary files reserved UID versions 2 through 8. */
static NTSTATUS upgrade_journal_uids(struct frstrans_Journal *journal)
{
	uint64_t replacement[FRSTRANS_FIRST_FILE_VSN] = {0};
	uint32_t i;

	journal->high_version = MAX(journal->high_version, FRSTRANS_FIRST_FILE_VSN - 1);
	for (i = 0; i < journal->count; i++) {
		uint64_t uid = journal->records[i].uid;

		if (uid > 1 && uid < ARRAY_SIZE(replacement)) {
			if (journal->high_version == UINT64_MAX) {
				return NT_STATUS_INSUFFICIENT_RESOURCES;
			}
			replacement[uid] = ++journal->high_version;
		}
	}
	for (i = 0; i < journal->count; i++) {
		struct frstrans_JournalRecord *r = &journal->records[i];
		uint64_t uid = r->uid < ARRAY_SIZE(replacement) ? replacement[r->uid] : 0;
		uint64_t parent = r->parent < ARRAY_SIZE(replacement) ? replacement[r->parent] : 0;

		if (uid == 0 && parent == 0) {
			continue;
		}
		if (journal->high_version == UINT64_MAX) {
			return NT_STATUS_INSUFFICIENT_RESOURCES;
		}
		if (uid != 0) {
			r->uid = uid;
		}
		if (parent != 0) {
			r->parent = parent;
		}
		r->version = ++journal->high_version;
	}
	journal->format_version = FRSTRANS_JOURNAL_FORMAT;
	return NT_STATUS_OK;
}

/* The snapshot keeps local slot numbers. A separate record binds an
 * imported slot to its immutable on-wire UID, including after deletion. */
static TDB_DATA origin_key(uint8_t key[9], uint64_t slot)
{
	key[0] = 'U';
	SBVAL(key, 1, slot);
	return make_tdb_data(key, 9);
}

static NTSTATUS load_origin(struct frstrans_scan *scan,
			    struct frstrans_JournalRecord *record)
{
	uint8_t key[9];
	TDB_DATA data = tdb_fetch(scan->db, origin_key(key, record->uid));
	DATA_BLOB blob;
	enum ndr_err_code err;

	if (data.dptr == NULL) {
		return tdb_error(scan->db) == TDB_ERR_NOEXIST ? NT_STATUS_OK :
			map_nt_error_from_tdb(tdb_error(scan->db));
	}
	record->origin = talloc(scan->journal, struct frstrans_ReplicaId);
	if (record->origin == NULL) {
		SAFE_FREE(data.dptr);
		return NT_STATUS_NO_MEMORY;
	}
	blob = data_blob_const(data.dptr, data.dsize);
	err = ndr_pull_struct_blob_all(&blob, record->origin, record->origin,
		(ndr_pull_flags_fn_t)ndr_pull_frstrans_ReplicaId);
	SAFE_FREE(data.dptr);
	return ndr_map_error2ntstatus(err);
}

static NTSTATUS load_winner(struct frstrans_scan *scan, uint64_t uid, uint64_t inode,
			    struct frstrans_InstalledVersion **winner);

static NTSTATUS prepare_scan(TALLOC_CTX *mem_ctx, struct frstrans_scan *scan)
{
	struct frstrans_Journal *journal = scan->journal;
	uint32_t i;

	scan->old_count = journal->count;
	scan->capacity = journal->count;
	if (scan->old_count == 0) {
		return NT_STATUS_OK;
	}
	scan->live_paths = talloc_array(mem_ctx, struct frstrans_path_index,
					scan->old_count);
	scan->seen = talloc_zero_array(mem_ctx, bool, scan->old_count);
	scan->live_ids = talloc_array(mem_ctx, struct frstrans_path_index, scan->old_count);
	if (scan->live_paths == NULL || scan->seen == NULL || scan->live_ids == NULL) {
		return NT_STATUS_NO_MEMORY;
	}
	for (i = 0; i < scan->old_count; ++i) {
		struct frstrans_JournalRecord *record = &journal->records[i];
		struct frstrans_path_index index = {
			.parent = record->parent,
			.name = entry_name(record->path),
			.record = i,
		};
		uint8_t key[9];
		TDB_DATA data;

		NTSTATUS status = load_origin(scan, record);
		if (!NT_STATUS_IS_OK(status)) {
			return status;
		}

		/* A local edit or delete inherits the accepted object's fence.
		 * Its former GVSN and clock belong solely to the incoming update. */
		if (record->origin != NULL) {
			struct frstrans_InstalledVersion *previous = NULL;
			status = load_winner(scan, record->uid, record->inode, &previous);
			if (!NT_STATUS_IS_OK(status)) {
				return status;
			}
			if (previous != NULL) {
				record->origin_fence = previous->fence;
			}
		}

		if (!record->present) {
			continue;
		}
		if (record->uid != 1) {
			data = tdb_fetch(scan->db, identity_key(key, record->uid));
			if (data.dptr != NULL) {
				index.identity = data_blob_talloc(mem_ctx, data.dptr, data.dsize);
				SAFE_FREE(data.dptr);
				if (index.identity.data == NULL) {
					return NT_STATUS_NO_MEMORY;
				}
				scan->live_ids[scan->id_count++] = index;
			} else if (tdb_error(scan->db) != TDB_ERR_NOEXIST) {
				return map_nt_error_from_tdb(tdb_error(scan->db));
			}
		}
		scan->live_paths[scan->live_count++] = index;
	}
	qsort(scan->live_paths, scan->live_count, sizeof(*scan->live_paths),
	      compare_paths);
	qsort(scan->live_ids, scan->id_count, sizeof(*scan->live_ids), compare_ids);
	return NT_STATUS_OK;
}

/* The inode is part of the key so an interrupted replacement cannot hide
 * the version currently installed. The pull worker pins the new inode
 * in staging until publication. */
static TDB_DATA winner_key(uint8_t key[17], uint64_t uid, uint64_t inode)
{
	key[0] = 'W';
	SBVAL(key, 1, uid);
	SBVAL(key, 9, inode);
	return make_tdb_data(key, 17);
}

static NTSTATUS load_winner(struct frstrans_scan *scan, uint64_t uid, uint64_t inode,
			    struct frstrans_InstalledVersion **winner)
{
	uint8_t key[17];
	TDB_DATA data = tdb_fetch(scan->db, winner_key(key, uid, inode));
	DATA_BLOB blob;
	enum ndr_err_code err;

	if (data.dptr == NULL) {
		return tdb_error(scan->db) == TDB_ERR_NOEXIST ? NT_STATUS_OK :
			map_nt_error_from_tdb(tdb_error(scan->db));
	}
	*winner = talloc(scan->journal, struct frstrans_InstalledVersion);
	if (*winner == NULL) {
		SAFE_FREE(data.dptr);
		return NT_STATUS_NO_MEMORY;
	}
	blob = data_blob_const(data.dptr, data.dsize);
	err = ndr_pull_struct_blob_all(&blob, *winner, *winner,
		(ndr_pull_flags_fn_t)ndr_pull_frstrans_InstalledVersion);
	SAFE_FREE(data.dptr);
	return ndr_map_error2ntstatus(err);
}

static char *vacated_name_key(TALLOC_CTX *ctx, uint64_t parent, const char *name)
{
	return talloc_asprintf(ctx, "vacated/%"PRIu64"/%s", parent, name);
}

static NTSTATUS observe_entry(struct frstrans_scan *scan,
			      const char *path,
			      uint64_t parent,
			      const struct stat *st,
			      DATA_BLOB id,
			      uint64_t *uid)
{
	struct frstrans_Journal *journal = scan->journal;
	struct frstrans_JournalRecord *record = NULL;
	struct frstrans_path_index key = {
		.parent = parent, .name = entry_name(path), .identity = id,
	};
	const struct frstrans_path_index *index = NULL;
	struct frstrans_path_index restored = {0};
	uint8_t restore_key[9] = {'R'};
	bool renamed = false;
	NTSTATUS status;
	NTTIME mt = unix_timespec_to_nt_time(get_mtimespec(st));
	NTTIME ct = unix_timespec_to_nt_time(get_ctimespec(st));
	uint32_t attributes = S_ISDIR(st->st_mode) ?
		FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_ARCHIVE;

	if (scan->live_count != 0) {
		index = bsearch(&key, scan->live_paths, scan->live_count,
				sizeof(*scan->live_paths), compare_paths);
	}
	/* Only the pull worker may reconnect a staged inode to a deleted UID. */
	if (index == NULL && S_ISREG(st->st_mode)) {
		TDB_DATA data;
		uint32_t i;
		SBVAL(restore_key, 1, st->st_ino);
		data = tdb_fetch(scan->db, make_tdb_data(restore_key, sizeof(restore_key)));
		if (data.dptr != NULL) {
			uint64_t restored_uid;
			if (data.dsize != 8) {
				SAFE_FREE(data.dptr);
				return NT_STATUS_INTERNAL_DB_CORRUPTION;
			}
			restored_uid = BVAL(data.dptr, 0);
			SAFE_FREE(data.dptr);
			for (i = 0; i < scan->old_count; ++i) {
				record = &journal->records[i];
				if (!record->present && record->uid == restored_uid &&
				    record->parent == parent && strcmp(record->path, path) == 0) {
					restored.record = i;
					index = &restored;
					break;
				}
			}
			record = NULL;
		} else if (tdb_error(scan->db) != TDB_ERR_NOEXIST) {
			return map_nt_error_from_tdb(tdb_error(scan->db));
		}
	}
	if (index != NULL) {
		struct frstrans_InstalledVersion *winner = NULL;
		record = &journal->records[index->record];
		if (S_ISREG(st->st_mode) || record->origin != NULL) {
			status = load_winner(scan, record->uid, st->st_ino, &winner);
			if (!NT_STATUS_IS_OK(status)) {
				return status;
			}
		}
		/* The pull worker committed this inode and GVSN before rename(2).
		 * An ordinary replacement at this path still receives a new UID. */
		if (!scan->seen[index->record] && winner != NULL &&
		    winner->local_version == record->version &&
		    winner->inode == st->st_ino &&
		    winner->size == st->st_size &&
		    winner->mtime == mt) {
			if (!record->present || record->inode != st->st_ino) {
				if (journal->high_version == UINT64_MAX) {
					return NT_STATUS_INSUFFICIENT_RESOURCES;
				}
				status = save_identity(scan->db, record->uid, id);
				if (!NT_STATUS_IS_OK(status)) {
					return status;
				}
				if (!record->present) {
					uint8_t keybuf[17];
					if (tdb_delete(scan->db, make_tdb_data(restore_key, sizeof(restore_key))) != 0 ||
					    (tdb_delete(scan->db, winner_key(keybuf, record->uid, 0)) != 0 &&
					     tdb_error(scan->db) != TDB_ERR_NOEXIST)) {
						return map_nt_error_from_tdb(tdb_error(scan->db));
					}
					record->present = true;
				}
				record->inode = st->st_ino;
				record->mtime = mt;
				record->ctime = ct;
				record->size = st->st_size;
				journal->high_version++;
			}
			if (frstrans_journal_stat_matches(journal, record, st)) {
				record->installed = winner;
				scan->seen[index->record] = true;
				*uid = record->uid;
				if (strcmp(record->path, path) != 0) {
					record->path = talloc_strdup(journal, path);
					if (record->path == NULL) {
						return NT_STATUS_NO_MEMORY;
					}
				}
				return NT_STATUS_OK;
			}
		}
		if (!record->present || scan->seen[index->record] || record->inode != st->st_ino ||
		    record->attributes != attributes ||
		    (id.length != 0 && index->identity.length != 0 &&
		     id.data[0] == index->identity.data[0] && compare_ids(&key, index) != 0)) {
			record = NULL;
		}
	}
	if (record == NULL && id.length != 0 && scan->id_count != 0) {
		index = bsearch(&key, scan->live_ids, scan->id_count,
				sizeof(*scan->live_ids), compare_ids);
		/* Multiple previously visible names can also arise through bind
		 * mounts. The handle cannot identify which name was moved. */
		if (index != NULL &&
		    ((index > scan->live_ids && compare_ids(index - 1, index) == 0) ||
		     (index + 1 < scan->live_ids + scan->id_count &&
		      compare_ids(index + 1, index) == 0))) {
			index = NULL;
		}
		if (index != NULL && !scan->seen[index->record] &&
		    journal->records[index->record].inode == st->st_ino &&
		    journal->records[index->record].attributes == attributes) {
			record = &journal->records[index->record];
			record->parent = parent;
			renamed = true;
		}
	}
	if (record != NULL) {
		/* Descendants keep their (parent UID, name) and version when an
		 * ancestor moves. Only their local lookup paths need rebasing. */
		if (strcmp(record->path, path) != 0) {
			record->path = talloc_strdup(journal, path);
			if (record->path == NULL) {
				return NT_STATUS_NO_MEMORY;
			}
		}
		scan->seen[index->record] = true;
		*uid = record->uid;
		if (compare_ids(&key, index) != 0) {
			status = save_identity(scan->db, *uid, id);
			if (!NT_STATUS_IS_OK(status)) {
				return status;
			}
		}
		if (!renamed && record->mtime == mt && record->ctime == ct &&
		    record->size == st->st_size) {
			return NT_STATUS_OK;
		}
	}

	if (journal->high_version == UINT64_MAX) {
		return NT_STATUS_INSUFFICIENT_RESOURCES;
	}
	if (record == NULL) {
		const char *saved_path = NULL;

		if (journal->count == FRSTRANS_JOURNAL_MAX_RECORDS) {
			return NT_STATUS_INSUFFICIENT_RESOURCES;
		}
		if (journal->count == scan->capacity) {
			struct frstrans_JournalRecord *records = NULL;
			uint32_t capacity = MIN(FRSTRANS_JOURNAL_MAX_RECORDS,
						MAX(32, 2 * scan->capacity));

			records = talloc_realloc(journal, journal->records,
						 struct frstrans_JournalRecord, capacity);
			if (records == NULL) {
				return NT_STATUS_NO_MEMORY;
			}
			journal->records = records;
			scan->capacity = capacity;
		}
		saved_path = talloc_strdup(journal, path);
		if (saved_path == NULL) {
			return NT_STATUS_NO_MEMORY;
		}
		record = &journal->records[journal->count++];
		*record = (struct frstrans_JournalRecord) {
			.path = saved_path,
			.uid = parent == 0 ? 1 : journal->high_version + 1,
			.parent = parent,
			.inode = st->st_ino,
			.creation_time = MIN(mt, ct),
			.attributes = attributes,
			.present = true,
		};
		*uid = record->uid;
		if (id.length != 0) {
			status = save_identity(scan->db, *uid, id);
			if (!NT_STATUS_IS_OK(status)) {
				return status;
			}
		}
	}
	record->version = ++journal->high_version;
	if (renamed) {
		uint8_t value[16];
		char *vacated = vacated_name_key(journal, index->parent, index->name);
		if (vacated == NULL) {
			return NT_STATUS_NO_MEMORY;
		}
		SBVAL(value, 0, record->uid);
		SBVAL(value, 8, record->version);
		if (tdb_store(scan->db, string_term_tdb_data(vacated),
			      make_tdb_data(value, sizeof(value)), TDB_REPLACE) != 0) {
			return map_nt_error_from_tdb(tdb_error(scan->db));
		}
		TALLOC_FREE(vacated);
	}
	record->mtime = mt;
	record->ctime = ct;
	record->size = st->st_size;
	return NT_STATUS_OK;
}

/* Only the pull worker can create a receipt in the private TDB. An xattr
 * alone never supplies a UID. Match the published inode and the one-time
 * installation token before consuming the receipt in the scan transaction. */
static NTSTATUS observe_received_entry(TALLOC_CTX *frame, struct frstrans_scan *scan,
			     int dirfd, const char *name, const char *path,
			     uint64_t parent, const struct stat *st,
			     DATA_BLOB identity, uint64_t *slot)
{
	struct frstrans_Journal *j = scan->journal;
	struct frstrans_FileReceipt *receipt;
	struct frstrans_JournalRecord *rec = NULL;
	TDB_DATA key, data;
	DATA_BLOB blob;
	enum ndr_err_code err;
	NTSTATUS status;
	uint8_t ukey[9], wkey[17], token[16];
	uint8_t pending[25];
	struct stat opened;
	int fd, saved_errno;
	ssize_t bytes;
	uint32_t i;

	pending[0] = 'P';
	SBVAL(pending, 1, j->root_device);
	SBVAL(pending, 9, j->root_inode);
	SBVAL(pending, 17, st->st_ino);
	key = make_tdb_data(pending, sizeof(pending));
	data = tdb_fetch(scan->db, key);
	if (data.dptr == NULL) {
		if (tdb_error(scan->db) != TDB_ERR_NOEXIST) {
			return map_nt_error_from_tdb(tdb_error(scan->db));
		}
		return observe_entry(scan, path, parent, st, identity, slot);
	}
	receipt = talloc(j, struct frstrans_FileReceipt);
	if (receipt == NULL) {
		SAFE_FREE(data.dptr);
		return NT_STATUS_NO_MEMORY;
	}
	blob = data_blob_const(data.dptr, data.dsize);
	err = ndr_pull_struct_blob_all(&blob, receipt, receipt,
		(ndr_pull_flags_fn_t)ndr_pull_frstrans_FileReceipt);
	SAFE_FREE(data.dptr);
	if (!NDR_ERR_CODE_IS_SUCCESS(err)) {
		return ndr_map_error2ntstatus(err);
	}
	if (receipt->installed.inode != st->st_ino ||
	    !!(receipt->installed.attributes & FILE_ATTRIBUTE_DIRECTORY) != !!S_ISDIR(st->st_mode)) {
		return observe_entry(scan, path, parent, st, identity, slot);
	}
	fd = openat(dirfd, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) {
		return map_nt_error_from_unix_common(errno);
	}
	if (fstat(fd, &opened) != 0) {
		status = map_nt_error_from_unix_common(errno);
		close(fd);
		return status;
	}
	if (opened.st_dev != st->st_dev || opened.st_ino != st->st_ino ||
	    unix_timespec_to_nt_time(get_ctimespec(&opened)) != unix_timespec_to_nt_time(get_ctimespec(st))) {
		close(fd);
		return NT_STATUS_RETRY;
	}
	bytes = fgetxattr(fd, "user.samba.dfsr.install", token, sizeof(token));
	saved_errno = errno;
	close(fd);
	if (bytes < 0 && saved_errno != ENOATTR && saved_errno != ENOTSUP &&
	    saved_errno != EACCES && saved_errno != EPERM && saved_errno != ERANGE) {
		return map_nt_error_from_unix_common(saved_errno);
	}
	if ((bytes != sizeof(token) || memcmp(token, receipt->token, sizeof(token)) != 0) &&
	    !(bytes < 0 && receipt->published_ctime != 0 &&
	      all_zero(receipt->token, sizeof(receipt->token)) &&
	      receipt->published_ctime == unix_timespec_to_nt_time(get_ctimespec(st)))) {
		return observe_entry(scan, path, parent, st, identity, slot);
	}
	if ((receipt->published_ctime == 0 || (S_ISREG(st->st_mode) && st->st_nlink != 1)) &&
	    strcmp(path, receipt->path) != 0) {
		return observe_entry(scan, path, parent, st, identity, slot);
	}
	for (i = 0; i < scan->old_count; i++) {
		struct frstrans_JournalRecord *candidate = &j->records[i];
		struct frstrans_ReplicaId *id = candidate->origin;
		const struct GUID *uid_db = id != NULL ? &id->db_guid : &j->database_id;
		uint64_t uid_version = id != NULL ? id->version : candidate->uid;
		if (GUID_equal(uid_db, &receipt->uid.db_guid) &&
		    uid_version == receipt->uid.version) {
			if (!!(candidate->attributes & FILE_ATTRIBUTE_DIRECTORY) != !!S_ISDIR(st->st_mode)) {
				return NT_STATUS_INTERNAL_DB_CORRUPTION;
			}
			if (scan->seen[i]) {
				return NT_STATUS_RETRY;
			}
			rec = candidate;
			scan->seen[i] = true;
			break;
		}
	}
	if (rec == NULL) {
		/* Only this journal allocates UIDs in its own database. A
		 * returning move, including one following a tombstone, must
		 * reuse the original slot regardless of the destination name. */
		if (GUID_equal(&j->database_id, &receipt->uid.db_guid)) {
			return NT_STATUS_INTERNAL_DB_CORRUPTION;
		}
		status = observe_entry(scan, path, parent, st, identity, slot);
		if (!NT_STATUS_IS_OK(status)) {
			return status;
		}
		for (i = 0; i < j->count; i++) {
			if (j->records[i].uid == *slot) {
				rec = &j->records[i];
				break;
			}
		}
		if (rec == NULL || rec->origin != NULL) {
			return NT_STATUS_INTERNAL_DB_CORRUPTION;
		}
	}
	/* Previously scanned children had the old local slot on the wire.
	 * Republish their locations when a legacy directory acquires its
	 * canonical foreign UID. A newly discovered directory has no
	 * previously published children. */
	if (S_ISDIR(st->st_mode) && rec->origin == NULL &&
	    !GUID_equal(&j->database_id, &receipt->uid.db_guid)) {
		for (i = 0; i < scan->old_count; i++) {
			struct frstrans_JournalRecord *child = &j->records[i];
			if (child->present && child->parent == rec->uid) {
				if (j->high_version == UINT64_MAX) {
					return NT_STATUS_INSUFFICIENT_RESOURCES;
				}
				child->version = ++j->high_version;
			}
		}
	}
	if (j->high_version == UINT64_MAX) {
		return NT_STATUS_INSUFFICIENT_RESOURCES;
	}
	*slot = rec->uid;
	rec->origin = &receipt->uid;
	rec->present = true;
	rec->parent = parent;
	rec->path = talloc_strdup(j, path);
	if (rec->path == NULL) {
		return NT_STATUS_NO_MEMORY;
	}
	rec->inode = st->st_ino;
	rec->size = st->st_size;
	rec->mtime = unix_timespec_to_nt_time(get_mtimespec(st));
	rec->ctime = unix_timespec_to_nt_time(get_ctimespec(st));
	rec->creation_time = receipt->installed.create_time;
	rec->origin_fence = receipt->installed.fence;
	rec->version = ++j->high_version;
	status = save_identity(scan->db, rec->uid, identity);
	if (!NT_STATUS_IS_OK(status)) {
		return status;
	}
	err = ndr_push_struct_blob(&blob, frame, rec->origin,
		(ndr_push_flags_fn_t)ndr_push_frstrans_ReplicaId);
	if (!NDR_ERR_CODE_IS_SUCCESS(err)) {
		return ndr_map_error2ntstatus(err);
	}
	if (tdb_store(scan->db, origin_key(ukey, rec->uid), make_tdb_data(blob.data, blob.length),
		      TDB_REPLACE) != 0) {
		return map_nt_error_from_tdb(tdb_error(scan->db));
	}
	/* A local edit before the first scan keeps the imported UID but gets
	 * its own GVSN. */
	if (receipt->installed.version != 0 && strcmp(rec->path, receipt->path) == 0 &&
	    rec->mtime == receipt->installed.mtime && rec->size == receipt->installed.size &&
	    (receipt->published_ctime == 0 || receipt->published_ctime == rec->ctime)) {
		rec->installed = &receipt->installed;
		rec->installed->local_version = rec->version;
	}
	err = ndr_push_struct_blob(&blob, frame, &receipt->installed,
		(ndr_push_flags_fn_t)ndr_push_frstrans_InstalledVersion);
	if (!NDR_ERR_CODE_IS_SUCCESS(err)) {
		return ndr_map_error2ntstatus(err);
	}
	if (tdb_store(scan->db, winner_key(wkey, rec->uid, rec->inode),
		      make_tdb_data(blob.data, blob.length), TDB_REPLACE) != 0) {
		return map_nt_error_from_tdb(tdb_error(scan->db));
	}
	if (tdb_delete(scan->db, key) != 0) {
		return map_nt_error_from_tdb(tdb_error(scan->db));
	}
	return NT_STATUS_OK;
}

static NTSTATUS include_entry(TALLOC_CTX *mem_ctx,
			      const char *name,
			      const char * const *filters,
			      bool *include)
{
	char *folded = NULL;
	size_t utf16_len = 0;
	void *utf16 = NULL;
	size_t i;

	*include = false;
	if (strequal(name, "DfsrPrivate")) {
		return NT_STATUS_OK;
	}
	if (filters != NULL && filters[0] != NULL) {
		folded = strlower_talloc(mem_ctx, name);
		if (folded == NULL) {
			return NT_STATUS_NO_MEMORY;
		}
		for (i = 0; filters[i] != NULL; ++i) {
			if (fnmatch(filters[i], folded, 0) == 0) {
				return NT_STATUS_OK;
			}
		}
	}
	if (strpbrk(name, "\\:*?\"<>|") != NULL ||
	    !convert_string_talloc(mem_ctx, CH_UNIX, CH_UTF16LE,
				   name, strlen(name), &utf16, &utf16_len) ||
	    utf16_len > 260 * sizeof(uint16_t)) {
		return NT_STATUS_OBJECT_NAME_INVALID;
	}

	*include = true;
	return NT_STATUS_OK;
}

/* Receives ownership of fd on every path. */
static NTSTATUS scan_directory(TALLOC_CTX *mem_ctx,
				struct frstrans_scan *scan,
				int fd,
				const char *path,
				uint64_t uid,
				uint32_t depth,
				const struct stat *opened)
{
	DIR *dir = fdopendir(fd);
	struct stat after;
	NTSTATUS status = NT_STATUS_OK;

	if (dir == NULL) {
		status = map_nt_error_from_unix_common(errno);
		close(fd);
		return status;
	}

	for (;;) {
		TALLOC_CTX *frame = NULL;
		struct dirent *entry = NULL;
		struct stat st;
		struct stat child_st;
		const char *relative = NULL;
		const char * const *filters = NULL;
		bool include = false;
		uint64_t child_uid = 0;
		DATA_BLOB identity = data_blob_null;
		int child_fd;

		errno = 0;
		entry = readdir(dir);
		if (entry == NULL) {
			if (errno != 0) {
				status = map_nt_error_from_unix_common(errno);
			}
			break;
		}
		if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
			continue;
		}
		if (++scan->visited > FRSTRANS_MAX_VISITED) {
			status = NT_STATUS_INSUFFICIENT_RESOURCES;
			break;
		}
		if (fstatat(fd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
			status = map_nt_error_from_unix_common(errno);
			break;
		}
		if (st.st_dev != scan->journal->root_device ||
		    (!S_ISDIR(st.st_mode) && !S_ISREG(st.st_mode))) {
			continue;
		}

		frame = talloc_new(mem_ctx);
		if (frame == NULL) {
			status = NT_STATUS_NO_MEMORY;
			break;
		}
		filters = S_ISDIR(st.st_mode) ?
			scan->source->directory_filters : scan->source->file_filters;
		status = include_entry(frame, entry->d_name, filters, &include);
		if (!NT_STATUS_IS_OK(status) || !include) {
			TALLOC_FREE(frame);
			if (!NT_STATUS_IS_OK(status)) {
				break;
			}
			continue;
		}

		relative = path[0] == '\0' ?
			talloc_strdup(frame, entry->d_name) :
			talloc_asprintf(frame, "%s/%s", path, entry->d_name);
		if (relative == NULL) {
			status = NT_STATUS_NO_MEMORY;
		} else if (strlen(relative) >= FRSTRANS_MAX_PATH ||
			   (S_ISDIR(st.st_mode) && depth == FRSTRANS_MAX_DEPTH)) {
			status = NT_STATUS_NAME_TOO_LONG;
		} else {
			status = file_identity(frame, fd, entry->d_name, &st, &identity);
			if (NT_STATUS_IS_OK(status)) {
				status = observe_received_entry(frame, scan, fd, entry->d_name, relative, uid,
						      &st, identity, &child_uid);
			}
		}
		if (!NT_STATUS_IS_OK(status) || !S_ISDIR(st.st_mode)) {
			TALLOC_FREE(frame);
			if (!NT_STATUS_IS_OK(status)) {
				break;
			}
			continue;
		}

		child_fd = openat(fd, entry->d_name,
				  O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (child_fd < 0) {
			status = map_nt_error_from_unix_common(errno);
			TALLOC_FREE(frame);
			break;
		}
		if (fstat(child_fd, &child_st) != 0) {
			status = map_nt_error_from_unix_common(errno);
		} else if (child_st.st_ino != st.st_ino || child_st.st_dev != st.st_dev) {
			status = NT_STATUS_RETRY;
		}
		if (!NT_STATUS_IS_OK(status)) {
			close(child_fd);
			TALLOC_FREE(frame);
			break;
		}
		status = scan_directory(frame, scan, child_fd, relative, child_uid,
					depth + 1, &st);
		TALLOC_FREE(frame);
		if (!NT_STATUS_IS_OK(status)) {
			break;
		}
	}

	if (NT_STATUS_IS_OK(status)) {
		if (fstat(fd, &after) != 0) {
			status = map_nt_error_from_unix_common(errno);
		} else if (unix_timespec_to_nt_time(get_mtimespec(opened)) !=
			   unix_timespec_to_nt_time(get_mtimespec(&after)) ||
			   unix_timespec_to_nt_time(get_ctimespec(opened)) !=
			   unix_timespec_to_nt_time(get_ctimespec(&after))) {
			status = NT_STATUS_RETRY;
		}
	}
	closedir(dir);
	return status;
}

static NTSTATUS order_new_names(struct frstrans_scan *scan)
{
	struct frstrans_Journal *journal = scan->journal;
	uint64_t previous_version = 0;
	uint32_t i;

	if (scan->live_count == 0) {
		return NT_STATUS_OK;
	}
	for (i = scan->old_count; i < journal->count; i++) {
		struct frstrans_JournalRecord *record = &journal->records[i];
		struct frstrans_path_index key = {
			.parent = record->parent,
			.name = entry_name(record->path),
		};
		const struct frstrans_path_index *occupant = NULL;

		if (record->installed != NULL) {
			continue;
		}
		/* readdir can report a replacement before the move or deletion
		 * that frees its name. Publish that change first, even across RPC
		 * pages. Keep new parents ahead of their children as well. */
		occupant = bsearch(&key, scan->live_paths, scan->live_count,
				   sizeof(*scan->live_paths), compare_paths);
		if (occupant != NULL) {
			previous_version = MAX(previous_version,
					       journal->records[occupant->record].version);
		}
		if (record->version < previous_version) {
			if (journal->high_version == UINT64_MAX) {
				return NT_STATUS_INSUFFICIENT_RESOURCES;
			}
			record->version = ++journal->high_version;
		}
		previous_version = record->version;
	}
	return NT_STATUS_OK;
}

static NTSTATUS update_journal(TALLOC_CTX *mem_ctx,
			       struct frstrans_scan *scan,
			       int fd,
			       const struct stat *st)
{
	struct frstrans_Journal *journal = scan->journal;
	uint64_t root_uid = 0;
	NTTIME observed_at;
	uint32_t i;
	NTSTATUS status;

	status = prepare_scan(mem_ctx, scan);
	if (NT_STATUS_IS_OK(status)) {
		status = observe_entry(scan, "", 0, st, data_blob_null, &root_uid);
	}
	if (!NT_STATUS_IS_OK(status)) {
		close(fd);
		return status;
	}
	status = scan_directory(mem_ctx, scan, fd, "", root_uid, 0, st);
	if (!NT_STATUS_IS_OK(status)) {
		return status;
	}

	observed_at = unix_timespec_to_nt_time(timespec_current());
	for (i = 0; i < scan->old_count; ++i) {
		struct frstrans_JournalRecord *record = &journal->records[i];
		struct frstrans_InstalledVersion *winner = NULL;

		if (scan->seen[i]) {
			continue;
		}
		if (!(record->attributes & FILE_ATTRIBUTE_DIRECTORY)) {
			status = load_winner(scan, record->uid, 0, &winner);
			if (!NT_STATUS_IS_OK(status)) {
				return status;
			}
			if (winner != NULL && winner->local_version == record->version &&
			    winner->inode == record->inode && winner->size == record->size &&
			    winner->mtime == record->mtime) {
				record->installed = winner;
			}
		}
		if (!record->present) {
			continue;
		}
		if (journal->high_version == UINT64_MAX) {
			return NT_STATUS_INSUFFICIENT_RESOURCES;
		}
		record->present = false;
		journal->high_version++;
		if (record->installed == NULL) {
			record->version = journal->high_version;
			/* A local deletion is a new update. Timestamp it when this
			 * scan detects it; subsequent scans retain the same clock. */
			record->ctime = observed_at;
		}
		if (record->uid != 1) {
			status = save_identity(scan->db, record->uid, data_blob_null);
			if (!NT_STATUS_IS_OK(status)) {
				return status;
			}
		}
	}
	status = order_new_names(scan);
	if (!NT_STATUS_IS_OK(status)) {
		return status;
	}
	qsort(journal->records, journal->count, sizeof(*journal->records),
	      compare_versions);
	return NT_STATUS_OK;
}

static int compare_vector_ranges(const void *p1, const void *p2)
{
	const struct frstrans_VersionVector *a = p1, *b = p2;
	int cmp = GUID_compare(&a->db_guid, &b->db_guid);
	return cmp != 0 ? cmp : NUMERIC_CMP(a->low, b->low);
}

static NTSTATUS read_version_vector(struct frstrans_scan *scan, const char *key,
				    struct frstrans_JournalVector *vector)
{
	TDB_DATA data = tdb_fetch(scan->db, string_term_tdb_data(key));
	DATA_BLOB blob;
	enum ndr_err_code err;

	if (data.dptr == NULL) {
		return tdb_error(scan->db) == TDB_ERR_NOEXIST ? NT_STATUS_OK :
			map_nt_error_from_tdb(tdb_error(scan->db));
	}
	blob = data_blob_const(data.dptr, data.dsize);
	err = ndr_pull_struct_blob_all(&blob, scan->journal, vector,
		(ndr_pull_flags_fn_t)ndr_pull_frstrans_JournalVector);
	SAFE_FREE(data.dptr);
	if (!NDR_ERR_CODE_IS_SUCCESS(err) || vector->count == 0 || vector->ranges == NULL) {
		return NT_STATUS_INTERNAL_DB_CORRUPTION;
	}
	return NT_STATUS_OK;
}

/* An installed update remains known after a newer edit or deletion. Merge
 * only observed versions: gaps in a partner's sequence are significant. */
static NTSTATUS extend_version_vector(struct frstrans_scan *scan, bool bootstrap,
				      const struct frstrans_JournalVector *accepted)
{
	struct frstrans_Journal *journal = scan->journal;
	struct frstrans_JournalVector *vector = &journal->known_versions;
	struct frstrans_VersionVector *ranges;
	uint32_t used = vector->count, count = 0, i;

	uint64_t capacity = (uint64_t)used + journal->count + 1 + accepted->count;
	if (capacity > UINT32_MAX) {
		return NT_STATUS_INSUFFICIENT_RESOURCES;
	}
	ranges = talloc_realloc(journal, vector->ranges, struct frstrans_VersionVector,
				capacity);
	if (ranges == NULL) {
		return NT_STATUS_NO_MEMORY;
	}
	vector->ranges = ranges;
	if (accepted->count != 0) {
		memcpy(ranges + used, accepted->ranges, (size_t)accepted->count * sizeof(*ranges));
		used += accepted->count;
	}
	ranges[used++] = (struct frstrans_VersionVector){
		.db_guid = journal->database_id, .low = 0, .high = journal->high_version,
	};
	for (i = 0; i < journal->count; i++) {
		const struct frstrans_JournalRecord *r = &journal->records[i];
		struct frstrans_InstalledVersion *v = r->installed;
		if (bootstrap) {
			/* The old snapshot may lose its last installed peer version
			 * during the very first rescan after an upgrade. */
			NTSTATUS status = load_winner(scan, r->uid, r->present ? r->inode : 0, &v);
			if (!NT_STATUS_IS_OK(status)) {
				return status;
			}
			if (v != NULL && (v->local_version != r->version || v->inode != r->inode ||
					  v->mtime != r->mtime || v->size != r->size)) {
				continue;
			}
		}
		if (v != NULL) {
			if (v->version == 0) {
				return NT_STATUS_INTERNAL_DB_CORRUPTION;
			}
			ranges[used++] = (struct frstrans_VersionVector){
				.db_guid = v->db_guid, .low = v->version - 1, .high = v->version,
			};
		}
	}
	qsort(ranges, used, sizeof(*ranges), compare_vector_ranges);
	for (i = 0; i < used; i++) {
		struct frstrans_VersionVector *r = &ranges[i];
		if (r->low >= r->high) {
			return NT_STATUS_INTERNAL_DB_CORRUPTION;
		}
		if (count > 0 && GUID_equal(&ranges[count-1].db_guid, &r->db_guid) &&
		    ranges[count-1].high >= r->low) {
			ranges[count-1].high = MAX(ranges[count-1].high, r->high);
		} else {
			ranges[count++] = *r;
		}
	}
	vector->count = count;
	return NT_STATUS_OK;
}

static bool vector_contains(const struct frstrans_JournalVector *vector,
			    const struct GUID *db, uint64_t version)
{
	uint32_t i;
	for (i = 0; i < vector->count; i++) {
		const struct frstrans_VersionVector *r = &vector->ranges[i];
		if (GUID_equal(db, &r->db_guid) && r->low < version && version <= r->high) {
			return true;
		}
	}
	return false;
}

/* A fresh difference containing our probe describes the downstream's
 * knowledge of the advertised snapshot, not merely the updates we sent.
 * Record this specific move only if its current (possibly superseding)
 * GVSN was advertised and is no longer missing. */
static NTSTATUS one_way_move_known(struct frstrans_scan *scan,
				   uint64_t moved_version,
				   const struct GUID *db, uint64_t version,
				   bool *known)
{
	const struct frstrans_one_way *feedback = scan->source->one_way;
	char *key = talloc_asprintf(scan->journal, "move-ack/%s/%"PRIu64,
				    scan->source->peer_vector_key, moved_version);
	TDB_DATA k;

	if (key == NULL) {
		return NT_STATUS_NO_MEMORY;
	}
	k = string_term_tdb_data(key);
	*known = tdb_exists(scan->db, k);
	if (!*known && feedback->missing != NULL &&
	    vector_contains(feedback->offered, &scan->journal->database_id, moved_version) &&
	    !vector_contains(feedback->missing, &scan->journal->database_id, moved_version) &&
	    vector_contains(feedback->offered, db, version) &&
	    !vector_contains(feedback->missing, db, version)) {
		if (tdb_store(scan->db, k, make_tdb_data((const uint8_t *)"1", 1),
			      TDB_REPLACE) != 0) {
			TALLOC_FREE(key);
			return map_nt_error_from_tdb(tdb_error(scan->db));
		}
		*known = true;
	}
	TALLOC_FREE(key);
	return NT_STATUS_OK;
}

struct frstrans_deferred {
	bool *records;
	struct frstrans_VersionVector *versions;
	uint32_t count;
};

/* Windows can meet two live updates concurrently, even on different RPC
 * pages. Exclude only the reused name until this particular downstream has
 * processed the move. All other updates, including later edits to the moved
 * UID, must stay available for the downstream to make progress. */
static NTSTATUS downstream_dependencies(struct frstrans_scan *scan,
					struct frstrans_deferred *pending)
{
	struct frstrans_Journal *j = scan->journal;
	struct frstrans_JournalVector peer = {0};
	struct frstrans_VersionVector *held = NULL;
	bool *defer = NULL;
	uint32_t i, k, count = 0;
	NTSTATUS status;

	if (scan->source->peer_vector_key == NULL) {
		return NT_STATUS_OK;
	}
	if (scan->source->one_way == NULL) {
		status = read_version_vector(scan, scan->source->peer_vector_key, &peer);
		if (!NT_STATUS_IS_OK(status)) {
			return status;
		}
	}
	defer = talloc_zero_array(j, bool, j->count);
	held = talloc_array(j, struct frstrans_VersionVector, j->count);
	if (defer == NULL || held == NULL) {
		return NT_STATUS_NO_MEMORY;
	}
	for (i = 0; i < j->count; i++) {
		const struct frstrans_JournalRecord *r = &j->records[i];
		TDB_DATA value;
		uint64_t previous_uid, moved_version;
		char *key = NULL;
		if (!r->present || r->installed != NULL || r->parent == 0 || defer[i]) {
			continue;
		}
		key = vacated_name_key(j, r->parent, entry_name(r->path));
		if (key == NULL) {
			return NT_STATUS_NO_MEMORY;
		}
		value = tdb_fetch(scan->db, string_term_tdb_data(key));
		TALLOC_FREE(key);
		if (value.dptr == NULL) {
			if (tdb_error(scan->db) != TDB_ERR_NOEXIST) {
				return map_nt_error_from_tdb(tdb_error(scan->db));
			}
			continue;
		}
		if (value.dsize != 16) {
			SAFE_FREE(value.dptr);
			return NT_STATUS_INTERNAL_DB_CORRUPTION;
		}
		previous_uid = BVAL(value.dptr, 0);
		moved_version = BVAL(value.dptr, 8);
		SAFE_FREE(value.dptr);
		if (previous_uid == r->uid || vector_contains(&peer, &j->database_id, moved_version)) {
			continue;
		}
		/* The move may itself have been superseded before transmission. */
		for (k = 0; k < j->count; k++) {
			const struct frstrans_JournalRecord *old = &j->records[k];
			if (old->uid == previous_uid) {
				const struct frstrans_InstalledVersion *v = old->installed;
				const struct GUID *db = v ? &v->db_guid : &j->database_id;
				uint64_t version = v ? v->version : old->version;
				bool known = vector_contains(&peer, db, version);
				if (scan->source->one_way != NULL) {
					status = one_way_move_known(scan, moved_version,
								    db, version, &known);
					if (!NT_STATUS_IS_OK(status)) {
						return status;
					}
				}
				defer[i] = !known;
				break;
			}
		}
		if (defer[i] && (r->attributes & FILE_ATTRIBUTE_DIRECTORY)) {
			size_t len = strlen(r->path);

			/* The downstream cannot install children of an unpublished
			 * parent, including children whose GVSNs precede its move. */
			for (k = 0; k < j->count; k++) {
				const struct frstrans_JournalRecord *child = &j->records[k];
				if (child->present && strncmp(child->path, r->path, len) == 0 &&
				    child->path[len] == '/') {
					defer[k] = true;
				}
			}
		}
	}
	for (i = 0; i < j->count; i++) {
		const struct frstrans_JournalRecord *r = &j->records[i];
		if (defer[i]) {
			const struct frstrans_InstalledVersion *v = r->installed;
			uint64_t version = v != NULL ? v->version : r->version;
			held[count++] = (struct frstrans_VersionVector) {
				.db_guid = v != NULL ? v->db_guid : j->database_id,
				.low = version - 1,
				.high = version,
			};
		}
	}
	qsort(held, count, sizeof(*held), compare_vector_ranges);
	pending->records = defer;
	pending->versions = held;
	pending->count = count;
	return NT_STATUS_OK;
}

static NTSTATUS downstream_view(struct frstrans_Journal *j,
				const struct frstrans_deferred *pending)
{
	struct frstrans_JournalVector *known = &j->known_versions;
	struct frstrans_VersionVector *ranges;
	const struct frstrans_VersionVector *held = pending->versions;
	const bool *defer = pending->records;
	uint32_t count = pending->count, i, k = 0, used = 0;

	if (count == 0) {
		return NT_STATUS_OK;
	}
	/* Subtract withheld wire GVSNs from the advertised (low, high]
	 * intervals, including a foreign version installed below a held parent. */
	ranges = talloc_array(j, struct frstrans_VersionVector, (size_t)known->count + count);
	if (ranges == NULL) {
		return NT_STATUS_NO_MEMORY;
	}
	for (i = 0; i < known->count; i++) {
		struct frstrans_VersionVector r = known->ranges[i];
		while (k < count) {
			int cmp = GUID_compare(&held[k].db_guid, &r.db_guid);
			if (cmp > 0 || (cmp == 0 && held[k].high > r.high)) {
				break;
			}
			if (cmp == 0 && held[k].high > r.low) {
				if (r.low < held[k].low) {
					ranges[used] = r;
					ranges[used++].high = held[k].low;
				}
				r.low = held[k].high;
			}
			k++;
		}
		if (r.low < r.high) {
			ranges[used++] = r;
		}
	}
	known->ranges = ranges;
	known->count = used;
	for (i = 0, used = 0; i < j->count; i++) {
		if (!defer[i]) {
			j->records[used++] = j->records[i];
		}
	}
	j->count = used;
	j->high_version -= count;
	return NT_STATUS_OK;
}

NTSTATUS frstrans_journal_refresh(TALLOC_CTX *mem_ctx,
				 struct loadparm_context *lp_ctx,
				 const struct frstrans_source *source,
				 const struct GUID *group,
				 const struct GUID *content_set,
				 struct frstrans_Journal **result)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct frstrans_Journal *journal = NULL;
	struct frstrans_scan scan = {.source = source};
	struct tdb_wrap *db = NULL;
	TDB_DATA key = string_term_tdb_data("snapshot");
	TDB_DATA vector_key = string_term_tdb_data("known_versions");
	struct frstrans_JournalVector accepted = {0};
	struct frstrans_deferred pending = {0};
	bool bootstrap;
	TDB_DATA data = {0};
	DATA_BLOB blob = data_blob_null;
	struct stat st;
	struct GUID_txt_buf group_str;
	struct GUID_txt_buf folder_str;
	const char *filename = NULL;
	const char *path = NULL;
	uint64_t old_version;
	int fd = -1;
	bool transaction = false;
	bool upgraded = false;
	NTSTATUS status = NT_STATUS_NO_MEMORY;

	filename = talloc_asprintf(frame, "dfsr-%s-%s.tdb",
				  GUID_buf_string(group, &group_str),
				  GUID_buf_string(content_set, &folder_str));
	journal = talloc_zero(frame, struct frstrans_Journal);
	if (filename == NULL || journal == NULL) {
		goto done;
	}
	path = lpcfg_private_path(frame, lp_ctx, filename);
	if (path == NULL) {
		goto done;
	}
	fd = open_replication_root(frame, source->root);
	if (fd < 0 || fstat(fd, &st) != 0) {
		status = map_nt_error_from_unix_common(errno);
		goto done;
	}

	db = tdb_wrap_open(frame, path, 0, TDB_DEFAULT,
			   O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
	if (db == NULL) {
		status = map_nt_error_from_unix_common(errno);
		goto done;
	}
	if (tdb_transaction_start_nonblock(db->tdb) != 0) {
		status = map_nt_error_from_tdb(tdb_error(db->tdb));
		goto done;
	}
	transaction = true;
	data = tdb_fetch(db->tdb, key);
	if (data.dptr != NULL) {
		enum ndr_err_code err;

		blob = data_blob_const(data.dptr, data.dsize);
		err = ndr_pull_struct_blob_all(&blob, journal, journal,
			     (ndr_pull_flags_fn_t)ndr_pull_frstrans_Journal);
		if (!NDR_ERR_CODE_IS_SUCCESS(err) ||
		    (journal->format_version != 1 &&
		     journal->format_version != FRSTRANS_JOURNAL_FORMAT)) {
			status = NT_STATUS_INTERNAL_DB_CORRUPTION;
			goto done;
		}
		if (strcmp(journal->root, source->root) != 0 ||
		    journal->root_device != st.st_dev || journal->root_inode != st.st_ino) {
			status = NT_STATUS_WRONG_VOLUME;
			goto done;
		}
		if (journal->format_version == 1) {
			status = upgrade_journal_uids(journal);
			if (!NT_STATUS_IS_OK(status)) {
				goto done;
			}
			upgraded = true;
		}
	} else if (tdb_error(db->tdb) == TDB_ERR_NOEXIST) {
		journal->format_version = FRSTRANS_JOURNAL_FORMAT;
		journal->high_version = FRSTRANS_FIRST_FILE_VSN - 1;
		journal->database_id = GUID_random();
		journal->root = talloc_strdup(journal, source->root);
		if (journal->root == NULL) {
			goto done;
		}
		journal->root_device = st.st_dev;
		journal->root_inode = st.st_ino;
	} else {
		status = map_nt_error_from_tdb(tdb_error(db->tdb));
		goto done;
	}

	old_version = journal->high_version;
	scan.journal = journal;
	scan.db = db->tdb;
	status = read_version_vector(&scan, "known_versions", &journal->known_versions);
	if (!NT_STATUS_IS_OK(status)) {
		goto done;
	}
	bootstrap = (journal->known_versions.count == 0);
	if (bootstrap) {
		status = extend_version_vector(&scan, true, &accepted);
		if (!NT_STATUS_IS_OK(status)) {
			goto done;
		}
	}
	status = read_version_vector(&scan, "accepted_versions", &accepted);
	if (!NT_STATUS_IS_OK(status)) {
		goto done;
	}
	status = update_journal(frame, &scan, fd, &st);
	fd = -1;
	if (!NT_STATUS_IS_OK(status)) {
		goto done;
	}

	status = downstream_dependencies(&scan, &pending);
	if (!NT_STATUS_IS_OK(status)) {
		goto done;
	}
	if (pending.count != 0 && source->one_way != NULL && source->one_way->solicit &&
	    (!source->one_way->notify ||
	     source->one_way->last_generation == journal->high_version - pending.count)) {
		/* Reserve in the same sequence and transaction as file updates.
		 * No file owns this version. An empty answer for it is correct. */
		if (journal->high_version == UINT64_MAX) {
			status = NT_STATUS_INSUFFICIENT_RESOURCES;
			goto done;
		}
		source->one_way->probe = ++journal->high_version;
	}
	/* Even if the installed file changed again between scans, subscribers
	 * must be notified that our knowledge of the partner advanced. */
	if (accepted.count != 0 && old_version == journal->high_version) {
		if (journal->high_version == UINT64_MAX) {
			status = NT_STATUS_INSUFFICIENT_RESOURCES;
			goto done;
		}
		journal->high_version++;
	}
	if (bootstrap || upgraded || old_version != journal->high_version) {
		enum ndr_err_code err;
		status = extend_version_vector(&scan, false, &accepted);
		if (!NT_STATUS_IS_OK(status)) {
			goto done;
		}
		err = ndr_push_struct_blob(&blob, frame, &journal->known_versions,
			(ndr_push_flags_fn_t)ndr_push_frstrans_JournalVector);
		if (!NDR_ERR_CODE_IS_SUCCESS(err)) {
			status = ndr_map_error2ntstatus(err);
			goto done;
		}
		if (tdb_store(db->tdb, vector_key, make_tdb_data(blob.data, blob.length), TDB_REPLACE) != 0 ||
		    (accepted.count != 0 && tdb_delete(db->tdb, string_term_tdb_data("accepted_versions")) != 0)) {
			status = map_nt_error_from_tdb(tdb_error(db->tdb));
			goto done;
		}
	}

	if (upgraded || old_version != journal->high_version) {
		enum ndr_err_code err;

		err = ndr_push_struct_blob(&blob, frame, journal,
			     (ndr_push_flags_fn_t)ndr_push_frstrans_Journal);
		if (!NDR_ERR_CODE_IS_SUCCESS(err)) {
			status = ndr_map_error2ntstatus(err);
			goto done;
		}
		if (tdb_store(db->tdb, key, make_tdb_data(blob.data, blob.length),
			      TDB_REPLACE) != 0) {
			status = map_nt_error_from_tdb(tdb_error(db->tdb));
			goto done;
		}
	}
	/* Persist the complete local state above. Only the RPC caller receives
	 * this peer-specific projection. Read feedback in the same transaction. */
	status = downstream_view(journal, &pending);
	if (!NT_STATUS_IS_OK(status)) {
		goto done;
	}
	if (tdb_transaction_commit(db->tdb) != 0) {
		status = map_nt_error_from_tdb(tdb_error(db->tdb));
		goto done;
	}
	transaction = false;
	*result = talloc_steal(mem_ctx, journal);

done:
	if (transaction) {
		tdb_transaction_cancel(db->tdb);
	}
	if (fd >= 0) {
		close(fd);
	}
	SAFE_FREE(data.dptr);
	TALLOC_FREE(frame);
	return status;
}

struct frstrans_ReplicaId frstrans_journal_uid(const struct frstrans_Journal *journal,
					      const struct frstrans_JournalRecord *record,
					      const struct GUID *content_set)
{
	if (record->origin != NULL) {
		return *record->origin;
	}
	return (struct frstrans_ReplicaId) {
		.db_guid = record->uid == 1 ? *content_set : journal->database_id,
		.version = record->uid,
	};
}

void frstrans_journal_update(const struct frstrans_Journal *journal,
			     const struct frstrans_JournalRecord *record,
			     const struct GUID *content_set,
			     struct frstrans_Update *update)
{
	struct frstrans_ReplicaId uid = frstrans_journal_uid(journal, record, content_set);
	*update = (struct frstrans_Update) {
		.present = record->present,
		.attributes = record->attributes,
		.clock = record->ctime,
		.fence = record->origin_fence,
		.create_time = record->creation_time,
		.content_set_guid = *content_set,
		.uid_db_guid = uid.db_guid,
		.uid_version = uid.version,
		.gsvn_db_guid = journal->database_id,
		.gsvn_version = record->version,
		.parent_version = record->parent,
		.name = entry_name(record->path),
	};
	if (record->parent != 0) {
		update->parent_db_guid = record->parent == 1 ?
			*content_set : journal->database_id;
	}
	if (record->parent > 1) {
		uint32_t i;
		for (i = 0; i < journal->count; i++) {
			const struct frstrans_JournalRecord *parent = &journal->records[i];
			if (parent->uid == record->parent) {
				if (parent->origin != NULL) {
					update->parent_db_guid = parent->origin->db_guid;
					update->parent_version = parent->origin->version;
				}
				break;
			}
		}
	}
	if (record->installed != NULL) {
		const struct frstrans_InstalledVersion *winner = record->installed;
		update->gsvn_db_guid = winner->db_guid;
		update->gsvn_version = winner->version;
		update->clock = winner->clock;
		update->fence = winner->fence;
		update->create_time = winner->create_time;
		update->attributes = winner->attributes;
	}
}
