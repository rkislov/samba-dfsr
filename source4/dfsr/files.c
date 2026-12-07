/* Names received over RPC are resolved below a pinned root descriptor.
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include "includes.h"
#include "system/filesys.h"
#include "system/dir.h"
#include "lib/util/sys_rw_data.h"
#include "libcli/smb/smb_constants.h"
#include "librpc/gen_ndr/ndr_xattr.h"
#include "librpc/gen_ndr/ndr_security.h"
#include "lib/dbwrap/dbwrap.h"
#include "lib/dbwrap/dbwrap_open.h"
#include "lib/dbwrap/dbwrap_tdb.h"
#include "lib/tdb_wrap/tdb_wrap.h"
#include "lib/posix_xattr/posix_eadb.h"
#include "source3/lib/xattr_tdb.h"
#include "param/param.h"
#include "dfsr/files.h"
#include "dfsr/receipt.h"

#define DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
#define FILE_FLAGS (O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)

struct frstrans_ReplicaId dfsr_uid(struct dfsr_client *c,
				   const struct frstrans_JournalRecord *r)
{
	if (r->origin) {
		return *r->origin;
	}
	return (struct frstrans_ReplicaId){
		.db_guid = r->uid == 1 ? c->target->folder
				       : c->journal->database_id,
		.version = r->uid};
}

struct frstrans_JournalRecord *dfsr_local(struct dfsr_client *c,
					  const struct GUID *db,
					  uint64_t version)
{
	uint32_t i;
	if (!c->journal) {
		return NULL;
	}
	for (i = 0; i < c->journal->count; i++) {
		struct frstrans_JournalRecord *r = &c->journal->records[i];
		struct frstrans_ReplicaId id = dfsr_uid(c, r);
		if (id.version == version && GUID_equal(&id.db_guid, db)) {
			return r;
		}
	}
	return NULL;
}

struct frstrans_ReplicaId dfsr_parent_uid(
	struct dfsr_client *c,
	const struct frstrans_JournalRecord *r)
{
	uint32_t i;
	for (i = 0; i < c->journal->count; i++) {
		if (c->journal->records[i].uid == r->parent) {
			return dfsr_uid(c, &c->journal->records[i]);
		}
	}
	return (struct frstrans_ReplicaId){0};
}

static bool safe_component(const char *name)
{
	return *name && strcmp(name, ".") && strcmp(name, "..") &&
	       !strchr(name, '/') && !strchr(name, '\\') &&
	       !strchr(name, ':') && !strequal(name, "DfsrPrivate");
}

static int close_name(struct dfsr_name *n)
{
	if (n->dir >= 0) {
		close(n->dir);
	}
	return 0;
}

static NTSTATUS name_below(TALLOC_CTX *ctx,
			   int root,
			   const char *relative,
			   bool create,
			   struct dfsr_name **name)
{
	struct dfsr_name *n = talloc_zero(ctx, struct dfsr_name);
	char *cursor, *part;
	if (!n) {
		return NT_STATUS_NO_MEMORY;
	}
	n->dir = dup(root);
	talloc_set_destructor(n, close_name);
	if (n->dir < 0) {
		return map_nt_error_from_unix_common(errno);
	}
	cursor = talloc_strdup(n, relative);
	if (!cursor) {
		return NT_STATUS_NO_MEMORY;
	}
	while ((part = strsep(&cursor, "/")) != NULL) {
		int next;
		if (!safe_component(part)) {
			return NT_STATUS_OBJECT_NAME_INVALID;
		}
		if (!cursor) {
			n->base = part;
			*name = n;
			return NT_STATUS_OK;
		}
		next = openat(n->dir, part, DIR_FLAGS);
		if (next < 0 && create && errno == ENOENT) {
			if (mkdirat(n->dir, part, 0700) && errno != EEXIST) {
				return map_nt_error_from_unix_common(errno);
			}
			next = openat(n->dir, part, DIR_FLAGS);
		}
		if (next < 0) {
			return map_nt_error_from_unix_common(errno);
		}
		close(n->dir);
		n->dir = next;
	}
	return NT_STATUS_OBJECT_NAME_INVALID;
}

NTSTATUS dfsr_open_name(TALLOC_CTX *ctx,
			struct dfsr_client *c,
			const char *relative,
			struct dfsr_name **name)
{
	return name_below(ctx, c->rootfd, relative, false, name);
}

static bool matches_file_id(int fd, const char *id)
{
	struct stat st;
	char text[80];
	if (fstat(fd, &st)) {
		return false;
	}
	snprintf(text,
		 sizeof(text),
		 "%ju:%ju",
		 (uintmax_t)st.st_dev,
		 (uintmax_t)st.st_ino);
	return id && strcmp(id, text) == 0;
}

static bool matches_cookie(int fd, const DATA_BLOB *cookie)
{
#ifdef HAVE_SYS_XATTR_H
	uint8_t value[160];
	ssize_t n;
	if (!cookie->length) {
		return true;
	}
	n = fgetxattr(fd, "user.samba.dfsr.uid", value, sizeof(value));
	return n >= 0 && (size_t)n == cookie->length &&
	       !memcmp(value, cookie->data, n);
#else
	return cookie->length == 0;
#endif
}

NTSTATUS dfsr_location(TALLOC_CTX *ctx,
		       struct dfsr_client *c,
		       const struct GUID *db,
		       uint64_t version,
		       bool directory,
		       char **relative)
{
	struct dfsr_identity id;
	struct frstrans_JournalRecord *r;
	struct dfsr_name *n = NULL;
	struct stat st;
	int fd, flags = directory ? DIR_FLAGS : FILE_FLAGS;
	NTSTATUS status;
	*relative = NULL;
	if (directory && version == 1 && GUID_equal(db, &c->target->folder)) {
		*relative = talloc_strdup(ctx, "");
		return *relative ? NT_STATUS_OK : NT_STATUS_NO_MEMORY;
	}
	status = dfsr_state_identity(ctx, c, db, version, &id);
	NT_STATUS_NOT_OK_RETURN(status);
	if (id.present && id.path && *id.path &&
	    NT_STATUS_IS_OK(dfsr_open_name(ctx, c, id.path, &n)))
	{
		fd = openat(n->dir, n->base, flags);
		if (fd >= 0) {
			bool match = !fstat(fd, &st) &&
				     (directory ? S_ISDIR(st.st_mode)
						: S_ISREG(st.st_mode)) &&
				     (!id.file_id ||
				      matches_file_id(fd, id.file_id)) &&
				     matches_cookie(fd, &id.cookie);
			close(fd);
			if (match) {
				*relative = talloc_strdup(ctx, id.path);
				return *relative ? NT_STATUS_OK
						 : NT_STATUS_NO_MEMORY;
			}
		}
	}
	r = dfsr_local(c, db, version);
	if (r && r->present && *r->path &&
	    NT_STATUS_IS_OK(dfsr_open_name(ctx, c, r->path, &n)) &&
	    !fstatat(n->dir, n->base, &st, AT_SYMLINK_NOFOLLOW) &&
	    st.st_dev == c->root.st_dev && st.st_ino == r->inode &&
	    (directory ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode)))
	{
		*relative = talloc_strdup(ctx, r->path);
		return *relative ? NT_STATUS_OK : NT_STATUS_NO_MEMORY;
	}
	return NT_STATUS_OK;
}

static int private_dir(int parent, const char *name)
{
	if (mkdirat(parent, name, 0700) && errno != EEXIST) {
		return -1;
	}
	return openat(parent, name, DIR_FLAGS);
}

static int temporary_file(int directory, char name[48])
{
	unsigned attempt;
	for (attempt = 0; attempt < 10; attempt++) {
		struct GUID id = GUID_random();
		struct GUID_txt_buf buf;
		int fd;
		snprintf(name, 48, ".dfsr-%s", GUID_buf_string(&id, &buf));
		fd = openat(directory,
			    name,
			    O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
			    0600);
		if (fd >= 0 || errno != EEXIST) {
			return fd;
		}
	}
	errno = EEXIST;
	return -1;
}

static NTSTATUS file_bytes(int source, int dest, bool copy, bool *equal)
{
	TALLOC_CTX *frame = talloc_stackframe();
	uint8_t *first = talloc_array(frame, uint8_t, 65536),
		*second = talloc_array(frame, uint8_t, 65536);
	NTSTATUS status = NT_STATUS_OK;
	off_t offset = 0;
	*equal = false;
	if (!first || !second) {
		status = NT_STATUS_NO_MEMORY;
		goto out;
	}
	for (;;) {
		ssize_t n = pread(source, first, 65536, offset), other;
		if (n < 0 && errno == EINTR) {
			continue;
		}
		if (n < 0) {
			status = map_nt_error_from_unix_common(errno);
			break;
		}
		if (copy) {
			if (write_data(dest, first, n) != n) {
				status = map_nt_error_from_unix_common(errno);
				break;
			}
		} else {
			do {
				other = pread(dest, second, n ? n : 1, offset);
			} while (other < 0 && errno == EINTR);
			if (other < 0) {
				status = map_nt_error_from_unix_common(errno);
				break;
			}
			if (other != n || memcmp(first, second, n)) {
				break;
			}
		}
		if (n == 0) {
			*equal = true;
			break;
		}
		offset += n;
	}
out:
	TALLOC_FREE(frame);
	return status;
}

NTSTATUS dfsr_archive(struct dfsr_client *c,
		      const struct frstrans_JournalRecord *old,
		      int source)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct dfsr_name *path = NULL;
	int stage = -1, conflicts = -1, version = -1, fd = -1;
	char tmp[48], *dir;
	struct GUID_txt_buf buf;
	struct stat st;
	bool equal;
	NTSTATUS status = NT_STATUS_OK;
	dir = talloc_asprintf(frame,
			      "%s-v%" PRIu64,
			      GUID_buf_string(&c->journal->database_id, &buf),
			      old->version);
	if (!dir) {
		status = NT_STATUS_NO_MEMORY;
		goto out;
	}
	stage = private_dir(c->rootfd, "DfsrPrivate");
	if (stage >= 0) {
		conflicts = private_dir(stage, "ConflictAndDeleted");
	}
	if (conflicts >= 0) {
		version = private_dir(conflicts, dir);
	}
	if (version < 0) {
		status = map_nt_error_from_unix_common(errno);
		goto out;
	}
	status = name_below(frame, version, old->path, true, &path);
	if (!NT_STATUS_IS_OK(status)) {
		goto out;
	}
	fd = temporary_file(path->dir, tmp);
	if (fd < 0) {
		status = map_nt_error_from_unix_common(errno);
		goto out;
	}
	status = file_bytes(source, fd, true, &equal);
	if (!NT_STATUS_IS_OK(status)) {
		goto out;
	}
	if (fstat(source, &st) || st.st_dev != c->root.st_dev ||
	    st.st_ino != old->inode ||
	    unix_timespec_to_nt_time(get_ctimespec(&st)) != old->ctime)
	{
		status = NT_STATUS_RETRY;
		goto out;
	}
	if (fsync(fd)) {
		status = map_nt_error_from_unix_common(errno);
		goto out;
	}
	if (linkat(path->dir, tmp, path->dir, path->base, 0)) {
		int previous;
		if (errno != EEXIST) {
			status = map_nt_error_from_unix_common(errno);
			goto out;
		}
		previous = openat(path->dir, path->base, FILE_FLAGS);
		if (previous < 0) {
			status = map_nt_error_from_unix_common(errno);
			goto out;
		}
		status = file_bytes(fd, previous, false, &equal);
		close(previous);
		if (NT_STATUS_IS_OK(status) && !equal) {
			status = NT_STATUS_OBJECT_NAME_COLLISION;
		}
	}
	if (NT_STATUS_IS_OK(status) && fsync(path->dir)) {
		status = map_nt_error_from_unix_common(errno);
	}
out:
	if (fd >= 0) {
		close(fd);
		unlinkat(path->dir, tmp, 0);
	}
	if (version >= 0) {
		close(version);
	}
	if (conflicts >= 0) {
		close(conflicts);
	}
	if (stage >= 0) {
		close(stage);
	}
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS remove_entry(int parent, const char *name, unsigned depth)
{
	struct stat st, current;
	int fd, rc;
	DIR *dir;
	struct dirent *entry;
	NTSTATUS status = NT_STATUS_OK;
	if (depth > 128) {
		return NT_STATUS_NAME_TOO_LONG;
	}
	if (fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW)) {
		return errno == ENOENT ? NT_STATUS_OK
				       : map_nt_error_from_unix_common(errno);
	}
	if (!S_ISDIR(st.st_mode)) {
		return unlinkat(parent, name, 0) == 0
			       ? NT_STATUS_OK
			       : map_nt_error_from_unix_common(errno);
	}
	fd = openat(parent, name, DIR_FLAGS);
	if (fd < 0) {
		return map_nt_error_from_unix_common(errno);
	}
	if (fstat(fd, &current) || st.st_dev != current.st_dev ||
	    st.st_ino != current.st_ino)
	{
		close(fd);
		return NT_STATUS_RETRY;
	}
	dir = fdopendir(fd);
	if (!dir) {
		status = map_nt_error_from_unix_common(errno);
		close(fd);
		return status;
	}
	for (;;) {
		errno = 0;
		entry = readdir(dir);
		if (!entry) {
			if (errno) {
				status = map_nt_error_from_unix_common(errno);
			}
			break;
		}
		if (!strcmp(entry->d_name, ".") ||
		    !strcmp(entry->d_name, ".."))
		{
			continue;
		}
		status = remove_entry(fd, entry->d_name, depth + 1);
		if (!NT_STATUS_IS_OK(status)) {
			break;
		}
	}
	if (NT_STATUS_IS_OK(status)) {
		rc = fstatat(parent, name, &current, AT_SYMLINK_NOFOLLOW);
		if (rc || st.st_dev != current.st_dev ||
		    st.st_ino != current.st_ino)
		{
			status = NT_STATUS_RETRY;
		} else if (unlinkat(parent, name, AT_REMOVEDIR)) {
			status = map_nt_error_from_unix_common(errno);
		}
	}
	closedir(dir);
	return status;
}

static NTSTATUS write_acl(TALLOC_CTX *ctx,
			  struct dfsr_client *c,
			  int fd,
			  const DATA_BLOB *blob)
{
	const char *path = lpcfg_parm_string(c->lp, NULL, "xattr_tdb", "file");
	if (path) {
		struct stat st;
		struct file_id id = {0};
		struct db_context *db = db_open_tdb(
			ctx,
			path,
			50000,
			lpcfg_tdb_flags(c->lp, TDB_DEFAULT),
			O_RDWR | O_CREAT,
			0600,
			DBWRAP_LOCK_ORDER_2,
			DBWRAP_FLAG_NONE);
		if (!db || fstat(fd, &st)) {
			return map_nt_error_from_unix_common(errno);
		}
		id.devid = st.st_dev;
		id.inode = st.st_ino;
		if (xattr_tdb_setattr(db,
				      &id,
				      XATTR_NTACL_NAME,
				      blob->data,
				      blob->length,
				      0))
		{
			return map_nt_error_from_unix_common(errno);
		}
		return NT_STATUS_OK;
	}
	path = lpcfg_parm_string(c->lp, NULL, "posix", "eadb");
	if (path) {
		struct tdb_wrap *db = tdb_wrap_open(
			ctx,
			path,
			50000,
			lpcfg_tdb_flags(c->lp, TDB_DEFAULT),
			O_RDWR | O_CREAT,
			0600);
		if (!db) {
			return map_nt_error_from_unix_common(errno);
		}
		return push_xattr_blob_tdb(
			db, XATTR_NTACL_NAME, NULL, fd, blob);
	}
	if (fsetxattr(fd, XATTR_NTACL_NAME, blob->data, blob->length, 0)) {
		return map_nt_error_from_unix_common(errno);
	}
	return NT_STATUS_OK;
}

static NTSTATUS set_metadata(TALLOC_CTX *ctx,
			     struct dfsr_client *c,
			     int fd,
			     const struct dfsr_metadata *m)
{
	NTSTATUS status;
	struct security_descriptor sd = {0};
	struct xattr_NTACL acl = {.version = 1, .info.sd = &sd};
	DATA_BLOB blob;
	struct timespec times[2];
	enum ndr_err_code e = ndr_pull_struct_blob_all(
		&m->security_descriptor,
		ctx,
		&sd,
		(ndr_pull_flags_fn_t)ndr_pull_security_descriptor);
	if (!NDR_ERR_CODE_IS_SUCCESS(e)) {
		return ndr_map_error2ntstatus(e);
	}
	e = ndr_push_struct_blob(&blob,
				 ctx,
				 &acl,
				 (ndr_push_flags_fn_t)ndr_push_xattr_NTACL);
	if (!NDR_ERR_CODE_IS_SUCCESS(e)) {
		return ndr_map_error2ntstatus(e);
	}
	status = write_acl(ctx, c, fd, &blob);
	NT_STATUS_NOT_OK_RETURN(status);
	if (m->access_time && m->write_time) {
		times[0] = nt_time_to_unix_timespec(m->access_time);
		times[1] = nt_time_to_unix_timespec(m->write_time);
		if (futimens(fd, times)) {
			return map_nt_error_from_unix_common(errno);
		}
	}
	return NT_STATUS_OK;
}

static NTSTATUS delete_update(TALLOC_CTX *ctx,
			      struct dfsr_client *c,
			      const struct frstrans_Update *u,
			      const struct frstrans_JournalRecord *old,
			      bool archive)
{
	struct GUID_txt_buf guid;
	struct dfsr_name *name = NULL;
	char *path = NULL;
	int fd = -1;
	bool directory = (u->attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
	NTSTATUS status = dfsr_location(
		ctx, c, &u->uid_db_guid, u->uid_version, directory, &path);
	NT_STATUS_NOT_OK_RETURN(status);
	if (path && !u->name_conflict) {
		if (!*path) {
			return NT_STATUS_ACCESS_DENIED;
		}
		status = dfsr_open_name(ctx, c, path, &name);
		NT_STATUS_NOT_OK_RETURN(status);
		if (old && old->present && !directory && c->tdb) {
			if (archive) {
				fd = openat(name->dir, name->base, FILE_FLAGS);
				if (fd < 0) {
					return map_nt_error_from_unix_common(
						errno);
				}
				status = dfsr_archive(c, old, fd);
				close(fd);
				NT_STATUS_NOT_OK_RETURN(status);
			}
			status = dfsr_accept_deletion(
				c, u, old, name->dir, name->base);
		} else {
			status = remove_entry(name->dir, name->base, 0);
		}
		NT_STATUS_NOT_OK_RETURN(status);
	}
	return dfsr_exec(c,
			 "UPDATE entries SET present=0 WHERE uid_db_guid=%Q "
			 "AND uid_version=%lld "
			 "AND (content_set=%Q OR content_set IS NULL)",
			 GUID_buf_string(&u->uid_db_guid, &guid),
			 (sqlite3_int64)u->uid_version,
			 c->folder_text);
}

static NTSTATUS move_catalog(TALLOC_CTX *ctx,
			     struct dfsr_client *c,
			     const struct frstrans_JournalRecord *old,
			     const char *previous,
			     const char *current)
{
	size_t len = strlen(previous);
	uint32_t i;
	NTSTATUS status = dfsr_exec(
		c,
		"UPDATE entries SET path=%Q||substr(path,length(%Q)+1) "
		"WHERE content_set=%Q AND present=1 AND "
		"substr(path,1,length(%Q)+1)=%Q||'/'",
		current,
		previous,
		c->folder_text,
		previous,
		previous);
	NT_STATUS_NOT_OK_RETURN(status);
	if (!old || strcmp(old->path, previous)) {
		return NT_STATUS_OK;
	}
	{
		struct frstrans_ReplicaId p = dfsr_parent_uid(c, old);
		struct GUID_txt_buf buf;
		const char *base = strrchr(previous, '/');
		status = dfsr_exec(c,
				   "INSERT OR IGNORE INTO vacated_directories "
				   "VALUES(%Q,%Q,%lld,%Q)",
				   c->folder_text,
				   GUID_buf_string(&p.db_guid, &buf),
				   (sqlite3_int64)p.version,
				   base ? base + 1 : previous);
		NT_STATUS_NOT_OK_RETURN(status);
	}
	for (i = 0; i < c->journal->count; i++) {
		struct frstrans_JournalRecord *r = &c->journal->records[i];
		struct dfsr_name *n = NULL;
		struct frstrans_ReplicaId id;
		char *path;
		struct stat st;
		int fd;
		if (!r->present || strncmp(r->path, previous, len) ||
		    r->path[len] != '/')
		{
			continue;
		}
		path = talloc_asprintf(ctx, "%s%s", current, r->path + len);
		if (!path) {
			return NT_STATUS_NO_MEMORY;
		}
		status = dfsr_open_name(ctx, c, path, &n);
		if (!NT_STATUS_IS_OK(status)) {
			continue;
		}
		fd = openat(n->dir, n->base, FILE_FLAGS);
		if (fd < 0) {
			continue;
		}
		if (!fstat(fd, &st) && st.st_dev == c->root.st_dev &&
		    st.st_ino == r->inode)
		{
			id = dfsr_uid(c, r);
			status = dfsr_state_record(c, &id, path, fd);
		}
		close(fd);
		NT_STATUS_NOT_OK_RETURN(status);
	}
	return NT_STATUS_OK;
}

struct dfsr_apply_state {
	int stage, tempfd, previousfd, finalfd;
	char tmp[48];
	struct dfsr_publication pub;
};

static NTSTATUS publish_live(TALLOC_CTX *ctx,
			     struct dfsr_client *c,
			     struct dfsr_apply_state *a,
			     const struct frstrans_Update *u,
			     const struct frstrans_JournalRecord *old,
			     const struct dfsr_metadata *m,
			     bool archive,
			     bool create_only)
{
	struct dfsr_name *src = NULL, *dst = NULL;
	struct frstrans_ReplicaId uid = {.db_guid = u->uid_db_guid,
					 .version = u->uid_version};
	char *parent = NULL, *path = NULL, *previous = NULL;
	struct stat st;
	bool directory = (u->attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
	bool same = false, exists, moved;
	NTSTATUS status;
	if (directory && u->uid_version == 1 &&
	    GUID_equal(&u->uid_db_guid, &c->target->folder) &&
	    !u->parent_version && GUID_all_zero(&u->parent_db_guid))
	{
		status = set_metadata(ctx, c, c->rootfd, m);
		NT_STATUS_NOT_OK_RETURN(status);
		return dfsr_state_record(c, &uid, "", c->rootfd);
	}
	if (!u->name || !safe_component(u->name)) {
		return NT_STATUS_OBJECT_NAME_INVALID;
	}
	status = dfsr_location(
		ctx, c, &u->parent_db_guid, u->parent_version, true, &parent);
	NT_STATUS_NOT_OK_RETURN(status);
	if (!parent) {
		return NT_STATUS_OBJECT_PATH_NOT_FOUND;
	}
	path = *parent ? talloc_asprintf(ctx, "%s/%s", parent, u->name)
		       : talloc_strdup(ctx, u->name);
	if (!path) {
		return NT_STATUS_NO_MEMORY;
	}
	status = dfsr_open_name(ctx, c, path, &dst);
	NT_STATUS_NOT_OK_RETURN(status);
	status = dfsr_location(
		ctx, c, &u->uid_db_guid, u->uid_version, directory, &previous);
	NT_STATUS_NOT_OK_RETURN(status);
	moved = previous && strcmp(previous, path);
	if (previous && !*previous) {
		return NT_STATUS_INVALID_NETWORK_RESPONSE;
	}
	if (previous) {
		status = dfsr_open_name(ctx, c, previous, &src);
		NT_STATUS_NOT_OK_RETURN(status);
		a->previousfd = openat(src->dir,
				       src->base,
				       directory ? DIR_FLAGS : FILE_FLAGS);
		if (a->previousfd < 0) {
			return NT_STATUS_RETRY;
		}
	}
	exists = fstatat(dst->dir, dst->base, &st, AT_SYMLINK_NOFOLLOW) == 0;
	if (!exists && errno != ENOENT) {
		return map_nt_error_from_unix_common(errno);
	}
	if (create_only && exists) {
		return NT_STATUS_OBJECT_NAME_COLLISION;
	}
	if (directory) {
		if (moved && strncmp(path, previous, strlen(previous)) == 0 &&
		    path[strlen(previous)] == '/')
		{
			return NT_STATUS_INVALID_NETWORK_RESPONSE;
		}
		if (exists && !S_ISDIR(st.st_mode)) {
			if (unlinkat(dst->dir, dst->base, 0)) {
				return map_nt_error_from_unix_common(errno);
			}
			exists = false;
		}
		if (moved) {
			if (renameat(src->dir, src->base, dst->dir, dst->base))
			{
				return map_nt_error_from_unix_common(errno);
			}
			status = move_catalog(ctx, c, old, previous, path);
			NT_STATUS_NOT_OK_RETURN(status);
		} else if (!exists && mkdirat(dst->dir, dst->base, 0755)) {
			return map_nt_error_from_unix_common(errno);
		}
		a->finalfd = openat(dst->dir, dst->base, DIR_FLAGS);
		if (a->finalfd < 0) {
			return map_nt_error_from_unix_common(errno);
		}
		status = set_metadata(ctx, c, a->finalfd, m);
		NT_STATUS_NOT_OK_RETURN(status);
		status = dfsr_prepare_receipt(c, u, path, a->finalfd, &a->pub);
	} else {
		if (src && (moved || archive)) {
			struct stat prev;
			if (fstat(a->previousfd, &prev)) {
				return map_nt_error_from_unix_common(errno);
			}
			if (prev.st_nlink == 1) {
				status = file_bytes(a->previousfd,
						    a->tempfd,
						    false,
						    &same);
				NT_STATUS_NOT_OK_RETURN(status);
			}
			if (archive && old && !same) {
				status = dfsr_archive(c, old, a->previousfd);
				NT_STATUS_NOT_OK_RETURN(status);
			}
		}
		if (exists && S_ISDIR(st.st_mode)) {
			status = remove_entry(dst->dir, dst->base, 0);
			NT_STATUS_NOT_OK_RETURN(status);
		}
		if (same) {
			status = set_metadata(ctx, c, a->previousfd, m);
			NT_STATUS_NOT_OK_RETURN(status);
		}
		a->finalfd = dup(same ? a->previousfd : a->tempfd);
		if (a->finalfd < 0) {
			return map_nt_error_from_unix_common(errno);
		}
		status = dfsr_prepare_receipt(c, u, path, a->finalfd, &a->pub);
		NT_STATUS_NOT_OK_RETURN(status);
		if (same && moved) {
			if (renameat(src->dir, src->base, dst->dir, dst->base))
			{
				return map_nt_error_from_unix_common(errno);
			}
		} else if (!same) {
			if (create_only) {
				if (linkat(a->stage,
					   a->tmp,
					   dst->dir,
					   dst->base,
					   0) ||
				    unlinkat(a->stage, a->tmp, 0))
				{
					return map_nt_error_from_unix_common(
						errno);
				}
			} else if (renameat(a->stage,
					    a->tmp,
					    dst->dir,
					    dst->base))
			{
				return map_nt_error_from_unix_common(errno);
			}
			a->tmp[0] = '\0';
			if (moved) {
				struct stat prev, now;
				if (!fstat(a->previousfd, &prev) &&
				    !fstatat(src->dir,
					     src->base,
					     &now,
					     AT_SYMLINK_NOFOLLOW) &&
				    prev.st_dev == now.st_dev &&
				    prev.st_ino == now.st_ino &&
				    unlinkat(src->dir, src->base, 0))
				{
					return map_nt_error_from_unix_common(
						errno);
				}
			}
		}
	}
	NT_STATUS_NOT_OK_RETURN(status);
	if (fsync(dst->dir)) {
		return map_nt_error_from_unix_common(errno);
	}
	status = dfsr_commit_receipt(c, &a->pub, a->finalfd);
	NT_STATUS_NOT_OK_RETURN(status);
	return dfsr_state_record(c, &uid, path, a->finalfd);
}

NTSTATUS dfsr_apply(struct dfsr_client *c,
		    const struct frstrans_Update *u,
		    const struct frstrans_JournalRecord *old,
		    bool archive,
		    bool create_only)
{
	TALLOC_CTX *ctx = talloc_stackframe();
	struct dfsr_apply_state a = {.stage = -1,
				     .tempfd = -1,
				     .previousfd = -1,
				     .finalfd = -1};
	struct dfsr_metadata m = {0};
	NTSTATUS status = NT_STATUS_INVALID_NETWORK_RESPONSE;
	if (!GUID_equal(&c->target->folder, &u->content_set_guid)) {
		goto out;
	}
	if (c->journal &&
	    GUID_equal(&u->uid_db_guid, &c->journal->database_id))
	{
		const struct frstrans_JournalRecord *bound = dfsr_local(
			c, &u->uid_db_guid, u->uid_version);
		if (!bound || ((bound->attributes ^ u->attributes) &
			       FILE_ATTRIBUTE_DIRECTORY))
		{
			goto out;
		}
	}

	if (u->present) {
		if (!(u->attributes & FILE_ATTRIBUTE_DIRECTORY)) {
			a.stage = private_dir(c->rootfd, "DfsrPrivate");
			if (a.stage < 0 ||
			    (a.tempfd = temporary_file(a.stage, a.tmp)) < 0)
			{
				status = map_nt_error_from_unix_common(errno);
				goto out;
			}
		}
		status = dfsr_download(ctx,
				       c->binding,
				       &c->target->connection,
				       u,
				       true,
				       a.tempfd,
				       &m);
		if (!NT_STATUS_IS_OK(status)) {
			goto out;
		}
		if (a.tempfd >= 0) {
			if (fchmod(a.tempfd,
				   (m.attributes & FILE_ATTRIBUTE_READONLY)
					   ? 0444
					   : 0644))
			{
				status = map_nt_error_from_unix_common(errno);
				goto out;
			}
			status = set_metadata(ctx, c, a.tempfd, &m);
			if (!NT_STATUS_IS_OK(status)) {
				goto out;
			}
			if (fsync(a.tempfd)) {
				status = map_nt_error_from_unix_common(errno);
				goto out;
			}
		}
	}
	status = dfsr_exec(c, "BEGIN IMMEDIATE");
	if (!NT_STATUS_IS_OK(status)) {
		goto out;
	}
	status = u->present ? publish_live(ctx,
					   c,
					   &a,
					   u,
					   old,
					   &m,
					   archive,
					   create_only)
			    : delete_update(ctx, c, u, old, archive);
	if (NT_STATUS_IS_OK(status)) {
		status = dfsr_exec(c, "COMMIT");
	} else {
		dfsr_exec(c, "ROLLBACK");
	}
out:
	dfsr_cancel_receipt(c, &a.pub);
	if (a.finalfd >= 0) {
		close(a.finalfd);
	}
	if (a.previousfd >= 0) {
		close(a.previousfd);
	}
	if (a.tempfd >= 0) {
		close(a.tempfd);
		if (a.tmp[0]) {
			unlinkat(a.stage, a.tmp, 0);
		}
	}
	if (a.stage >= 0) {
		close(a.stage);
	}
	TALLOC_FREE(ctx);
	if (NT_STATUS_IS_OK(status)) {
		c->applied++;
	}
	return status;
}
