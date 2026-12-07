/* Client-side DFS Replication. SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef SAMBA_DFSR_CLIENT_H
#define SAMBA_DFSR_CLIENT_H

#include "dfsr/transport.h"
#include "librpc/ndr/libndr.h"
#include <sqlite3.h>

struct ldb_context;
struct tdb_context;
struct loadparm_context;
struct cli_credentials;
struct tevent_context;

struct dfsr_target {
	struct GUID group, connection, folder;
	const char *root, *server, *peer_sid;
	uint8_t quarters[672];
	bool local_time;
	struct dfsr_target *next;
};

struct dfsr_client {
	struct dfsr_target *target;
	struct dcerpc_binding_handle *binding;
	struct loadparm_context *lp;
	sqlite3 *sql;
	struct tdb_context *tdb;
	struct frstrans_Journal *journal;
	struct frstrans_AsyncVersionVectorResponse vector;
	const char *folder_text;
	int rootfd;
	struct stat root;
	uint32_t applied;
};

struct dfsr_identity {
	const char *path;
	const char *file_id;
	DATA_BLOB cookie;
	bool present;
};

NTSTATUS dfsr_state_open(struct dfsr_client *c, const char *filename);
NTSTATUS dfsr_exec(struct dfsr_client *c, const char *format, ...);
NTSTATUS dfsr_query(struct dfsr_client *c,
		    sqlite3_stmt **statement,
		    const char *format,
		    ...);
NTSTATUS dfsr_state_identity(TALLOC_CTX *ctx,
			     struct dfsr_client *c,
			     const struct GUID *db,
			     uint64_t version,
			     struct dfsr_identity *id);
NTSTATUS dfsr_state_record(struct dfsr_client *c,
			   const struct frstrans_ReplicaId *uid,
			   const char *relative,
			   int fd);
NTSTATUS dfsr_state_range(struct dfsr_client *c,
			  const struct frstrans_VersionVector *range);
NTSTATUS dfsr_missing_ranges(TALLOC_CTX *ctx,
			     struct dfsr_client *c,
			     const struct frstrans_VersionVector *offered,
			     struct frstrans_JournalVector *missing);
NTSTATUS dfsr_open_journal(struct dfsr_client *c);
NTSTATUS dfsr_apply(struct dfsr_client *c,
		    const struct frstrans_Update *u,
		    const struct frstrans_JournalRecord *old,
		    bool archive,
		    bool create_only);
NTSTATUS dfsr_sync(TALLOC_CTX *ctx,
		   struct loadparm_context *lp,
		   struct cli_credentials *creds,
		   struct tevent_context *ev,
		   struct dfsr_target *target,
		   const char *state_path,
		   uint32_t *applied);
NTSTATUS dfsr_discover(TALLOC_CTX *ctx,
		       struct ldb_context *ldb,
		       struct dfsr_target **targets);
#endif
