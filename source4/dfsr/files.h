/* Filesystem and catalog lookup. SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef SAMBA_DFSR_FILES_H
#define SAMBA_DFSR_FILES_H
#include "dfsr/client.h"
struct dfsr_name {
	int dir;
	const char *base;
};
struct frstrans_JournalRecord *dfsr_local(struct dfsr_client *c,
					  const struct GUID *db,
					  uint64_t version);
struct frstrans_ReplicaId dfsr_uid(struct dfsr_client *c,
				   const struct frstrans_JournalRecord *r);
struct frstrans_ReplicaId dfsr_parent_uid(
	struct dfsr_client *c,
	const struct frstrans_JournalRecord *r);
NTSTATUS dfsr_location(TALLOC_CTX *ctx,
		       struct dfsr_client *c,
		       const struct GUID *db,
		       uint64_t version,
		       bool directory,
		       char **relative);
NTSTATUS dfsr_open_name(TALLOC_CTX *ctx,
			struct dfsr_client *c,
			const char *relative,
			struct dfsr_name **name);
NTSTATUS dfsr_archive(struct dfsr_client *c,
		      const struct frstrans_JournalRecord *old,
		      int source);
#endif
