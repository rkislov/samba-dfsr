/*
   Unix SMB/CIFS implementation.
   MS-FRS2 local version journal.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.
*/

#ifndef SAMBA_FRSTRANS_JOURNAL_H
#define SAMBA_FRSTRANS_JOURNAL_H

#include "librpc/gen_ndr/frstrans.h"

struct loadparm_context;

/* A normal full vector can carry an unused local VSN to elicit a fresh
 * downstream difference, even when the move was the last visible change. */
struct frstrans_one_way {
	uint64_t probe;
	const struct frstrans_JournalVector *offered;
	const struct frstrans_JournalVector *missing;
	bool solicit;
	bool notify;
	uint64_t last_generation;
};

struct frstrans_source {
	const char *root;
	const char *peer_vector_key;
	struct frstrans_one_way *one_way;
	const char *acl_xattr;
	const char * const *file_filters;
	const char * const *directory_filters;
};

NTSTATUS frstrans_journal_refresh(TALLOC_CTX *mem_ctx,
				 struct loadparm_context *lp_ctx,
				 const struct frstrans_source *source,
				 const struct GUID *group,
				 const struct GUID *content_set,
				 struct frstrans_Journal **journal);

NTSTATUS frstrans_journal_open_entry(TALLOC_CTX *mem_ctx,
				    const struct frstrans_Journal *journal,
				    const struct frstrans_JournalRecord *entry,
				    int *fd,
				    struct stat *st);

bool frstrans_journal_stat_matches(const struct frstrans_Journal *journal,
				  const struct frstrans_JournalRecord *entry,
				  const struct stat *st);

struct frstrans_ReplicaId frstrans_journal_uid(const struct frstrans_Journal *journal,
					      const struct frstrans_JournalRecord *record,
					      const struct GUID *content_set);

void frstrans_journal_update(const struct frstrans_Journal *journal,
			     const struct frstrans_JournalRecord *record,
			     const struct GUID *content_set,
			     struct frstrans_Update *update);

#endif
