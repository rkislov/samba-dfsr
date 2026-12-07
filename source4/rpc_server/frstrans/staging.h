/*
   Unix SMB/CIFS implementation.
   MS-FRS2 file staging.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.
*/

#ifndef SAMBA_FRSTRANS_STAGING_H
#define SAMBA_FRSTRANS_STAGING_H

#include "rpc_server/frstrans/journal.h"

struct frstrans_file_transfer;

NTSTATUS frstrans_stage_file(TALLOC_CTX *mem_ctx,
			    const struct frstrans_Journal *journal,
			    const struct frstrans_JournalRecord *entry,
			    const char *acl_xattr,
			    struct frstrans_file_transfer **result,
			    uint8_t hash[20]);

uint64_t frstrans_transfer_size(const struct frstrans_file_transfer *s);

NTSTATUS frstrans_transfer_read(struct frstrans_file_transfer *s,
				uint8_t *buffer, uint32_t capacity,
				uint32_t *size_read, uint32_t *eof);

#endif
