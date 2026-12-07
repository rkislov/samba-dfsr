/* Private journal publication protocol. SPDX-License-Identifier:
 * GPL-3.0-or-later */
#ifndef SAMBA_DFSR_RECEIPT_H
#define SAMBA_DFSR_RECEIPT_H

#include "dfsr/client.h"
struct dfsr_publication {
	struct frstrans_FileReceipt receipt;
	uint8_t key[25];
	bool locked;
};
NTSTATUS dfsr_recover_receipt(struct dfsr_client *c,
			      const struct frstrans_Update *u,
			      const char *path,
			      int fd,
			      bool *recovered);
NTSTATUS dfsr_feedback(struct dfsr_client *c);
NTSTATUS dfsr_prepare_receipt(struct dfsr_client *c,
			      const struct frstrans_Update *u,
			      const char *path,
			      int fd,
			      struct dfsr_publication *pub);
NTSTATUS dfsr_commit_receipt(struct dfsr_client *c,
			     struct dfsr_publication *pub,
			     int fd);
NTSTATUS dfsr_accept_deletion(struct dfsr_client *c,
			      const struct frstrans_Update *u,
			      const struct frstrans_JournalRecord *old,
			      int parent,
			      const char *name);
void dfsr_cancel_receipt(struct dfsr_client *c, struct dfsr_publication *pub);
#endif
