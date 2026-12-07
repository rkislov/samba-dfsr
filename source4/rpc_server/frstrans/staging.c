/*
   Unix SMB/CIFS implementation.
   MS-FRS2 file staging.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.
*/

#include "includes.h"
#include "system/filesys.h"
#include "lib/util/byteorder.h"
#include "libcli/smb/smb_constants.h"
#include "librpc/gen_ndr/ndr_security.h"
#include "librpc/gen_ndr/ndr_xattr.h"
#include "rpc_server/frstrans/staging.h"
#include <gnutls/crypto.h>

#define FRSTRANS_STAGE_MAX_ACL (64 * 1024)
#define FRSTRANS_MARSHAL_HEADER 12
#define FRSTRANS_METADATA_SIZE 72
#define FRSTRANS_BACKUP_HEADER 20
#define FRSTRANS_XPRESS_BLOCK_SIZE 8192
#define FRSTRANS_XPRESS_HEADER 12

/* The descriptor pins the source inode. Only the bounded metadata prefix and
 * one partially consumed XBLO frame survive between RPC calls. */
struct frstrans_file_transfer {
	int fd;
	DATA_BLOB prefix;
	size_t prefix_pos;
	uint64_t plain_remaining;
	uint64_t wire_size;
	struct timespec mtime, ctime;
	off_t source_size;
	uint8_t block[FRSTRANS_XPRESS_HEADER + FRSTRANS_XPRESS_BLOCK_SIZE];
	size_t block_len, block_pos;
	NTSTATUS status;
};

static NTSTATUS check_source(struct frstrans_file_transfer *s)
{
	struct stat st;
	struct timespec mt, ct;

	if (fstat(s->fd, &st) != 0) {
		return map_nt_error_from_unix_common(errno);
	}
	mt = get_mtimespec(&st);
	ct = get_ctimespec(&st);
	if (st.st_size != s->source_size || !timespec_equal(&mt, &s->mtime) ||
	    !timespec_equal(&ct, &s->ctime)) {
		return NT_STATUS_RETRY;
	}
	return NT_STATUS_OK;
}

static NTSTATUS read_source(int fd, uint8_t *buf, size_t len)
{
	while (len != 0) {
		ssize_t n = read(fd, buf, len);
		if (n < 0 && errno == EINTR) {
			continue;
		}
		if (n < 0) {
			return map_nt_error_from_unix_common(errno);
		}
		if (n == 0) {
			return NT_STATUS_RETRY;
		}
		buf += n;
		len -= n;
	}
	return NT_STATUS_OK;
}

#if defined(HAVE_SYS_XATTR_H)
static NTSTATUS frstrans_read_acl(TALLOC_CTX *mem_ctx,
				 int fd,
				 const char *xattr_name,
				 DATA_BLOB *acl,
				 uint16_t *control)
{
	DATA_BLOB attr;
	struct xattr_NTACL ntacl = {0};
	struct security_descriptor *sd = NULL;
	enum ndr_err_code err;
	ssize_t size;

	size = fgetxattr(fd, xattr_name, NULL, 0);
	if (size < 0) {
		return map_nt_error_from_unix_common(errno);
	}
	if (size == 0 || size > FRSTRANS_STAGE_MAX_ACL) {
		return NT_STATUS_INVALID_SECURITY_DESCR;
	}
	attr = data_blob_talloc(mem_ctx, NULL, size);
	if (attr.data == NULL) {
		return NT_STATUS_NO_MEMORY;
	}
	size = fgetxattr(fd, xattr_name, attr.data, attr.length);
	if (size < 0) {
		return map_nt_error_from_unix_common(errno);
	}
	attr.length = size;
	err = ndr_pull_struct_blob_all(&attr, mem_ctx, &ntacl,
				       (ndr_pull_flags_fn_t)ndr_pull_xattr_NTACL);
	if (!NDR_ERR_CODE_IS_SUCCESS(err)) {
		return NT_STATUS_INVALID_SECURITY_DESCR;
	}

	switch (ntacl.version) {
	case 1:
		sd = ntacl.info.sd;
		break;
	case 2:
		if (ntacl.info.sd_hs2 != NULL) {
			sd = ntacl.info.sd_hs2->sd;
		}
		break;
	case 3:
		if (ntacl.info.sd_hs3 != NULL) {
			sd = ntacl.info.sd_hs3->sd;
		}
		break;
	case 4:
		if (ntacl.info.sd_hs4 != NULL) {
			sd = ntacl.info.sd_hs4->sd;
		}
		break;
	}
	if (sd == NULL || sd->owner_sid == NULL || sd->group_sid == NULL) {
		return NT_STATUS_INVALID_SECURITY_DESCR;
	}

	*control = sd->type;
	sd->type |= SEC_DESC_SELF_RELATIVE;
	err = ndr_push_struct_blob(acl, mem_ctx, sd,
				   (ndr_push_flags_fn_t)ndr_push_security_descriptor);
	return ndr_map_error2ntstatus(err);
}

static void marshal_header(uint8_t *p, uint32_t type, uint32_t size, uint32_t flags)
{
	SIVAL(p, 0, type);
	SIVAL(p, 4, size);
	SIVAL(p, 8, flags);
}

static int close_transfer(struct frstrans_file_transfer *s)
{
	if (s->fd >= 0) {
		close(s->fd);
	}
	return 0;
}
#endif

NTSTATUS frstrans_stage_file(TALLOC_CTX *mem_ctx,
			     const struct frstrans_Journal *journal,
			     const struct frstrans_JournalRecord *entry,
			     const char *acl_xattr,
			     struct frstrans_file_transfer **result,
			     uint8_t hash[20])
{
#if defined(HAVE_SYS_XATTR_H)
	TALLOC_CTX *frame = talloc_stackframe();
	struct frstrans_file_transfer *s = NULL;
	struct stat st;
	DATA_BLOB acl = data_blob_null;
	uint16_t control;
	uint8_t *p = NULL, *flat = NULL;
	uint8_t *scratch = NULL;
	size_t flat_len;
	uint64_t file_len, remaining, blocks;
	gnutls_hash_hd_t digest = NULL;
	NTSTATUS status = NT_STATUS_NOT_SUPPORTED;

	if (acl_xattr == NULL) {
		goto done;
	}
	s = talloc_zero(frame, struct frstrans_file_transfer);
	if (s == NULL) {
		status = NT_STATUS_NO_MEMORY;
		goto done;
	}
	s->fd = -1;
	talloc_set_destructor(s, close_transfer);
	status = frstrans_journal_open_entry(frame, journal, entry, &s->fd, &st);
	if (!NT_STATUS_IS_OK(status)) {
		goto done;
	}
	s->source_size = st.st_size;
	s->mtime = get_mtimespec(&st);
	s->ctime = get_ctimespec(&st);
	status = frstrans_read_acl(frame, s->fd, acl_xattr, &acl, &control);
	if (!NT_STATUS_IS_OK(status)) {
		goto done;
	}

	flat_len = S_ISDIR(st.st_mode) ? 0 : FRSTRANS_BACKUP_HEADER;
	file_len = S_ISDIR(st.st_mode) ? 0 : entry->size;
	s->prefix = data_blob_talloc_zero(s, 3 * FRSTRANS_MARSHAL_HEADER +
					  FRSTRANS_METADATA_SIZE + acl.length + flat_len);
	if (s->prefix.data == NULL) {
		status = NT_STATUS_NO_MEMORY;
		goto done;
	}
	p = s->prefix.data;
	marshal_header(p, 1, FRSTRANS_METADATA_SIZE, 1);
	p += FRSTRANS_MARSHAL_HEADER;
	SIVAL(p, 0, 3);
	SBVAL(p, 8, entry->creation_time);
	SBVAL(p, 16, unix_timespec_to_nt_time(get_atimespec(&st)));
	SBVAL(p, 24, entry->mtime);
	SBVAL(p, 32, entry->ctime);
	SIVAL(p, 40, entry->attributes);
	SSVAL(p, 48, control);
	SBVAL(p, 56, file_len);
	p += FRSTRANS_METADATA_SIZE;
	marshal_header(p, 6, acl.length, 1);
	p += FRSTRANS_MARSHAL_HEADER;
	memcpy(p, acl.data, acl.length);
	p += acl.length;
	marshal_header(p, 4, 0, 0);
	flat = p + FRSTRANS_MARSHAL_HEADER;
	if (flat_len != 0) {
		SIVAL(flat, 0, 1);
		SBVAL(flat, 8, file_len);
	}

	/* InitializeFileTransferAsync returns the digest before the first
	 * data chunk. RequestUpdates may also ask for the digest alone. */
	if (gnutls_hash_init(&digest, GNUTLS_DIG_SHA1) != 0) {
		status = NT_STATUS_INTERNAL_ERROR;
		goto done;
	}
	if (gnutls_hash(digest, acl.data, acl.length) != 0 ||
	    (flat_len != 0 && gnutls_hash(digest, flat, flat_len) != 0)) {
		status = NT_STATUS_INTERNAL_ERROR;
		goto done;
	}
	if (file_len > 0) {
		scratch = talloc_array(frame, uint8_t, 64 * 1024);
		if (scratch == NULL) {
			status = NT_STATUS_NO_MEMORY;
			goto done;
		}
	}
	for (remaining = file_len; remaining > 0;) {
		size_t n = MIN(remaining, 64 * 1024);
		status = read_source(s->fd, scratch, n);
		if (!NT_STATUS_IS_OK(status)) {
			goto done;
		}
		if (gnutls_hash(digest, scratch, n) != 0) {
			status = NT_STATUS_INTERNAL_ERROR;
			goto done;
		}
		remaining -= n;
	}
	status = check_source(s);
	if (!NT_STATUS_IS_OK(status) || result == NULL) {
		goto done;
	}
	if (file_len != 0 && lseek(s->fd, 0, SEEK_SET) == -1) {
		status = map_nt_error_from_unix_common(errno);
		goto done;
	}
	s->plain_remaining = s->prefix.length + file_len;
	blocks = 1 + (s->plain_remaining - 1) / FRSTRANS_XPRESS_BLOCK_SIZE;
	s->wire_size = 4 + blocks * FRSTRANS_XPRESS_HEADER + s->plain_remaining;
	memcpy(s->block, "FRSX", 4);
	s->block_len = 4;
	s->status = NT_STATUS_OK;
	*result = talloc_steal(mem_ctx, s);
done:
	if (digest != NULL) {
		gnutls_hash_deinit(digest, NT_STATUS_IS_OK(status) ? hash : NULL);
	}
	TALLOC_FREE(frame);
	return status;
#else
	return NT_STATUS_NOT_SUPPORTED;
#endif
}

uint64_t frstrans_transfer_size(const struct frstrans_file_transfer *s)
{
	return s->wire_size;
}

static NTSTATUS fill_block(struct frstrans_file_transfer *s)
{
	size_t n = MIN(s->plain_remaining, FRSTRANS_XPRESS_BLOCK_SIZE);
	size_t prefix = MIN(n, s->prefix.length - s->prefix_pos);
	uint8_t *payload = s->block + FRSTRANS_XPRESS_HEADER;
	NTSTATUS status;

	memcpy(s->block, "XBLO", 4);
	SIVAL(s->block, 4, n);
	SIVAL(s->block, 8, n);
	memcpy(payload, s->prefix.data + s->prefix_pos, prefix);
	status = read_source(s->fd, payload + prefix, n - prefix);
	if (!NT_STATUS_IS_OK(status)) {
		return status;
	}
	s->prefix_pos += prefix;
	s->plain_remaining -= n;
	s->block_pos = 0;
	s->block_len = FRSTRANS_XPRESS_HEADER + n;
	return NT_STATUS_OK;
}

NTSTATUS frstrans_transfer_read(struct frstrans_file_transfer *s,
				uint8_t *buffer, uint32_t capacity,
				uint32_t *size_read, uint32_t *eof)
{
	uint32_t copied = 0;

	*size_read = 0;
	*eof = false;
	if (!NT_STATUS_IS_OK(s->status)) {
		return s->status;
	}
	while (copied < capacity) {
		size_t n;
		if (s->block_pos == s->block_len) {
			if (s->plain_remaining == 0) {
				break;
			}
			s->status = fill_block(s);
			if (!NT_STATUS_IS_OK(s->status)) {
				return s->status;
			}
		}
		n = MIN(capacity - copied, s->block_len - s->block_pos);
		memcpy(buffer + copied, s->block + s->block_pos, n);
		s->block_pos += n;
		copied += n;
	}
	/* Validate after reading, before publishing any bytes from this call. */
	s->status = check_source(s);
	if (!NT_STATUS_IS_OK(s->status)) {
		return s->status;
	}
	*size_read = copied;
	*eof = s->plain_remaining == 0 && s->block_pos == s->block_len;
	return NT_STATUS_OK;
}
