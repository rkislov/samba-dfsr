/* MS-FRS2 client transport. SPDX-License-Identifier: GPL-3.0-or-later */
#include "includes.h"
#include "lib/util/sys_rw_data.h"
#include "libcli/smb/smb_constants.h"
#include "librpc/gen_ndr/ndr_frstrans_c.h"
#include "dfsr/transport.h"

#define DFSR_RPC_CHUNK (256 * 1024)

struct incoming_transfer {
	struct dcerpc_binding_handle *binding;
	struct policy_handle handle;
	uint8_t *buffer;
	uint32_t first_size;
	uint32_t eof;
	int fd;
};

static NTSTATUS next_rpc_chunk(void *context, DATA_BLOB *chunk)
{
	struct incoming_transfer *s = context;
	TALLOC_CTX *frame = NULL;
	uint32_t size = s->first_size;
	WERROR result = WERR_OK;
	NTSTATUS status;

	if (size != 0) {
		s->first_size = 0;
	} else if (!s->eof) {
		/* RPC output allocations belong to this chunk only. */
		frame = talloc_stackframe();
		status = dcerpc_frstrans_RawGetFileData(s->binding,
							frame,
							&s->handle,
							s->buffer,
							DFSR_RPC_CHUNK,
							&size,
							&s->eof,
							&result);
		TALLOC_FREE(frame);
		NT_STATUS_NOT_OK_RETURN(status);
		if (!W_ERROR_IS_OK(result)) {
			return werror_to_ntstatus(result);
		}
		if ((!size && !s->eof) || size > DFSR_RPC_CHUNK) {
			return NT_STATUS_INVALID_NETWORK_RESPONSE;
		}
	}
	*chunk = data_blob_const(s->buffer, size);
	return NT_STATUS_OK;
}

static NTSTATUS write_chunk(void *context, const uint8_t *data, size_t size)
{
	struct incoming_transfer *s = context;
	if (write_data(s->fd, data, size) != (ssize_t)size) {
		return map_nt_error_from_unix_common(errno ? errno : EIO);
	}
	return NT_STATUS_OK;
}

NTSTATUS dfsr_download(TALLOC_CTX *mem_ctx,
		       struct dcerpc_binding_handle *binding,
		       const struct GUID *connection,
		       const struct frstrans_Update *requested,
		       bool require_version,
		       int fd,
		       struct dfsr_metadata *metadata)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct incoming_transfer s = {.binding = binding, .fd = fd};
	struct frstrans_Update current = *requested;
	struct frstrans_RdcFileInfo *info = NULL;
	enum frstrans_RequestedStagingPolicy policy =
		FRSTRANS_STAGING_POLICY_SERVER_DEFAULTY;
	WERROR result = WERR_OK;
	NTSTATUS status;

	s.buffer = talloc_array(frame, uint8_t, DFSR_RPC_CHUNK);
	if (s.buffer == NULL) {
		status = NT_STATUS_NO_MEMORY;
		goto done;
	}
	status = dcerpc_frstrans_InitializeFileTransferAsync(binding,
							     frame,
							     *connection,
							     &current,
							     false,
							     &policy,
							     &s.handle,
							     &info,
							     s.buffer,
							     DFSR_RPC_CHUNK,
							     &s.first_size,
							     &s.eof,
							     &result);
	if (!NT_STATUS_IS_OK(status)) {
		goto done;
	}
	if (!W_ERROR_IS_OK(result)) {
		status = werror_to_ntstatus(result);
		goto done;
	}
	if (s.first_size > DFSR_RPC_CHUNK ||
	    !GUID_equal(&current.content_set_guid,
			&requested->content_set_guid) ||
	    !GUID_equal(&current.uid_db_guid, &requested->uid_db_guid) ||
	    current.uid_version != requested->uid_version)
	{
		status = NT_STATUS_INVALID_NETWORK_RESPONSE;
		goto done;
	}
	if (require_version &&
	    (!current.present ||
	     !GUID_equal(&current.gsvn_db_guid, &requested->gsvn_db_guid) ||
	     current.gsvn_version != requested->gsvn_version ||
	     !GUID_equal(&current.parent_db_guid,
			 &requested->parent_db_guid) ||
	     current.parent_version != requested->parent_version ||
	     ((current.attributes ^ requested->attributes) &
	      FILE_ATTRIBUTE_DIRECTORY) ||
	     !current.name || !requested->name ||
	     strcmp(current.name, requested->name) != 0))
	{
		status = NT_STATUS_RETRY;
		goto done;
	}
	status = dfsr_receive_stream(mem_ctx,
				     &s,
				     next_rpc_chunk,
				     fd == -1 ? NULL : write_chunk,
				     current.sha1_hash,
				     metadata);
done:
	if (is_valid_policy_hnd(&s.handle)) {
		NTSTATUS closed = dcerpc_frstrans_RdcClose(binding,
							   frame,
							   &s.handle,
							   &result);
		if (NT_STATUS_IS_OK(status)) {
			status = NT_STATUS_IS_OK(closed)
					 ? werror_to_ntstatus(result)
					 : closed;
		}
	}
	TALLOC_FREE(frame);
	return status;
}
