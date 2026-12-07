/* MS-FRS2 client transport. SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef SAMBA_DFSR_TRANSPORT_H
#define SAMBA_DFSR_TRANSPORT_H

#include "librpc/gen_ndr/frstrans.h"
#include "dfsr/receive.h"

struct dcerpc_binding_handle;
NTSTATUS dfsr_download(TALLOC_CTX *mem_ctx,
		       struct dcerpc_binding_handle *binding,
		       const struct GUID *connection,
		       const struct frstrans_Update *requested,
		       bool require_version,
		       int fd,
		       struct dfsr_metadata *metadata);
#endif
