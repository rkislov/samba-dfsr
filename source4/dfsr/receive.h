/* MS-FRS2 incoming staged streams. SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef SAMBA_DFSR_RECEIVE_H
#define SAMBA_DFSR_RECEIVE_H

struct dfsr_metadata {
	uint32_t attributes;
	NTTIME access_time;
	NTTIME write_time;
	DATA_BLOB security_descriptor;
};

/* The source owns the returned chunk until the next call. An empty
 * successful chunk indicates EOF. The destination must consume all bytes. */
typedef NTSTATUS (*dfsr_next_chunk_fn)(void *context, DATA_BLOB *chunk);
typedef NTSTATUS (*dfsr_write_fn)(void *context,
				  const uint8_t *data,
				  size_t size);

NTSTATUS dfsr_receive_stream(TALLOC_CTX *mem_ctx,
			     void *context,
			     dfsr_next_chunk_fn next,
			     dfsr_write_fn write_data,
			     const uint8_t expected_hash[20],
			     struct dfsr_metadata *meta);
#endif
