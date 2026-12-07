/* MS-FRS2 incoming staged streams. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "includes.h"
#include "lib/util/byteorder.h"
#include "lib/compression/lzxpress_huffman.h"
#include "libcli/smb/smb_constants.h"
#include "dfsr/receive.h"
#include <gnutls/crypto.h>

#define DFSR_BLOCK_SIZE 8192
#define DFSR_MAX_SD (256 * 1024)

struct dfsr_reader {
	void *context;
	dfsr_next_chunk_fn next;
	DATA_BLOB wire;
	DATA_BLOB plain;
	uint8_t compressed[DFSR_BLOCK_SIZE];
	uint8_t decoded[DFSR_BLOCK_SIZE];
	bool eof;
};

static size_t consume(DATA_BLOB *src, uint8_t *dst, size_t length)
{
	size_t n = MIN(src->length, length);
	memcpy(dst, src->data, n);
	src->length -= n;
	src->data += n;
	return n;
}

static NTSTATUS wire_read(struct dfsr_reader *r,
			  uint8_t *dst,
			  size_t length,
			  bool allow_eof)
{
	size_t done = 0;
	while (done < length) {
		if (r->wire.length == 0 && !r->eof) {
			NTSTATUS status = r->next(r->context, &r->wire);
			NT_STATUS_NOT_OK_RETURN(status);
			r->eof = r->wire.length == 0;
		}
		if (r->eof) {
			if (done == 0 && allow_eof) {
				return NT_STATUS_END_OF_FILE;
			}
			return NT_STATUS_INVALID_NETWORK_RESPONSE;
		}
		done += consume(&r->wire, dst + done, length - done);
	}
	return NT_STATUS_OK;
}

static NTSTATUS next_block(struct dfsr_reader *r)
{
	uint8_t header[12];
	uint32_t encoded, plain;
	NTSTATUS status = wire_read(r, header, sizeof(header), true);
	NT_STATUS_NOT_OK_RETURN(status);
	encoded = IVAL(header, 4);
	plain = IVAL(header, 8);
	if (memcmp(header, "XBLO", 4) || !encoded || encoded > plain ||
	    plain > DFSR_BLOCK_SIZE)
	{
		return NT_STATUS_INVALID_NETWORK_RESPONSE;
	}
	if (plain == encoded) {
		status = wire_read(r, r->decoded, plain, false);
	} else {
		status = wire_read(r, r->compressed, encoded, false);
		NT_STATUS_NOT_OK_RETURN(status);
		if (lzxpress_huffman_decompress(r->compressed,
						encoded,
						r->decoded,
						plain) != (ssize_t)plain)
		{
			return NT_STATUS_INVALID_NETWORK_RESPONSE;
		}
	}
	NT_STATUS_NOT_OK_RETURN(status);
	r->plain = data_blob_const(r->decoded, plain);
	return NT_STATUS_OK;
}

static NTSTATUS plain_read(struct dfsr_reader *r, uint8_t *dst, size_t length)
{
	size_t done = 0;
	while (done < length) {
		if (!r->plain.length) {
			NTSTATUS status = next_block(r);
			NT_STATUS_NOT_OK_RETURN(status);
		}
		done += consume(&r->plain, dst + done, length - done);
	}
	return NT_STATUS_OK;
}

static NTSTATUS receive_data(struct dfsr_reader *r,
			     dfsr_write_fn write_data,
			     uint64_t length,
			     gnutls_hash_hd_t hash)
{
	uint8_t header[20];
	NTSTATUS status = plain_read(r, header, sizeof(header));
	NT_STATUS_NOT_OK_RETURN(status);
	if (IVAL(header, 0) != 1 || BVAL(header, 8) != length ||
	    IVAL(header, 16))
	{
		return NT_STATUS_INVALID_NETWORK_RESPONSE;
	}
	if (gnutls_hash(hash, header, sizeof(header)) != 0) {
		return NT_STATUS_INTERNAL_ERROR;
	}
	while (length) {
		size_t n;
		if (!r->plain.length) {
			status = next_block(r);
			NT_STATUS_NOT_OK_RETURN(status);
		}
		n = MIN(length, r->plain.length);
		status = write_data(r->context, r->plain.data, n);
		NT_STATUS_NOT_OK_RETURN(status);
		if (gnutls_hash(hash, r->plain.data, n) != 0) {
			return NT_STATUS_INTERNAL_ERROR;
		}
		r->plain.data += n;
		r->plain.length -= n;
		length -= n;
	}
	return NT_STATUS_OK;
}

NTSTATUS dfsr_receive_stream(TALLOC_CTX *mem_ctx,
			     void *context,
			     dfsr_next_chunk_fn next,
			     dfsr_write_fn write_data,
			     const uint8_t expected_hash[20],
			     struct dfsr_metadata *meta)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct dfsr_reader *r = talloc_zero(frame, struct dfsr_reader);
	struct dfsr_metadata m = {0};
	uint8_t signature[4], metadata[72], digest[20];
	bool have_meta = false, directory;
	uint64_t length;
	gnutls_hash_hd_t hash = NULL;
	NTSTATUS status = NT_STATUS_NO_MEMORY;

	if (r == NULL) {
		goto out;
	}
	r->context = context;
	r->next = next;
	status = wire_read(r, signature, sizeof(signature), false);
	if (!NT_STATUS_IS_OK(status)) {
		goto out;
	}
	if (memcmp(signature, "FRSX", 4)) {
		goto invalid;
	}
	for (;;) {
		uint8_t header[12];
		uint32_t type, size, flags;
		status = plain_read(r, header, sizeof(header));
		if (!NT_STATUS_IS_OK(status)) {
			goto out;
		}
		type = IVAL(header, 0);
		size = IVAL(header, 4);
		flags = IVAL(header, 8);
		if (type == 4 && size == 0 && flags == 0) {
			break;
		}
		if (flags == 1 && type == 1 && size == sizeof(metadata) &&
		    !have_meta)
		{
			status = plain_read(r, metadata, size);
			have_meta = true;
		} else if (flags == 1 && type == 6 && size &&
			   size <= DFSR_MAX_SD &&
			   m.security_descriptor.data == NULL)
		{
			m.security_descriptor = data_blob_talloc(frame,
								 NULL,
								 size);
			if (!m.security_descriptor.data) {
				status = NT_STATUS_NO_MEMORY;
				goto out;
			}
			status = plain_read(r,
					    m.security_descriptor.data,
					    size);
		} else {
			goto invalid;
		}
		if (!NT_STATUS_IS_OK(status)) {
			goto out;
		}
	}
	if (!have_meta || !m.security_descriptor.data ||
	    IVAL(metadata, 0) != 3)
	{
		goto invalid;
	}
	m.attributes = IVAL(metadata, 40);
	m.access_time = BVAL(metadata, 16);
	m.write_time = BVAL(metadata, 24);
	length = BVAL(metadata, 56);
	directory = (m.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
	if (directory != (write_data == NULL) ||
	    (directory && length != 0 && length != 4096))
	{
		goto invalid;
	}
	if (gnutls_hash_init(&hash, GNUTLS_DIG_SHA1) != 0 ||
	    gnutls_hash(hash,
			m.security_descriptor.data,
			m.security_descriptor.length) != 0)
	{
		status = NT_STATUS_INTERNAL_ERROR;
		goto out;
	}
	if (!directory) {
		status = receive_data(r, write_data, length, hash);
		if (!NT_STATUS_IS_OK(status)) {
			goto out;
		}
	}
	if (r->plain.length != 0) {
		goto invalid;
	}
	status = next_block(r);
	if (!NT_STATUS_EQUAL(status, NT_STATUS_END_OF_FILE)) {
		if (NT_STATUS_IS_OK(status)) {
			goto invalid;
		}
		goto out;
	}
	gnutls_hash_deinit(hash, digest);
	hash = NULL;
	if (!all_zero(expected_hash, 20) && memcmp(expected_hash, digest, 20))
	{
		status = NT_STATUS_DATA_ERROR;
		goto out;
	}
	m.security_descriptor.data = talloc_steal(mem_ctx,
						  m.security_descriptor.data);
	*meta = m;
	status = NT_STATUS_OK;
	goto out;
invalid:
	status = NT_STATUS_INVALID_NETWORK_RESPONSE;
out:
	if (hash != NULL) {
		gnutls_hash_deinit(hash, NULL);
	}
	TALLOC_FREE(frame);
	return status;
}
