/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef SAMBA_DFSR_WORKER_H
#define SAMBA_DFSR_WORKER_H
struct loadparm_context;
struct cli_credentials;
typedef bool (*dfsr_report_fn)(void *private_data, const char *line);
NTSTATUS dfsr_run(TALLOC_CTX *ctx,
		  struct loadparm_context *lp,
		  struct cli_credentials *creds,
		  const char *state_path,
		  unsigned interval,
		  unsigned retry_min,
		  unsigned retry_max,
		  dfsr_report_fn report,
		  void *data);
#endif
