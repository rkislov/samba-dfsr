/* Native DFS-R receiver executable. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "includes.h"
#include "lib/cmdline/cmdline.h"
#include "dfsr/worker.h"

static bool print_message(void *data, const char *line)
{
	return puts(line) >= 0 && fflush(stdout) == 0;
}

int main(int argc, const char *argv[])
{
	TALLOC_CTX *ctx = talloc_init("samba-dfsr-sync");
	int interval = 0, min_retry = 5, max_retry = 300, opt;
	const char *path = NULL;
	struct poptOption opts[] = {
		POPT_AUTOHELP{"interval",
			      0,
			      POPT_ARG_INT,
			      &interval,
			      0,
			      "Seconds between polls (0 runs once)",
			      "SECONDS"},
		{"state-file",
		 0,
		 POPT_ARG_STRING,
		 &path,
		 0,
		 "SQLite replication catalog",
		 "PATH"},
		{"retry-min",
		 0,
		 POPT_ARG_INT,
		 &min_retry,
		 0,
		 "Minimum retry delay",
		 "SECONDS"},
		{"retry-max",
		 0,
		 POPT_ARG_INT,
		 &max_retry,
		 0,
		 "Maximum retry delay",
		 "SECONDS"},
		POPT_COMMON_SAMBA POPT_COMMON_CREDENTIALS POPT_COMMON_VERSION
			POPT_TABLEEND};
	poptContext pc;
	NTSTATUS status;
	if (!ctx ||
	    !samba_cmdline_init(ctx, SAMBA_CMDLINE_CONFIG_CLIENT, true))
	{
		return 1;
	}
	pc = samba_popt_get_context("samba-dfsr-sync", argc, argv, opts, 0);
	if (!pc) {
		return 1;
	}
	while ((opt = poptGetNextOpt(pc)) != -1) {
		if (opt < 0) {
			fprintf(stderr,
				"%s: %s\n",
				poptBadOption(pc, 0),
				poptStrerror(opt));
			return 2;
		}
	}
	if (interval < 0 || min_retry < 1 || max_retry < min_retry ||
	    poptPeekArg(pc))
	{
		poptPrintUsage(pc, stderr, 0);
		return 2;
	}
	status = dfsr_run(ctx,
			  samba_cmdline_get_lp_ctx(),
			  samba_cmdline_get_creds(),
			  path,
			  interval,
			  min_retry,
			  max_retry,
			  print_message,
			  NULL);
	if (!NT_STATUS_IS_OK(status)) {
		fprintf(stderr, "DFS-R: %s\n", nt_errstr(status));
	}
	poptFreeContext(pc);
	TALLOC_FREE(ctx);
	return NT_STATUS_IS_OK(status) ? 0 : 1;
}
