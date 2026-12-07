/* Foreground, machine-account DFS-R receiver. SPDX-License-Identifier:
 * GPL-3.0-or-later */
#include "includes.h"
#include "auth/auth.h"
#include "dsdb/samdb/samdb.h"
#include "lib/events/events.h"
#include "param/param.h"
#include "librpc/rpc/dcerpc.h"
#include "dfsr/client.h"
#include "dfsr/worker.h"

struct attempt {
	struct attempt *next;
	struct GUID group, connection, folder;
	const char *root;
	unsigned delay;
	time_t retry;
	bool seen, closed;
};

static time_t monotime(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec;
}

static int schedule_delay(const struct dfsr_target *t)
{
	time_t now = time(NULL), first = now - now % 900;
	unsigned i;
	for (i = 0; i <= 672; i++) {
		time_t candidate = first + 900 * i;
		struct tm tm;
		if (!(t->local_time ? localtime_r(&candidate, &tm)
				    : gmtime_r(&candidate, &tm)))
		{
			return -1;
		}
		if (t->quarters[96 * tm.tm_wday + 4 * tm.tm_hour +
				tm.tm_min / 15])
		{
			return candidate > now ? candidate - now : 0;
		}
	}
	return -1;
}

static struct attempt *find_attempt(TALLOC_CTX *ctx,
				    struct attempt **list,
				    struct dfsr_target *t)
{
	struct attempt *a;
	for (a = *list; a; a = a->next) {
		if (GUID_equal(&a->group, &t->group) &&
		    GUID_equal(&a->connection, &t->connection) &&
		    GUID_equal(&a->folder, &t->folder) &&
		    !strcmp(a->root, t->root))
		{
			return a;
		}
	}
	a = talloc_zero(ctx, struct attempt);
	if (!a) {
		return NULL;
	}
	a->root = talloc_strdup(a, t->root);
	if (!a->root) {
		TALLOC_FREE(a);
		return NULL;
	}
	a->group = t->group;
	a->connection = t->connection;
	a->folder = t->folder;
	a->next = *list;
	*list = a;
	return a;
}

NTSTATUS dfsr_run(TALLOC_CTX *ctx,
		  struct loadparm_context *lp,
		  struct cli_credentials *creds,
		  const char *state_path,
		  unsigned interval,
		  unsigned retry_min,
		  unsigned retry_max,
		  dfsr_report_fn report,
		  void *data)
{
	struct tevent_context *ev = s4_event_context_init(ctx);
	struct ldb_context *db;
	struct attempt *attempts = NULL;
	NTSTATUS status;
	if (!ev) {
		return NT_STATUS_NO_MEMORY;
	}
	if (!retry_min || retry_max < retry_min) {
		return NT_STATUS_INVALID_PARAMETER;
	}
	if (!state_path) {
		state_path = lpcfg_private_path(ctx,
						lp,
						"dfsr-client-state.sqlite3");
	}
	if (!state_path) {
		return NT_STATUS_NO_MEMORY;
	}
	db = samdb_connect(ctx, ev, lp, system_session(lp), NULL, 0);
	if (!db) {
		return NT_STATUS_INTERNAL_DB_ERROR;
	}
	status = dcerpc_init();
	NT_STATUS_NOT_OK_RETURN(status);
	for (;;) {
		TALLOC_CTX *cycle = talloc_new(ctx);
		struct dfsr_target *targets = NULL, *t;
		struct attempt *a, **p;
		time_t next = monotime() + interval;
		char *line;
		status = dfsr_discover(cycle, db, &targets);
		if (!NT_STATUS_IS_OK(status)) {
			line = talloc_asprintf(cycle,
					       "DFS-R discovery failed (%s)",
					       nt_errstr(status));
			if (!line || !report(data, line) || !interval) {
				return status;
			}
		} else {
			if (!targets && !report(data,
						"No enabled DFS-R "
						"subscriptions were found."))
			{
				return NT_STATUS_CANCELLED;
			}
			for (a = attempts; a; a = a->next) {
				a->seen = false;
			}
			for (t = targets; t; t = t->next) {
				TALLOC_CTX *sync;
				time_t now = monotime();
				int delay = schedule_delay(t);
				uint32_t applied = 0;
				a = find_attempt(ctx, &attempts, t);
				if (!a) {
					return NT_STATUS_NO_MEMORY;
				}
				a->seen = true;
				if (delay < 0) {
					if (!a->closed) {
						line = talloc_asprintf(
							cycle,
							"%s: schedule has no "
							"open replication "
							"window",
							t->server);
						if (!line ||
						    !report(data, line))
						{
							return NT_STATUS_CANCELLED;
						}
					}
					a->closed = true;
					continue;
				}
				a->closed = false;
				if (delay > 0 || a->retry > now) {
					time_t wake = MAX(now + delay,
							  a->retry);
					next = MIN(next, wake);
					continue;
				}
				sync = talloc_new(cycle);
				status = dfsr_sync(sync,
						   lp,
						   creds,
						   ev,
						   t,
						   state_path,
						   &applied);
				TALLOC_FREE(sync);
				if (!NT_STATUS_IS_OK(status)) {
					a->delay =
						a->delay
							? (a->delay > retry_max / 2
								   ? retry_max
								   : 2 * a->delay)
							: retry_min;
					a->retry = monotime() + a->delay;
					next = MIN(next, a->retry);
					line = talloc_asprintf(
						cycle,
						"%s: sync failed (%s); retry "
						"delay %u seconds",
						t->server,
						nt_errstr(status),
						a->delay);
				} else {
					a->retry = a->delay = 0;
					line = talloc_asprintf(
						cycle,
						"%s: applied %u updates to %s",
						t->server,
						applied,
						t->root);
				}
				if (!line || !report(data, line)) {
					return NT_STATUS_CANCELLED;
				}
				if (!interval && !NT_STATUS_IS_OK(status)) {
					return status;
				}
			}
			p = &attempts;
			while (*p) {
				a = *p;
				if (a->seen) {
					p = &a->next;
				} else {
					*p = a->next;
					TALLOC_FREE(a);
				}
			}
		}
		TALLOC_FREE(cycle);
		if (!interval) {
			return NT_STATUS_OK;
		}
		time_t pause = next - monotime();
		if (pause > 0) {
			sleep(pause);
		}
	}
}
