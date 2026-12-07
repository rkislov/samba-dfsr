# domain_dfsr
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.

import os
import time

import samba.getopt as options
from samba.auth import system_session
from samba.netcmd import Command, CommandError, Option, SuperCommand
from samba.samdb import SamDB

from samba.dfsr import (discover_replication_targets,
                        schedule_delay, sync_replication_target)


class cmd_domain_dfsr_sync(Command):
    """Pull one pass of DFS-R updates for this Samba AD DC."""

    synopsis = "%prog [options]"
    takes_args = []
    takes_options = [
        Option("--interval", type="int", default=0, metavar="SECONDS",
               help="Repeat synchronization every SECONDS (0 runs once)."),
        Option("--state-file", type="string", metavar="PATH",
               help="SQLite file used to store DFS-R vectors and file IDs."),
        Option("--retry-min", type="int", default=5, metavar="SECONDS",
               help="Initial retry delay in periodic mode (default: 5)."),
        Option("--retry-max", type="int", default=300, metavar="SECONDS",
               help="Maximum retry delay in periodic mode (default: 300)."),
    ]
    takes_optiongroups = {
        "sambaopts": options.SambaOptions,
        "credopts": options.CredentialsOptions,
        "versionopts": options.VersionOptions,
    }

    def run(self, interval=0, state_file=None, retry_min=5, retry_max=300,
            sambaopts=None, credopts=None, versionopts=None):
        if interval < 0:
            raise CommandError("--interval must be zero or greater")
        if retry_min < 1 or retry_max < retry_min:
            raise CommandError(
                "retry delays must satisfy 1 <= --retry-min <= --retry-max")

        lp = sambaopts.get_loadparm()
        creds = credopts.get_credentials(lp)
        private_dir = lp.get("private dir")
        samdb_path = os.path.join(private_dir, "sam.ldb")
        try:
            samdb = SamDB(url=samdb_path, session_info=system_session(lp),
                          credentials=creds, lp=lp)
        except Exception as e:
            raise CommandError("Unable to open the local AD database: %s" % e)

        domain_sid = samdb.get_domain_sid()
        failures = {}
        retry_at = {}
        closed_schedules = set()
        while True:
            cycle_start = time.monotonic()
            schedule_wakeups = []
            try:
                targets = discover_replication_targets(samdb)
            except KeyboardInterrupt:
                self.outf.write("DFS-R sync stopped.\n")
                return
            except Exception as e:
                if interval == 0:
                    raise CommandError("DFS-R discovery failed: %s" % e)
                self.outf.write("DFS-R discovery failed: %s\n" % e)
                targets = None

            if targets is not None:
                active = {self._target_key(target) for target in targets}
                for key in list(failures):
                    if key not in active:
                        failures.pop(key, None)
                        retry_at.pop(key, None)
                for key in list(closed_schedules):
                    if key not in active:
                        closed_schedules.discard(key)
            if targets is None:
                pass
            elif not targets:
                self.outf.write("No enabled DFS-R subscriptions were found.\n")
            else:
                for target in targets:
                    key = self._target_key(target)
                    try:
                        schedule_wait = schedule_delay(target)
                    except Exception as e:
                        if interval == 0:
                            raise CommandError(
                                "Invalid replication schedule for %s: %s" %
                                (target["server"], e))
                        self.outf.write(
                            "%s: invalid replication schedule (%s); retrying discovery\n" %
                            (target["server"], e))
                        continue
                    if schedule_wait is None:
                        if key not in closed_schedules:
                            self.outf.write(
                                "%s: schedule has no open replication window\n" %
                                target["server"])
                        closed_schedules.add(key)
                        continue
                    closed_schedules.discard(key)
                    if schedule_wait > 0:
                        schedule_wakeups.append(
                            time.monotonic() + schedule_wait)
                        continue
                    now = time.monotonic()
                    if interval > 0 and retry_at.get(key, 0) > now:
                        continue
                    try:
                        applied = sync_replication_target(
                            target, lp, creds, domain_sid,
                            state_path=state_file)
                    except KeyboardInterrupt:
                        self.outf.write("DFS-R sync stopped.\n")
                        return
                    except Exception as e:
                        if interval == 0:
                            raise CommandError(
                                "DFS-R synchronization with %s failed: %s" %
                                (target["server"], e))
                        attempt = failures.get(key, 0) + 1
                        failures[key] = attempt
                        delay = min(retry_max,
                                    retry_min * (2 ** min(attempt - 1, 30)))
                        retry_at[key] = time.monotonic() + delay
                        self.outf.write(
                            "%s: sync failed (%s); retrying in %d seconds\n" %
                            (target["server"], e, delay))
                    else:
                        failures.pop(key, None)
                        retry_at.pop(key, None)
                        self.outf.write(
                            "%s: applied %d updates to %s\n" %
                            (target["server"], applied, target["local_root"]))
            self.outf.flush()
            if interval == 0:
                return
            try:
                sleep_for = max(0.1, interval - (time.monotonic() - cycle_start))
                wakeups = list(retry_at.values()) + schedule_wakeups
                if wakeups:
                    until_retry = min(wakeups) - time.monotonic()
                    if until_retry > 0:
                        sleep_for = min(sleep_for, until_retry)
                time.sleep(sleep_for)
            except KeyboardInterrupt:
                self.outf.write("DFS-R sync stopped.\n")
                return

    @staticmethod
    def _target_key(target):
        return (target["group_guid"].lower(),
                target["connection_guid"].lower(),
                target["content_set_guid"].lower(),
                target["local_root"])


class cmd_domain_dfsr(SuperCommand):
    """Experimental DFS Replication commands."""

    subcommands = {
        "sync": cmd_domain_dfsr_sync(),
    }
