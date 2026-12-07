# domain_dfsr
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.

import samba.getopt as options
from samba.netcmd import Command, CommandError, Option, SuperCommand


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

        from samba import _dfsr
        lp = sambaopts.get_loadparm()
        creds = credopts.get_credentials(lp)
        try:
            _dfsr.run(lp, creds, state_file, interval, retry_min, retry_max,
                      self.outf)
        except KeyboardInterrupt:
            self.outf.write("DFS-R sync stopped.\n")
        except RuntimeError as e:
            raise CommandError("DFS-R synchronization failed", e)


class cmd_domain_dfsr(SuperCommand):
    """Experimental DFS Replication commands."""

    subcommands = {
        "sync": cmd_domain_dfsr_sync(),
    }
