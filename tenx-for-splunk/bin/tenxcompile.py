"""
Tenx Compile Command
====================

    | tenxcompile skip_unchanged=true
    | tenxcompile dry_run=true
    | tenxcompile dry_run=true app=<app> names="<wildcard>"
    | tenxcompile restore=all
    | tenxcompile restore="<saved search name>" app=<app>

Compiles the scheduled saved searches of every app, in the app each lives in. The "Compile Scheduled Searches"
saved search runs it with skip_unchanged once it is scheduled. dry_run compiles and writes nothing. restore puts
back the search as written of every search the pass compiled (all), or of the named one. app and names (a wildcard
on the saved search name) limit a run by hand to some searches; such a run records nothing for Health or for
skip_unchanged. Returns one row for each search the pass compiled or looked at, or one row saying why it did not run.
See tenx_compile_pass.py.

Logging
-------
Logs to: $SPLUNK_HOME/var/log/splunk/tenx_compile_command.log
"""

import os
import sys
import time
import logging


APP_NAME = 'tenx-for-splunk'
# The app's own folder, wherever Splunk keeps it (etc/apps, or etc/peer-apps on an indexer cluster peer).
apphome = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(os.path.join(apphome, 'bin'))
sys.path.append(os.path.join(apphome, 'lib'))

from splunklib.searchcommands import dispatch, GeneratingCommand, Configuration, Option, validators

import tenx_util
import tenx_search_manager
import tenx_search_builder
import tenx_alert_compiler
import tenx_compile_pass
import tenx_recompile_pass

tenx_util.setup_logger('tenx_compile_command', logging.INFO)


@Configuration()
class TenxCompileCommand(GeneratingCommand):
	"""Runs one Compile Scheduled Searches pass, or its restore, and returns a row for each search."""

	skip_unchanged = Option(require=False, validate=validators.Boolean(), default=False)
	dry_run = Option(require=False, validate=validators.Boolean(), default=False)
	restore = Option(require=False, default=None)
	app = Option(require=False, default=None)
	names = Option(require=False, default=None)

	def generate(self):
		started = time.time()
		server_uri = self._metadata.searchinfo.splunkd_uri
		token = self._metadata.searchinfo.session_key

		tenx_config = tenx_util.get_tenx_config(server_uri=server_uri, token=token)

		if not tenx_config.get(tenx_util.CONFIG_LOADED, True):
			self.write_error("10x: the app's configuration could not be read, so no search was compiled. "
				"See tenx_compile_command.log.")
			return

		server_connection = tenx_util.ServerConnection(
			server_uri=server_uri,
			user=self._metadata.searchinfo.username,
			auth={'session_key': token})

		pick = tenx_compile_pass.picker(self.app, self.names)
		if self.restore:
			name = None if self.restore == 'all' else self.restore
			summary, rows = tenx_compile_pass.restore(server_connection, name, self.app,
				lock=tenx_recompile_pass.PassLock(server_connection), pick=pick, shipped=tenx_compile_pass.ShippedSearches())
		else:
			search_manager = tenx_search_manager.TenxSearchManager(
				server_connection=server_connection,
				tenx_config=tenx_config,
				app=self._metadata.searchinfo.app)
			compiler = tenx_alert_compiler.TenxAlertCompiler(tenx_search_builder.TenxSearchBuilder(
				server_connection=server_connection,
				tenx_config=tenx_config,
				search_manager=search_manager))
			last = tenx_compile_pass.last_pass(server_connection, tenx_config, started) if self.skip_unchanged else None
			summary, rows = tenx_compile_pass.compile_scheduled(server_connection, compiler, last,
				lock=tenx_recompile_pass.PassLock(server_connection), dry_run=self.dry_run, now=started, pick=pick,
				shipped=tenx_compile_pass.ShippedSearches())

		counts = {}
		for r in rows:
			counts[r['action']] = counts.get(r['action'], 0) + 1
		self.logger.info("Compile Scheduled Searches - pass={} note={} {}".format(summary['pass'], summary['note'], counts))
		for r in rows:
			self.logger.info("Compile Scheduled Searches - {}".format(r))

		if not rows:
			yield {'pass': summary['pass'], 'action': '', 'reason': summary['note']}
		for r in rows:
			yield dict(r, **{'pass': summary['pass']})


dispatch(TenxCompileCommand, sys.argv, sys.stdin, sys.stdout, __name__)
