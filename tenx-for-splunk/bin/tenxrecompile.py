"""
Tenx Recompile Command
======================

    | tenxrecompile
    | tenxrecompile skip_unchanged=true

Recompiles every alert compiled through the app, for every user, so each picks up templates
that appeared after it was compiled, and compiles a search Compile Scheduled Searches compiled from the new
text its app ships for it. Saved searches written with `| tx` or `| tenxsearch` are
left as they are. The "Recompile Compiled Alerts" saved search runs it on a schedule with
skip_unchanged, which ends the pass after listing the alerts when nothing it reads changed since
the last pass that completed (tenx_recompile_pass.LastPass); run by hand without it, every alert
is compiled. Each lookup term is read once a pass, or answered from the `tx` prefilter's kept
answer where that is complete (tenx_recompile_pass.PassProbes, KeptAnswers); share_answers=false
reads every term for each alert, for comparison. Returns one row summarising the pass. See
tenx_alert_recompile.py.

Logging
-------
Logs to: $SPLUNK_HOME/var/log/splunk/tenx_recompile_command.log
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
import tenx_alert_recompile
import tenx_compile_pass
import tenx_recompile_pass

tenx_util.setup_logger('tenx_recompile_command', logging.INFO)


@Configuration()
class TenxRecompileCommand(GeneratingCommand):
	"""Runs the recompile pass over every user's compiled alerts and reports what it did."""

	skip_unchanged = Option(require=False, validate=validators.Boolean(), default=False)
	share_answers = Option(require=False, validate=validators.Boolean(), default=True)

	def generate(self):
		started = time.time()
		server_uri = self._metadata.searchinfo.splunkd_uri
		token = self._metadata.searchinfo.session_key

		tenx_config = tenx_util.get_tenx_config(server_uri=server_uri, token=token)

		if not tenx_config.get(tenx_util.CONFIG_LOADED, True):
			self.write_error("10x: the app's configuration could not be read, so no alert was recompiled. "
				"See tenx_recompile_command.log.")
			return

		server_connection = tenx_util.ServerConnection(
			server_uri=server_uri,
			user=self._metadata.searchinfo.username,
			auth={'session_key': token})

		search_manager = tenx_search_manager.TenxSearchManager(
			server_connection=server_connection,
			tenx_config=tenx_config,
			app=self._metadata.searchinfo.app)

		compiler = tenx_alert_compiler.TenxAlertCompiler(tenx_search_builder.TenxSearchBuilder(
			server_connection=server_connection,
			tenx_config=tenx_config,
			search_manager=search_manager))

		last_pass = tenx_recompile_pass.LastPass(server_connection, tenx_config, started) if self.skip_unchanged else None

		kept = tenx_recompile_pass.KeptAnswers(server_connection, tenx_config, now=started) if self.share_answers else None

		summary = tenx_alert_recompile.recompile_all(
			server_connection, tenx_alert_recompile.ALL_OWNERS, compiler, migrate_legacy=False, last_pass=last_pass,
			shipped=tenx_compile_pass.ShippedSearches(),
			share=self.share_answers, kept=kept, lock=tenx_recompile_pass.PassLock(server_connection))

		self.logger.info("Recompile pass - {}".format(summary))

		row = dict((key, value) for key, value in summary.items() if key != 'updated')
		row['updated'] = ', '.join(summary['updated'])

		yield row


dispatch(TenxRecompileCommand, sys.argv, sys.stdin, sys.stdout, __name__)
