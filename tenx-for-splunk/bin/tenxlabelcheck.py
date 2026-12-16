"""
Tenx Label Check Command
========================

    | tenxlabelcheck

Checks that labelled compact events get the fields of their original text at fast and verbose mode, and that `tx`
expands them, and that the field replay covers every original sourcetype of the compact events (see
tenx_label_check.py). One row per sourcetype with labelled events; the result is kept in the
record label_check of tenx_kv_state, which Health shows. Admin only. The "Labelled Field Check" saved search runs it
daily.

Logging
-------
Logs to: $SPLUNK_HOME/var/log/splunk/tenx_label_check_command.log
"""
import json
import logging
import os
import sys
import time
import urllib.parse
import urllib.request

APP_NAME = 'tenx-for-splunk'
apphome = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(os.path.join(apphome, 'bin'))
sys.path.append(os.path.join(apphome, 'lib'))

from splunklib.searchcommands import dispatch, GeneratingCommand, Configuration

import tenx_kv_intf
import tenx_label_check as check
import tenx_tls
import tenx_util

tenx_util.setup_logger('tenx_label_check_command', logging.INFO)

STATE_COLLECTION = 'tenx_kv_state'
STATE_KEY = 'label_check'


@Configuration()
class TenxLabelCheckCommand(GeneratingCommand):

	def _run(self, search, level):
		info = self._metadata.searchinfo
		data = {'search': search, 'exec_mode': 'oneshot', 'output_mode': 'json', 'count': '0',
			'adhoc_search_level': level, 'earliest_time': self._window[0], 'latest_time': self._window[1]}
		request = urllib.request.Request(
			info.splunkd_uri + '/servicesNS/%s/%s/search/jobs?output_mode=json' % (urllib.parse.quote(info.username), APP_NAME),
			data=urllib.parse.urlencode(data).encode(), method='POST',
			headers={'Authorization': 'Splunk ' + info.session_key})
		with urllib.request.urlopen(request, context=tenx_tls.context_for(info.splunkd_uri), timeout=600) as response:
			body = response.read().decode()
		return (json.loads(body) if body.strip() else {}).get('results', [])

	def _store(self, rows, now):
		info = self._metadata.searchinfo
		connection = tenx_util.ServerConnection(server_uri=info.splunkd_uri, user=info.username,
			auth={'session_key': info.session_key})
		state = tenx_kv_intf.TenxKVInterface(collection_name=STATE_COLLECTION, server_connection=connection,
			owner='nobody', app_name=APP_NAME)
		failed = [r for r in rows if r['status'] == check.FAIL]
		record = {state.KV_KEY: STATE_KEY, 'updated': int(now), 'records': len(rows),
			'status': check.FAIL if failed else check.PASS,
			'detail': '; '.join('%s: %s' % (r['sourcetype'], ', '.join(r['problems'])) for r in failed)[:4000]}
		if not state.save_batch([record]):
			self.logger.warning("tenxlabelcheck: the result was not stored.")

	def generate(self):
		now = time.time()
		self._window = check.window(now)
		try:
			rows = check.check(self._run, check.names(check.default_transforms()))
		except Exception as e:
			self.logger.exception("tenxlabelcheck: the check failed")
			self.error_exit(e, "tenxlabelcheck: the check could not run (%s)." % e)
			return
		self._store(rows, now)
		if not rows:
			yield {'sourcetype': '', 'status': check.PASS, 'events': 0, 'problems': 'no labelled event in the window'}
		for r in rows:
			yield dict(r, problems='\n'.join(r['problems']))


dispatch(TenxLabelCheckCommand, sys.argv, sys.stdin, sys.stdout, __name__)
