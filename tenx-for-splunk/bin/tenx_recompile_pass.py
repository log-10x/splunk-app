"""
Tenx Recompile Pass
===================

What one pass of Recompile Compiled Alerts (tenx_alert_recompile.recompile_all) reads, and when the
scheduled pass has nothing to do.

LastPass: a compiled alert's text is a function of what the pass reads: the alert's stanza, the
app's configuration with the field replay's coverage (tenx_util.get_tenx_config), the app version,
the template store, and the macros, event types and tags the search parser can read. The pass that
completes with every alert settled records when it started and a digest of the rest. The
scheduled pass (`tenxrecompile skip_unchanged=true`) then ends after listing the alerts when:

- the digest is the same (no alert, setting, replay unit, app version, load from the start of the
  index or upgrade of Consume KV changed),
- no template record was written since the recorded pass started (Consume KV's stamp,
  tenx_dml_to_kv.STORED_AT, older than that start by CACHE_LAG_SECONDS and STAMP_SECONDS: the
  margin the `tx` prefilter takes for a record to become readable, and the most a write can follow
  its stamp),
- no alert's search as written has a subsearch (its text can depend on what the subsearch finds),
- and the recorded pass started less than FULL_PASS_SECONDS ago.

A pass with an alert to retry or refused, a failed write, or a dictionary read left unfinished for
want of time (PassProbes) records nothing, so the next one runs in full. A pass run by hand, and the
Compile Alert view's "Recompile all managed alerts", always run.
"""

import hashlib
import json
import logging
import os
import re
import time
import urllib.parse

import tenx_alert_persist
import tenx_kv_intf
import tenx_search_manager

logger = logging.getLogger(__name__)

APP_NAME = 'tenx-for-splunk'
apphome = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The collection Consume KV keeps its records in (tenx_dml_to_kv.STATE_COLLECTION) and the keys read here:
# Consume KV's checkpoint (tenx_dml_to_kv.STATE_KEY), its stamp (tenx_dml_to_kv.STORED_KEY, STORED_AT) and this pass's record.
STATE_COLLECTION = 'tenx_kv_state'
CONSUME_KEY = 'consume_kv'
STORED_KEY = 'templates_stored'
STORED_AT = 'stored_at'
RECORD_KEY = 'recompile'
# tenx_dml_to_kv.STAMP_SECONDS and tenx_prefilter_parser.CACHE_LAG_SECONDS.
STAMP_SECONDS = 60
CACHE_LAG_SECONDS = 900
# The longest the scheduled pass goes without a full pass.
FULL_PASS_SECONDS = 86400
# Consume KV fields whose change means the store was loaded again: an upgrade, a load from the start of the index.
CONSUME_FIELDS = ('version_since', 'dict_reset')
# The confs the search parser can read for a search, each read only when a managed alert's search as written
# could use it.
PARSE_INPUTS = (('macros', re.compile(r'`')), ('eventtypes', re.compile(r'eventtype', re.I)),
	('tags', re.compile(r'tag', re.I)))
STANZA_FIELDS = ('name', 'owner', 'search', tenx_alert_persist.ORIGINAL_SEARCH_KEY,
	tenx_alert_persist.COMPILED_SEARCH_KEY, tenx_alert_persist.CONFIRMED_REVIEW_KEY)


def digest(value):
	"""A short stable digest of a JSON value."""
	return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()[:32]


def app_version():
	"""This app's version, from default/app.conf; empty when it cannot be read."""
	try:
		import configparser
		conf = configparser.RawConfigParser(strict=False)
		conf.read(os.path.join(apphome, 'default', 'app.conf'))
		return conf.get('launcher', 'version')
	except Exception:
		return ''


def managed(stanzas):
	"""The stanzas the pass compiles (tenx_alert_persist.recompile_source), as sorted rows of STANZA_FIELDS."""
	return sorted([str(s.get(k, '') or '') for k in STANZA_FIELDS]
		for s in stanzas if tenx_alert_persist.recompile_source(s) is not None)


def sources(stanzas):
	"""The searches as written that the pass compiles."""
	return [source for source in (tenx_alert_persist.recompile_source(s) for s in stanzas) if source is not None]


class LastPass:
	"""The record of the last pass that completed, and whether anything it read changed since (see above)."""

	def __init__(self, server_connection, tenx_config, started=None, version=None):
		self.server_connection = server_connection
		self.tenx_config = tenx_config
		self.started = time.time() if started is None else started
		self.version = app_version() if version is None else version
		self.state = tenx_kv_intf.TenxKVInterface(collection_name=STATE_COLLECTION,
			server_connection=server_connection, owner='nobody', app_name=APP_NAME)
		self.consume = {}
		self.why = ''
		self._confs = {}

	def _conf(self, name):
		"""Digest of the name and settings of every stanza of a conf the parser reads, as the pass's user sees them."""
		if name not in self._confs:
			user = urllib.parse.quote(getattr(self.server_connection, 'user', None) or 'nobody', safe='')
			res = self.server_connection.get('/servicesNS/%s/%s/configs/conf-%s' % (user, APP_NAME, name), {'count': 0})
			self._confs[name] = digest(sorted([e.get('name'), dict((k, v) for k, v in (e.get('content') or {}).items()
				if not k.startswith('eai:'))] for e in res.get('entry', []) or []))
		return self._confs[name]

	def key(self, stanzas):
		"""The digest of what the pass reads besides the template store; raises when a conf cannot be read."""
		texts = sources(stanzas)
		confs = [[name, self._conf(name)] for name, mark in PARSE_INPUTS if any(mark.search(t) for t in texts)]
		consume = [self.consume.get(k) for k in CONSUME_FIELDS]
		return digest([self.version, self.tenx_config, managed(stanzas), confs, consume])

	def unchanged(self, stanzas):
		"""True when the scheduled pass has nothing to do; self.why says why it runs otherwise."""
		try:
			last = self.state.get_record(RECORD_KEY) or {}
			self.consume = self.state.get_record(CONSUME_KEY) or {}
			stored = self.state.get_record(STORED_KEY) or {}
			key = self.key(stanzas)
		except Exception as e:
			self.why = 'what the last pass read could not be read again ({})'.format(e)
			return False
		try:
			started, stored_at = float(last['started']), float(stored.get(STORED_AT) or 0)
		except (KeyError, TypeError, ValueError):
			self.why = 'no pass is recorded'
			return False
		if not 0 <= self.started - started < FULL_PASS_SECONDS:
			self.why = 'the last full pass started more than {} s ago'.format(FULL_PASS_SECONDS)
		elif any('[' in source for source in sources(stanzas)):
			self.why = 'an alert has a subsearch'
		elif last.get('key') != key:
			self.why = 'an alert, the configuration, the field replay, a macro, event type or tag, or the app changed'
		elif stored_at >= started - CACHE_LAG_SECONDS - STAMP_SECONDS:
			self.why = 'a template was stored since the last full pass'
		else:
			self.why = 'nothing changed since the full pass of {}'.format(
				time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(started)))
			return True
		return False

	def record(self, stanzas):
		"""Records this pass as completed; a failure is logged, and the next pass runs in full."""
		try:
			if not self.state.save_batch([{self.state.KV_KEY: RECORD_KEY, 'started': int(self.started),
					'key': self.key(stanzas)}]):
				raise RuntimeError('the KV store did not take the record')
		except Exception as e:
			logger.warning("The completed pass could not be recorded ({}); the next one runs in full.".format(e))
			return False
		return True


class PassProbes:
	"""
	The search manager of one pass: answers as the manager it wraps does, and counts the dictionary
	reads left unfinished for want of time or with a cut another read could avoid (unfinished).
	"""

	def __init__(self, manager):
		self._manager = manager
		self.unfinished = 0

	def __getattr__(self, name):
		return getattr(self._manager, name)

	def note_unfinished(self):
		self.unfinished += 1

	def run_dml_search(self, dml_search, *args, **kwargs):
		hashes, truncated = self._manager.run_dml_search(dml_search, *args, **kwargs)
		if hashes is None or (truncated and getattr(self._manager, 'last_cut', None) != tenx_search_manager.CUT_ROWS):
			self.unfinished += 1
		return hashes, truncated

	def get_timestamp_formats(self, *args, **kwargs):
		if not hasattr(self._manager, 'get_timestamp_formats'):
			return None
		formats = self._manager.get_timestamp_formats(*args, **kwargs)
		if formats is None:
			self.unfinished += 1
		return formats
