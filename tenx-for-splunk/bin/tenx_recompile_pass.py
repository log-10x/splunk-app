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

- the digest is the same (no alert, text an alert's app ships for it, setting, replay unit, app version, load
  from the start of the index or upgrade of Consume KV changed),
- no template record was written since the recorded pass started (Consume KV's stamp,
  tenx_dml_to_kv.STORED_AT, older than that start by CACHE_LAG_SECONDS and STAMP_SECONDS: the
  margin the `tx` prefilter takes for a record to become readable, and the most a write can follow
  its stamp),
- no alert's search as written has a subsearch (its text can depend on what the subsearch finds),
- and the recorded pass started less than FULL_PASS_SECONDS ago.

A pass with an alert to retry, a failed write, or a dictionary read left unfinished for want of time
(PassProbes) records nothing, so the next one runs in full. An alert the compiler rejects is left as it
is and does not keep the pass from being recorded: it is compiled again when an input above changes. A pass run by hand, and the
Compile Alert view's "Recompile all managed alerts", always run.

PassProbes: within one pass, each dictionary read (one lookup term, and the timestamp formats) runs
once, and its answer serves every alert that asks it again. Each answer is the one the read gives,
so every alert compiles to the text it would get from a read of its own; an answer that did not
finish in its time is not kept.

PassLock: one pass at a time. A pass writes an alert's metadata and then its search, so two passes that
overlap can leave the search of one with the compiled fingerprint of the other, which every later pass
reads as an edit by hand. The pass inserts the record LOCK_KEY of tenx_kv_state, which the KV store
refuses (409) while the record exists, keeps it until LOCK_SECONDS after it last moved the expiry
forward, and deletes it when it ends; a pass that finds the record of another ends at once. A record past its expiry
is deleted by the next pass, so a pass stopped from outside keeps others out for at most LOCK_SECONDS.

KeptAnswers: the answer the `tx` prefilter keeps for a word (tenx_prefilter_parser, tenx_dict_cache),
taken in place of a read where it is complete and gives what the read would: a word of letters and
digits only, the value separator `$`, a kept answer the prefilter itself would use (cache_hours:
read in full less than CACHE_FULL_SECONDS ago and after Consume KV last loaded the store again) and
listing every template (at most MAX_TEMPLATES), each as "~<hash>". The read the builder runs and
the read the prefilter kept test the same text (pattern_search, else the pattern without `$`) with
the same expression ((^|non-word)word(non-word|$)), and both name a template by
coalesce(pattern_hash, _key). A record written since the kept read started can differ from what it
read, so every record stored in the hours since (stored_hour, with the prefilter's margin) is read
too, at most RECORDS_MOST: those records' templates are taken out of the kept answer and those that
carry the word put back (answer_records). A template deleted from the store by hand stays in a kept
answer; the alert then selects the events of one more template, which the search after expansion
removes.
"""

import hashlib
import json
import logging
import os
import re
import time
import urllib.error
import urllib.parse
import uuid

import tenx_alert_persist
import tenx_kv_intf
import tenx_prefilter_parser as parser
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
# The record of the running pass (PassLock), its expiry and how often the pass moves it forward.
LOCK_KEY = 'recompile_lock'
LOCK_SECONDS = 600
RENEW_SECONDS = 60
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
# SHIPPED_NOW: the digest of the text the search's app ships now, set on a listed stanza that records one.
SHIPPED_NOW = 'shipped_now'
STANZA_FIELDS = ('name', 'owner', 'app', 'search', tenx_alert_persist.ORIGINAL_SEARCH_KEY,
	tenx_alert_persist.COMPILED_SEARCH_KEY, tenx_alert_persist.CONFIRMED_REVIEW_KEY, tenx_alert_persist.AUTO_COMPILE_KEY,
	tenx_alert_persist.SHIPPED_KEY, SHIPPED_NOW)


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


def compiled(stanzas):
	"""The stanzas the scheduled pass compiles: a source to compile (recompile_source), and not a `| tx` or `| tenxsearch` search."""
	return [s for s in stanzas if tenx_alert_persist.recompile_source(s) is not None
		and not tenx_alert_persist.is_legacy_tenxsearch(s)]


def managed(stanzas):
	"""The stanzas the scheduled pass compiles or follows (a restored search with SHIPPED_KEY), as sorted rows of STANZA_FIELDS."""
	rows = [s for s in stanzas if s.get(tenx_alert_persist.SHIPPED_KEY) or tenx_alert_persist.recompile_source(s) is not None]
	return sorted([str(s.get(k, '') or '') for k in STANZA_FIELDS] for s in rows
		if s.get(tenx_alert_persist.SHIPPED_KEY) or not tenx_alert_persist.is_legacy_tenxsearch(s))


def sources(stanzas):
	"""The searches as written that the scheduled pass compiles."""
	return [tenx_alert_persist.recompile_source(s) for s in compiled(stanzas)]


class LastPass:
	"""The record of the last pass that completed, and whether anything it read changed since (see above)."""

	def __init__(self, server_connection, tenx_config, started=None, version=None, record_key=RECORD_KEY, listed=None):
		"""record_key: the tenx_kv_state record; listed: stanzas -> (rows, searches as written) of the stanzas the pass compiles."""
		self.server_connection = server_connection
		self.record_key = record_key
		self.listed = listed or (lambda stanzas: (managed(stanzas), sources(stanzas)))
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
			# Every app's: a managed alert parses in the app it lives in.
			res = self.server_connection.get('/servicesNS/%s/-/configs/conf-%s' % (user, name), {'count': 0})
			self._confs[name] = digest(sorted([e.get('name'), dict((k, v) for k, v in (e.get('content') or {}).items()
				if not k.startswith('eai:'))] for e in res.get('entry', []) or []))
		return self._confs[name]

	def key(self, stanzas):
		"""The digest of what the pass reads besides the template store; raises when a conf cannot be read."""
		rows, texts = self.listed(stanzas)
		confs = [[name, self._conf(name)] for name, mark in PARSE_INPUTS if any(mark.search(t) for t in texts)]
		consume = [self.consume.get(k) for k in CONSUME_FIELDS]
		return digest([self.version, self.tenx_config, rows, confs, consume])

	def unchanged(self, stanzas):
		"""True when the scheduled pass has nothing to do; self.why says why it runs otherwise."""
		try:
			last = self.state.get_record(self.record_key) or {}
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
		elif any('[' in source for source in self.listed(stanzas)[1]):
			self.why = 'an alert has a subsearch'
		elif last.get('key') != key:
			self.why = ('an alert, the text its app ships, the configuration, the field replay, a macro, event type or tag, '
				'or the app changed')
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
			if not self.state.save_batch([{self.state.KV_KEY: self.record_key, 'started': int(self.started),
					'key': self.key(stanzas)}]):
				raise RuntimeError('the KV store did not take the record')
		except Exception as e:
			logger.warning("The completed pass could not be recorded ({}); the next one runs in full.".format(e))
			return False
		return True


class LockLost(Exception):
	"""PassLock's record names another pass, or could not be renewed."""


class PassLock:
	"""
	The record LOCK_KEY of tenx_kv_state while one pass runs (see above). required=False, for a user's own
	pass from the Compile Alert view: a user who cannot write the record runs unless the record of another pass is in place.
	"""

	def __init__(self, server_connection, required=True, clock=time.time):
		self.server_connection = server_connection
		self.required = required
		self.clock = clock
		self.token = uuid.uuid4().hex
		self.held = False
		self.renewed = 0.0
		self.why = ''
		self.state = tenx_kv_intf.TenxKVInterface(collection_name=STATE_COLLECTION,
			server_connection=server_connection, owner='nobody', app_name=APP_NAME)

	def _where(self, **query):
		return {'query': json.dumps(dict({'_key': LOCK_KEY}, **query))}

	def _record(self, now):
		return json.dumps({'_key': LOCK_KEY, 'token': self.token, 'until': int(now + LOCK_SECONDS)})

	def take(self):
		"""True when the pass may run: it took the record, or, when not required, could not write it and found none in place."""
		now = self.clock()
		url = self.state.build_collection_url()
		try:
			self.server_connection.delete(url, self._where(until={'$lt': int(now)}))
			self.server_connection.post(url, self._record(now))
		except urllib.error.HTTPError as e:
			if e.code == 409:
				self.why = 'another recompile pass is running'
				return False
			self.why = 'the pass lock could not be taken ({})'.format(e)
		except Exception as e:
			self.why = 'the pass lock could not be taken ({})'.format(e)
		else:
			self.held, self.renewed = True, now
			return True
		if self.required:
			return False
		try:
			record = self.state.get_record(LOCK_KEY) or {}
			if float(record.get('until') or 0) >= now:
				self.why = 'another recompile pass is running'
				return False
		except Exception:
			pass
		return True

	def renew(self):
		"""Before a write: moves the expiry forward every RENEW_SECONDS; raises LockLost when the record is not this pass's."""
		if not self.held:
			return
		now = self.clock()
		if now - self.renewed < RENEW_SECONDS:
			return
		try:
			mine = now - self.renewed < LOCK_SECONDS and (self.state.get_record(LOCK_KEY) or {}).get('token') == self.token
			if mine:
				self.server_connection.post(self.state.build_record_url(LOCK_KEY), self._record(now))
		except Exception as e:
			raise LockLost('the pass lock could not be moved forward ({})'.format(e))
		if not mine:
			self.held = False
			raise LockLost('the pass lock expired or another pass took it')
		self.renewed = now

	def release(self):
		"""Deletes the record when it is this pass's."""
		if not self.held:
			return
		self.held = False
		try:
			self.server_connection.delete(self.state.build_collection_url(), self._where(token=self.token))
		except Exception as e:
			logger.warning("The pass lock was not released ({}); it expires by itself.".format(e))


class PassProbes:
	"""
	The search manager of one pass: answers as the manager it wraps does, and counts the dictionary
	reads left unfinished for want of time or with a cut another read could avoid (unfinished).
	With share, each lookup term and the timestamp formats are read once a pass, or answered from
	`kept` (KeptAnswers), and the answer serves every alert that asks again.
	"""

	def __init__(self, manager, share=False, kept=None):
		self._manager = manager
		self.share = share
		self.kept = kept if share else None
		self.unfinished = 0
		self.answers = {}
		self.formats = None
		self.counts = {'template_reads': 0, 'answers_shared': 0, 'answers_kept': 0}

	def __getattr__(self, name):
		return getattr(self._manager, name)

	def note_unfinished(self):
		self.unfinished += 1

	def run_dml_search(self, dml_search, *args, **kwargs):
		if self.share and dml_search in self.answers:
			self.counts['answers_shared'] += 1
			hashes, truncated = self.answers[dml_search]
			return list(hashes), truncated
		if self.kept is not None:
			hashes = self.kept.answer(tenx_search_manager.term_piece(dml_search))
			if hashes is not None:
				self.counts['answers_kept'] += 1
				self.answers[dml_search] = (hashes, False)
				return list(hashes), False
		self.counts['template_reads'] += 1
		hashes, truncated = self._manager.run_dml_search(dml_search, *args, **kwargs)
		settled = not truncated or getattr(self._manager, 'last_cut', None) == tenx_search_manager.CUT_ROWS
		if hashes is None or not settled:
			self.unfinished += 1
		elif self.share:
			self.answers[dml_search] = (list(hashes), truncated)
		return hashes, truncated

	def get_timestamp_formats(self, *args, **kwargs):
		if not hasattr(self._manager, 'get_timestamp_formats'):
			return None
		if self.share and self.formats is not None:
			return list(self.formats)
		formats = self._manager.get_timestamp_formats(*args, **kwargs)
		if formats is None:
			self.unfinished += 1
		elif self.share:
			self.formats = list(formats)
		return formats


# A word KeptAnswers answers, and the clause the prefilter keeps for a template whose hash has no '*' (parser._selector).
KEPT_PIECE = re.compile(r'^[a-z0-9]+$')
KEPT_SELECTOR = re.compile(r'^"~([^"*]+)"$')


class _NotKept(Exception):
	pass


class KeptAnswers:
	"""The `tx` prefilter's kept answers, where they give what a read would (see above)."""

	def __init__(self, server_connection, tenx_config, now=None):
		self.server_connection = server_connection
		self.usable = (tenx_config.get('variable_separator') or '$') == '$'
		self.now = time.time() if now is None else now
		self._valid_from = None
		self._recent = None

	def _get(self, path, params=None):
		try:
			return self.server_connection.get(path, params)
		except urllib.error.HTTPError as e:
			if e.code == 404:
				return None
			raise

	def _start(self):
		"""The Consume KV record's time before which no kept answer is used, and the records stored since a day ago."""
		if self._recent is None:
			state = self._get('/servicesNS/nobody/%s/storage/collections/data/%s/%s' % (APP_NAME, STATE_COLLECTION, CONSUME_KEY))
			self._valid_from = parser.cache_valid_from(state)
			hours = [str(h) for h in range(parser.hour_of(self.now - parser.CACHE_FULL_SECONDS - parser.CACHE_LAG_SECONDS),
				parser.hour_of(self.now + parser.CACHE_LAG_SECONDS) + 1)]
			params = {'sort': '_key', 'fields': ','.join(parser.RECORD_FIELDS),
				'query': json.dumps({parser.STORED_HOUR: {'$in': hours}})}
			records = self._get(parser.DML_PATH, dict(params, skip=0, limit=parser.RECORDS_MOST + 1))
			if not isinstance(records, list) or len(records) > parser.RECORDS_MOST:
				raise _NotKept('more than %d records stored since a day ago' % parser.RECORDS_MOST)
			if records and self._get(parser.DML_PATH, dict(params, skip=len(records), limit=1)):
				raise _NotKept('a second read found more records')
			self._recent = records
		return self._valid_from, self._recent

	def answer(self, piece):
		"""The sorted hashes of the templates whose text carries `piece`, or None when a read must answer."""
		if not self.usable or not KEPT_PIECE.match(piece or ''):
			return None
		try:
			if self._recent is False:
				return None
			key = parser.cache_key(piece)
			entry = self._get(parser.CACHE_PATH + '/' + urllib.parse.quote(key, safe=''))
			if not isinstance(entry, dict):
				return None
			valid_from, records = self._start()
			if parser.cache_hours({key: entry}, [piece], False, self.now, valid_from) is None:
				return None
			if int(float(entry.get('n') or 0)) > parser.MAX_TEMPLATES:
				return None
			kept = self._hashes(parser._values(entry.get('hs')))
			answered = parser.answer_records(records, [piece], False)
			if kept is None or answered is None:
				return None
			found = self._hashes(answered[0][piece][1])
			written = set(self._hash(r) for r in records)
			if found is None or None in written:
				return None
			return sorted((kept - written) | found)
		except _NotKept as e:
			logger.info("No kept template answer is used in this pass: {}.".format(e))
			self._recent = False
			return None
		except Exception as e:
			logger.info("The kept template answer of {!r} is not used ({}).".format(piece, e))
			return None

	@staticmethod
	def _hashes(selectors):
		out = set()
		for selector in selectors:
			match = KEPT_SELECTOR.match(selector)
			if match is None:
				return None
			out.add(match.group(1))
		return out

	@staticmethod
	def _hash(record):
		for name in ('pattern_hash', '_key'):
			value = record.get(name) if isinstance(record, dict) else None
			if value is not None:
				return value if isinstance(value, str) and value and value.isascii() else None
		return None
