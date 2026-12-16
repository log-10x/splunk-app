"""
Tenx DML to KV Store Alert Action
================================

This module implements the alert action that populates the KV store with parsed
template data. It is started by the "Consume KV" saved search every 5 minutes.

Data Flow
---------
1. 10x pipeline sends template definitions to Splunk with sourcetype `tenx_dml_raw_json`
2. "Consume KV" (`| makeresults`) starts this alert action on every run
3. The action reads the template records indexed since its checkpoint (the index time it has
   loaded through, kept in the `tenx_kv_state` collection) with its own export searches, in
   slices of index time, and moves the checkpoint after each slice (load_since)
4. For each chunk of records:
   a. Read what the KV store holds under their keys, in one batch_find
   b. Refuse a record whose text does not give its template hash (tenx_template_hash.py)
   c. Reconcile each record with the stored one (reconcile: new, same, replaced, conflict, refreshed)
   d. Write the records that change with batch_save, and each refused record and conflict to the
      tenx_dml_refused collection; before a write, the record `templates_stored` of `tenx_kv_state`
      takes the time (stamper)
   e. Store each labelled template record (templateEncoding labelled) in the same collection under its id
      when the id is the one its text gives and nothing else is stored under it; a record that fails either
      goes to tenx_dml_refused (template-id, hash-conflict) and a stored template never changes
5. When the run stored a new or replacing template, dispatch "Recompile Compiled Alerts" (recompile_alerts)

A search that returns template records, piped to `| sendalert tenx_dml_to_kv`, has exactly
those records stored instead (the results carry a templateHash column).

Input Format
------------
The saved search results contain JSON objects with:
    {
        "templateHash": "<unique_hash_identifier>",
        "template": "<template_pattern_with_$_separators>"
    }

Output Format
-------------
KV Store Entry (tenx_dml collection):
    {
        "_key": "<hash>",
        "pattern_hash": "<hash>",
        "pattern": "<original_template>",
        "pattern_parts": ["<part1>", "<part2>", ...],
        "part_0": "<first_part>",
        "pattern_terminator": "<last_part>",
        "timestamp_format": "<splunk_strftime_format>",
        "expand_unsafe": "<empty, or why the template cannot be expanded>",
        "pattern_search": "<template_with_separators_removed>",
        "stored_hour": "<hour the record was written, epoch seconds // 3600>"
    }

The action writes to the KV store only; it writes no event into an index.

Execution
---------
This script is invoked by Splunk as an alert action with the --execute flag:
    python tenx_dml_to_kv.py --execute

The script reads a JSON payload from stdin containing:
    - server_uri: Splunk REST API endpoint
    - session_key: Authentication token
    - results_file: Path to gzipped CSV of search results
    - server_host: Host name for event metadata

Configuration
-------------
Alert action parameters (alert_actions.conf):
    - source: the event search that finds template records
    - from: an index time to load from instead of the checkpoint (0: all)

Settings are loaded from tenx_config.conf via tenx_util.get_tenx_config():
    - variable_separator: Character separating variables in templates (default: $)
    - timestamp_placeholder: Placeholder for timestamp in patterns (default: __TENX_TS__)
    - collection_name: KV store collection name (default: tenx_dml)
    - verify_template_hash: store a template only when its text gives its hash (default: true)

Logging
-------
Logs are written to: $SPLUNK_HOME/var/log/splunk/tenx_dml_to_kv.log

See Also
--------
- savedsearches.conf: "Consume KV" saved search definition
- alert_actions.conf: Alert action configuration
- tenx_dml_builder.py: Template parsing logic
- collections.conf: KV store schema
"""


import os
import sys
import time
import logging
import json
import gzip
import csv
import urllib.parse


# ============================================================================
# Application Setup
# ============================================================================

# Application name - must match the app directory name in $SPLUNK_HOME/etc/apps/
APP_NAME = 'tenx-for-splunk'
# The app's own folder, wherever Splunk keeps it (etc/apps, or etc/peer-apps on an indexer cluster peer).
apphome = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(os.path.join(apphome, 'bin'))
sys.path.append(os.path.join(apphome, 'lib'))

import hashlib

import tenx_util
import tenx_kv_intf
import tenx_dml_builder
import tenx_template_hash

# Configure logging to write to $SPLUNK_HOME/var/log/splunk/tenx_dml_to_kv.log
tenx_util.setup_logger('tenx_dml_to_kv', logging.INFO)
logger = logging.getLogger(__name__)

# Validation limits to prevent resource exhaustion
MAX_TEMPLATE_SIZE = 65536  # 64KB max template size
MAX_HASH_SIZE = 256        # 256 char max hash length


# ============================================================================
# Helper Functions
# ============================================================================


def non_empty_string(s):
	"""
	Check if a string is non-empty and not just whitespace.

	Args:
		s: Value to check (may be None or any type)

	Returns:
		bool: True if s is a non-empty, non-whitespace string
	"""
	if not s or s.isspace():
		return False

	return True


def get_results_reader(settings):
	"""
	Returns a csv.DictReader for reading the results of the search, from the file in settings.get('results_file')

	Returns None and emits to log in case of failure.
	"""
	try:
		if 'results_file' not in settings:
			logger.warning("Missing results file")
			return None

		results_file = settings.get('results_file')

		if not non_empty_string(results_file):
			logger.warning("Missing actual results_file name")
			return None

		csv_results = gzip.open(results_file, mode='rt')
		return csv.DictReader(csv_results)
	except Exception as e:
		logger.error("Failed getting reader for results file {} - {}.".format(settings.get('results_file'), e), exc_info=1)
		return None


def get_result_parts(result):
	"""
	Returns the hash and content parts from each event result.

	Returns None, None if any of them are invalid or exceed size limits.
	"""
	raw_line = result.get('_raw')

	record_key = result.get('templateHash')
	pattern = result.get('template')

	if not non_empty_string(record_key):
		logger.warning("Missing dml_hash on line - {}".format(raw_line))
		return None, None

	# An empty or whitespace-only line has a template of that same text.
	if pattern is None:
		logger.warning("Missing actual pattern on line - {}".format(raw_line))
		return None, None

	# Size validation to prevent resource exhaustion
	if len(record_key) > MAX_HASH_SIZE:
		logger.warning("Hash exceeds max size ({} > {}), skipping: {}...".format(
			len(record_key), MAX_HASH_SIZE, record_key[:50]))
		return None, None

	if len(pattern) > MAX_TEMPLATE_SIZE:
		logger.warning("Template exceeds max size ({} > {}), skipping hash: {}".format(
			len(pattern), MAX_TEMPLATE_SIZE, record_key))
		return None, None

	return record_key, pattern


# Splunk reads a JSON null as the text "null". The template record of an empty line has a null
# template, which is the empty template; a template that is the text "null" stays as it is.
NULL_TEMPLATE_EVAL = 'eval template=if(template=="null" AND isnull(json_extract(_raw, "template")), "", template)'


def record_template(result):
	"""The template of a template record in search results, with a JSON null read as the empty template."""
	template = result.get('template')

	if template == 'null' and result.get('_raw'):
		try:
			if json.loads(result['_raw']).get('template', template) is None:
				return ''
		except (ValueError, AttributeError):
			pass

	return template


def record_of(result):
	"""
	The (template hash, template) of a search result: the members of the template record in its
	_raw, or its templateHash and template fields when _raw holds no such record.

	The record is read from _raw because the results file Splunk hands the action can carry wrong
	or empty fields beside a whole _raw in the later rows of a large search.
	"""
	raw = result.get('_raw') or ''
	if raw.lstrip().startswith('{'):
		try:
			record = json.loads(raw)
		except (ValueError, RecursionError):
			record = None
		if isinstance(record, dict) and isinstance(record.get('templateHash'), str):
			template = record.get('template')
			if template is None and 'template' in record:
				return record['templateHash'], ''
			if isinstance(template, str):
				return record['templateHash'], template
	return result.get('templateHash'), record_template(result)


LOOKUP_NAME = 'tenx-dml-lookup'

# Template records Consume KV did not store, one record per hash and text (collections.conf
# [tenx_dml_refused]); Health lists them. At most REFUSED_PER_RUN are written in one run.
REFUSED_COLLECTION = 'tenx_dml_refused'
REFUSED_PER_RUN = 1000
REFUSED_TEXT_CHARS = 2000
REASON_HASH_MISMATCH = 'hash-mismatch'
REASON_HASH_CONFLICT = 'hash-conflict'
# A labelled template record whose id is not the one its text gives (tenx_dml_builder.labelled_template_id), or
# that holds no labelled template.
REASON_TEMPLATE_ID = 'template-id'

# A template record reads {"templateHash":..,"templateEncoding":"labelled","template":[..],"timestampFormat":..,
# "timestampZone":..} in the labelled encoding; a record without templateEncoding is plain. The export search puts
# the marker, the labelled template as JSON text, its timestamp format and its timestamp zone in the fields below.
ENCODING_FIELD = 'tenx_encoding'
LABELLED_FIELD = 'tenx_labelled'
LABELLED_FORMAT_FIELD = 'tenx_label_ts'
LABELLED_ZONE_FIELD = 'tenx_label_tz'
LABELLED_FIELDS_EVAL = ('eval {0}=json_extract(_raw, "templateEncoding"), {1}=if({0}=="{2}", json_extract(_raw, "template"), null()), '
	'{3}=if({0}=="{2}", json_extract(_raw, "timestampFormat"), null()), '
	'{4}=if({0}=="{2}", json_extract(_raw, "timestampZone"), null())').format(
	ENCODING_FIELD, LABELLED_FIELD, tenx_dml_builder.ENCODING_LABELLED, LABELLED_FORMAT_FIELD, LABELLED_ZONE_FIELD)


def config_flag(value):
	"""A boolean setting of tenx_config.conf, as Splunk writes booleans."""
	return str(value).strip().lower() in ('1', 'true', 't', 'yes', 'y', 'on')


def refused_record(record_key, pattern, reason, meta=None):
	"""The tenx_dml_refused record of a template record that was not stored, keyed on its hash and text."""
	meta = meta or {}
	key = hashlib.sha256((record_key.strip() + '\n' + pattern).encode('utf-8', 'surrogatepass')).hexdigest()
	record = {
		'_key': key,
		'pattern_hash': record_key,
		'template_key': record_key.strip(),
		'reason': reason,
		'text_length': len(pattern),
		'pattern': pattern[:REFUSED_TEXT_CHARS],
	}
	for field in ('indexed', 'host', 'source'):
		if meta.get(field) not in (None, ''):
			record[field] = meta[field]
	return record


def labelled_of(result):
	"""
	(id, template, timestamp format, timestamp zone) of a labelled template record in search results, from its _raw
	or from the fields of the export search; None when the record is plain. The template is None when its text is
	not JSON, the format and the zone None when the record has none. A zone that is not text is returned as it is,
	and the record is refused.
	"""
	raw = result.get('_raw') or ''
	if raw.lstrip().startswith('{'):
		try:
			record = json.loads(raw)
		except (ValueError, RecursionError):
			record = None
		if isinstance(record, dict) and 'templateHash' in record:
			if record.get('templateEncoding') != tenx_dml_builder.ENCODING_LABELLED:
				return None
			fmt = record.get('timestampFormat')
			zone = record.get('timestampZone')
			return (str(record.get('templateHash')), record.get('template'), (fmt or None) if isinstance(fmt, str) else None,
				None if zone in (None, '') else zone)
	if result.get(ENCODING_FIELD) != tenx_dml_builder.ENCODING_LABELLED:
		return None
	try:
		template = json.loads(result.get(LABELLED_FIELD) or '')
	except (ValueError, RecursionError):
		template = None
	return (str(result.get('templateHash') or ''), template, result.get(LABELLED_FORMAT_FIELD) or None,
		result.get(LABELLED_ZONE_FIELD) or None)


def labelled_values(record, field):
	"""A field of a labelled tenx_dml record as a list, None when the record has none."""
	value = record.get(field)
	return None if value in (None, '', []) else value if isinstance(value, list) else [value]


def same_labelled(held, record):
	"""Whether a stored tenx_dml record is the labelled template, timestamp format and timestamp zone of record."""
	if not tenx_dml_builder.is_labelled(held):
		return False
	return all(labelled_values(held, field) == labelled_values(record, field) for field in (
		tenx_dml_builder.LABEL_PARTS, tenx_dml_builder.LABEL_TIMESTAMP_FORMAT, tenx_dml_builder.LABEL_TIMESTAMP_ZONE))


def record_meta(result):
	"""Index time, host and source of a record in search results."""
	meta = {'host': result.get('host'), 'source': result.get('source')}
	try:
		meta['indexed'] = int(float(result.get('_indextime')))
	except (TypeError, ValueError):
		pass
	return meta

RECONCILE_CREATED = "created"
RECONCILE_SAME = "same"
RECONCILE_REPLACED = "replaced"
RECONCILE_CONFLICT = "conflict"
RECONCILE_REFRESHED = "refreshed"

# Where Consume KV has loaded template records up to: one record in its own collection
# (collections.conf [tenx_kv_state]), which is not replicated to the indexers.
STATE_COLLECTION = 'tenx_kv_state'
STATE_KEY = 'consume_kv'
STATE_LOADED_THROUGH = 'loaded_through'
STATE_UPDATED = 'updated'
STATE_STATUS = 'status'
STATE_DETAIL = 'detail'
STATE_RECORDS = 'records'
# The app version that keeps the checkpoint, and the index time up to which the records read are
# compared with what this version builds from them (see reconcile).
STATE_VERSION = 'version'
STATE_REFRESH_UNTIL = 'refresh_until'
# When this host's clock last saw loaded_through move, and whether the records just before it have
# been read again since OVERLAP_SECONDS had passed (then a run starts at loaded_through itself).
STATE_ADVANCED_AT = 'advanced_at'
STATE_RECHECKED = 'rechecked'
# When the last run started and when the last run ended, this host's clock: a run that started
# and never ended was stopped from outside (the alert action's maxtime, a restart).
STATE_RUN_STARTED = 'run_started'
STATE_RUN_ENDED = 'run_ended'
# The last run stopped from outside, as the next run found it; kept for Health.
STATE_LAST_CUT = 'last_cut'
# When the first run of this version started (an install or an upgrade): for some minutes after it the
# `tx` prefilter checks that the template lookup runs on the indexers (tenx_prefilter.py).
STATE_VERSION_SINCE = 'version_since'
# When the last load from a given index time (the `from` parameter: the step after the store was emptied or
# restored) started: the `tx` prefilter uses no template answer it kept from before then
# (tenx_prefilter_parser.cache_valid_from).
STATE_DICT_RESET = 'dict_reset'
# When a run last wrote a template record, in a record of its own (tenx_recompile_pass.LastPass reads it):
# stamped before the first write of a run and again before any write STAMP_SECONDS or more after the
# last stamp, so every record written is saved less than STAMP_SECONDS after a stamp.
STORED_KEY = 'templates_stored'
STORED_AT = 'stored_at'
STAMP_SECONDS = 60
STATUS_CURRENT = 'current'
STATUS_LOADING = 'loading'
STATUS_FAILED = 'failed'

# The event search that finds template records, when the alert action is given none.
DEFAULT_SOURCE = 'index=tenx_dml sourcetype=tenx_dml_raw_json'
# A record is read again for this long after the index time loaded through: a record an indexer
# writes with a clock behind another indexer's, or one that becomes searchable late, is still read.
# Reading a stored template again writes nothing.
OVERLAP_SECONDS = 300
# Records indexed in the last seconds are left to the next run.
LAG_SECONDS = 30
# Template records read and stored between two checkpoint writes.
SLICE_RECORDS = 25000
# A run starts no new slice after this long, so with its last slice it ends well inside the alert
# action's maxtime (alert_actions.conf, 10m); the next run resumes from the checkpoint.
RUN_BUDGET_SECONDS = 240
# Records handed to the KV store together (one batch_find, then batch_save calls).
CHUNK_RECORDS = 2000


def reconcile(dml_builder, existing, record_key, pattern, refresh=True, verify=False):
	"""
	Decides what an incoming template means for the record stored under its key, and returns
	(outcome, record): one of the RECONCILE_* outcomes, and the whole record to write, or None
	when nothing is written. verify: the caller stores only texts that give their hash, and a
	stored text is checked the same way.

	No stored record: the template is stored.

	The key is the template hash, trimmed. The same text under the key is a template sent again,
	which is normal: every Receiver sends each template once per start. It is rebuilt, and the
	record is rewritten when a field derived from the text differs, as it does after an upgrade
	that changes how a field is derived (a timestamp format, say).
	With verify, a stored text that does not give its hash is marked hash-mismatch there, and the
	inflate macro leaves its events compact. With refresh False (a record this version of the
	app has already compared) the same text changes nothing.

	A different text, or a labelled template, under the key leaves the stored record as it is (RECONCILE_CONFLICT, None),
	and the caller lists the incoming record as a hash conflict. One case replaces the stored
	record: with verify, a stored text that does not give its hash (a template cut on its way in,
	or a record stored without the check) is replaced by the incoming text, which does. A text
	that is a strict prefix of the stored one is a cut copy of it and changes nothing.
	"""
	if not isinstance(existing, dict):
		return RECONCILE_CREATED, dml_builder.build_kv_record_data(record_key, pattern)

	if tenx_dml_builder.is_labelled(existing):
		logger.warning("Template hash conflict on key {!r}: a labelled template is stored there; the plain template under hash {!r} was not stored.".format(
			record_key.strip(), record_key))
		return RECONCILE_CONFLICT, None

	stored_hash = existing.get(tenx_dml_builder.RECORD_PATTERN_HASH) or record_key
	stored_pattern = existing.get(tenx_dml_builder.RECORD_PATTERN)

	if stored_pattern is None or stored_pattern == pattern:
		if not refresh:
			return RECONCILE_SAME, None

		rebuilt = dml_builder.build_kv_record_data(stored_hash, pattern)

		if verify and not tenx_template_hash.matches(stored_hash, pattern):
			rebuilt[tenx_dml_builder.RECORD_EXPAND_UNSAFE] = tenx_dml_builder.UNSAFE_HASH_MISMATCH

		stale = [k for k, v in rebuilt.items() if existing.get(k) != v]

		if not stale:
			return RECONCILE_SAME, None

		logger.info("Refreshed the stored record for {}: {}.".format(record_key, ", ".join(sorted(stale))))
		return RECONCILE_REFRESHED, rebuilt

	if verify and not tenx_template_hash.matches(stored_hash, stored_pattern):
		whole = dml_builder.build_kv_record_data(record_key, pattern)
		logger.info("Replaced the template stored for {} ({} characters), whose text does not give its hash, with the one that does ({} characters).".format(
			record_key, len(stored_pattern), len(pattern)))
		return RECONCILE_REPLACED, whole

	if stored_pattern.startswith(pattern):
		return RECONCILE_SAME, None

	logger.warning("Template hash conflict on key {!r}: the stored text ({} characters) stays; a different text ({} characters) under hash {!r} was not stored.".format(
		record_key.strip(), len(stored_pattern), len(pattern), record_key))
	return RECONCILE_CONFLICT, None


class TemplateStore:
	"""
	Stores template records in the KV store in chunks: one batch_find reads what is stored under
	the chunk's keys, each record is reconciled in arrival order against what is stored (or what
	an earlier record of the chunk made of it), and the records that change are written with
	batch_save. A template stored already is read and not written, so loading a record twice
	changes nothing.
	"""
	def __init__(self, kv_intf, dml_builder, verify=True, refused_intf=None, before_write=None):
		self.kv_intf = kv_intf
		self.labelled_written = 0
		# Labelled template records refused for their id (REASON_TEMPLATE_ID).
		self.id_refused = 0
		# Called before each batch_save of template records (stamper).
		self.before_write = before_write
		self.dml_builder = dml_builder
		self.limits = kv_intf.batch_limits()
		self.counts = dict.fromkeys((RECONCILE_CREATED, RECONCILE_SAME, RECONCILE_REPLACED,
			RECONCILE_CONFLICT, RECONCILE_REFRESHED), 0)
		self.invalid = 0
		self.written = 0
		# verify: a template is stored only when its text gives its hash (tenx_template_hash.matches).
		self.verify = verify
		self.refused_intf = refused_intf
		self.refused = 0
		self.refused_written = 0
		# Seconds spent reading the store, building records and writing them.
		self.seconds = dict.fromkeys(('find', 'build', 'save'), 0.0)

	def store(self, records, refresh=True):
		"""
		records: (template hash, template) pairs, or (template hash, template, record_meta) triples,
		in arrival order. refresh: compare a stored record with the same text against what this
		version builds from it (see reconcile). Raises when the KV store cannot be read or written,
		so a caller does not move its checkpoint past them.
		"""
		for start in range(0, len(records), CHUNK_RECORDS):
			self._store_chunk(records[start:start + CHUNK_RECORDS], refresh)

	def _store_chunk(self, records, refresh=True):
		valid = []
		for record in records:
			record_key, pattern = get_result_parts({'templateHash': record[0], 'template': record[1]})
			if record_key is None:
				self.invalid += 1
				continue
			valid.append((record_key, pattern, record[2] if len(record) > 2 else None))

		if not valid:
			return

		began = time.time()
		current = self.kv_intf.find_many([self.kv_intf.kv_key(k) for k, _, _ in valid])
		self.seconds['find'] += time.time() - began
		began = time.time()
		writes = {}
		refused = {}
		# Taken before the records are built and saved, so every record of the chunk becomes readable
		# after the start of its hour, which the prefilter's partial reads rely on.
		hour = str(int(began) // 3600)

		for record_key, pattern, meta in valid:
			key = self.kv_intf.kv_key(record_key)
			existing = current.get(key)
			# A template sent again with the text stored under its key is not hashed again.
			stored_same = isinstance(existing, dict) and existing.get(tenx_dml_builder.RECORD_PATTERN) == pattern
			if self.verify and not stored_same and not tenx_template_hash.matches(record_key, pattern):
				self.refused += 1
				entry = refused_record(record_key, pattern, REASON_HASH_MISMATCH, meta)
				refused[entry['_key']] = entry
				continue
			outcome, record = reconcile(self.dml_builder, existing, record_key, pattern, refresh, self.verify)
			self.counts[outcome] += 1
			if outcome == RECONCILE_CONFLICT:
				entry = refused_record(record_key, pattern, REASON_HASH_CONFLICT, meta)
				refused[entry['_key']] = entry

			if record is not None:
				record = dict(record)
				record[self.kv_intf.KV_KEY] = key
				record[tenx_dml_builder.RECORD_STORED_HOUR] = hour
				current[key] = record
				writes[key] = record

		self.seconds['build'] += time.time() - began
		if writes and self.before_write is not None:
			self.before_write()
		began = time.time()
		if writes and not self.kv_intf.save_many(list(writes.values()), self.limits):
			raise RuntimeError("the KV store did not take {} template records".format(len(writes)))
		self.seconds['save'] += time.time() - began

		self.written += len(writes)
		self.note_refused(list(refused.values()))

	def store_labelled(self, records):
		"""
		records: (id, template, timestamp format, timestamp zone, record_meta) of labelled template records, in
		arrival order. Writes the ones not stored yet under their id. A record whose id is not the one its text gives,
		or whose zone is not text or comes without a format, is refused (template-id); one whose id is stored, or came
		earlier in records, with anything else is refused (hash-conflict) and the first one stays. A stored zoned
		template is written again when this host reads offsets for its zone that differ from the stored ones. Raises
		when the KV store cannot be read or written.
		"""
		for start in range(0, len(records), CHUNK_RECORDS):
			self._store_labelled(records[start:start + CHUNK_RECORDS])

	def _store_labelled(self, records):
		if not records:
			return
		hour = str(int(time.time()) // 3600)
		refused = {}
		built = []
		for template_id, template, fmt, zone, meta in records:
			fields = {'templateHash': template_id, 'templateEncoding': tenx_dml_builder.ENCODING_LABELLED,
				'template': template, 'timestampFormat': fmt}
			if zone is not None:
				fields['timestampZone'] = zone
			text = json.dumps(fields, ensure_ascii=False)
			if (not tenx_dml_builder.labelled_template_valid(template)
					or (zone is not None and (not isinstance(zone, str) or fmt is None))
					or tenx_dml_builder.labelled_template_id(template, fmt, zone) != template_id):
				self.refused += 1
				self.id_refused += 1
				entry = refused_record(template_id, text, REASON_TEMPLATE_ID, meta)
				refused[entry['_key']] = entry
				continue
			built.append((tenx_dml_builder.labelled_record(template_id, template, fmt, zone), text, meta))
		stored = self.kv_intf.find_many(sorted(set(r['_key'] for r, _, _ in built))) if built else {}
		new = {}
		for record, text, meta in built:
			key = record['_key']
			held = new.get(key) or stored.get(key)
			if held is None:
				new[key] = dict(record, **{tenx_dml_builder.RECORD_STORED_HOUR: hour})
				self.counts[RECONCILE_CREATED] += 1
			elif same_labelled(held, record):
				offsets = labelled_values(record, tenx_dml_builder.LABEL_TIMESTAMP_OFFSETS)
				if offsets is not None and offsets != labelled_values(held, tenx_dml_builder.LABEL_TIMESTAMP_OFFSETS):
					new[key] = dict(record, **{tenx_dml_builder.RECORD_STORED_HOUR: hour})
					self.counts[RECONCILE_REFRESHED] += 1
				else:
					self.counts[RECONCILE_SAME] += 1
			else:
				self.counts[RECONCILE_CONFLICT] += 1
				entry = refused_record(key, text, REASON_HASH_CONFLICT, meta)
				refused[entry['_key']] = entry
		if new and self.before_write is not None:
			self.before_write()
		if new and not self.kv_intf.save_many(list(new.values()), self.limits):
			raise RuntimeError("the KV store did not take {} labelled templates".format(len(new)))
		self.labelled_written += len(new)
		self.written += len(new)
		self.note_refused(list(refused.values()))

	def note_refused(self, entries):
		"""Logs and writes refused records and conflicts to tenx_dml_refused, at most REFUSED_PER_RUN a run."""
		room = REFUSED_PER_RUN - self.refused_written
		if not entries or room <= 0:
			return
		entries = entries[:room]
		for entry in entries:
			logger.warning("Template record not stored ({}): hash {!r}, {} characters of text, indexed {}, host {}, source {}.".format(
				entry['reason'], entry['pattern_hash'], entry['text_length'], entry.get('indexed'), entry.get('host'), entry.get('source')))
		if self.refused_intf is None:
			self.refused_written += len(entries)
			return
		try:
			if self.refused_intf.save_many(entries, self.limits):
				self.refused_written += len(entries)
			else:
				logger.warning("The tenx_dml_refused collection did not take {} records.".format(len(entries)))
		except Exception:
			logger.warning("The tenx_dml_refused collection could not be written.", exc_info=1)

	def summary(self):
		return "added={}, refreshed={}, replaced={}, conflicts={}, unchanged={}, invalid={}, refused={}, labelled={}; seconds find={:.1f} build={:.1f} save={:.1f}".format(
			self.counts[RECONCILE_CREATED], self.counts[RECONCILE_REFRESHED], self.counts[RECONCILE_REPLACED],
			self.counts[RECONCILE_CONFLICT], self.counts[RECONCILE_SAME], self.invalid, self.refused, self.labelled_written,
			self.seconds['find'], self.seconds['build'], self.seconds['save'])

	def changed(self):
		return self.counts[RECONCILE_CREATED] + self.counts[RECONCILE_REFRESHED] + self.counts[RECONCILE_REPLACED]


def export_results(server_connection, search):
	"""
	Runs search to completion through search/jobs/export, over all event time, and yields its
	results as they stream. The export endpoint returns every result: it is not held to the
	50,000 rows of a oneshot search nor to an alert action's maxresults. Raises on an error
	message from the search.
	"""
	url = '/servicesNS/nobody/{}/search/jobs/export'.format(APP_NAME)
	data = {'search': search, 'earliest_time': '0', 'latest_time': '+10y', 'preview': 'false'}
	response = server_connection.post(url, data, read_result=False)

	for line in response:
		line = line.strip()
		if not line:
			continue
		message = json.loads(line)
		if 'result' in message:
			yield message['result']
		for note in message.get('messages') or []:
			if note.get('type') in ('ERROR', 'FATAL'):
				raise RuntimeError("search failed: {}".format(note.get('text')))


def index_time_counts(server_connection, source, start, end, step):
	"""
	The number of template records indexed in each step (60: minute, 1: second) of [start, end),
	as sorted (step start, count) pairs.
	"""
	search = ('search {} _index_earliest={} _index_latest={}'
		' | eval tenx_kv_step=_indextime-(_indextime%{}) | stats count by tenx_kv_step').format(source, int(start), int(end), int(step))
	counts = [(int(float(r['tenx_kv_step'])), int(float(r['count'])))
		for r in export_results(server_connection, search) if r.get('tenx_kv_step') not in (None, '')]
	return sorted(counts)


def index_time_plan(server_connection, source, start, end, slice_records=None):
	"""
	The record counts of [start, end) by minute, and by second inside a minute that holds more
	than slice_records, so plan_slices can cut there.
	"""
	slice_records = SLICE_RECORDS if slice_records is None else slice_records
	plan = []
	for minute, count in index_time_counts(server_connection, source, start, end, 60):
		if count > slice_records:
			plan.extend(index_time_counts(server_connection, source, max(start, minute), min(end, minute + 60), 1))
		else:
			plan.append((minute, count))
	return plan


def plan_slices(minutes, start, end, slice_records=None):
	"""
	Splits [start, end) of index time into consecutive [a, b) slices at the step boundaries of
	`minutes` (index_time_plan), each with about slice_records records or one step. Returns
	[(a, b, records)].
	"""
	slice_records = SLICE_RECORDS if slice_records is None else slice_records
	slices, a, n = [], start, 0
	for minute, count in minutes:
		if n and n + count > slice_records and minute > a:
			slices.append((a, minute, n))
			a, n = minute, 0
		n += count
	slices.append((a, end, n))
	return slices


def read_state(state_intf):
	"""The checkpoint record, {} when there is none; raises when it cannot be read."""
	state = state_intf.get_record(STATE_KEY)
	return state if isinstance(state, dict) else {}


def app_version():
	"""This app's version, from default/app.conf; empty when it cannot be read."""
	try:
		import configparser
		conf = configparser.RawConfigParser(strict=False)
		conf.read(os.path.join(apphome, 'default', 'app.conf'))
		return conf.get('launcher', 'version')
	except Exception:
		return ''


def write_state(state_intf, previous, reset=False, **fields):
	"""Writes the checkpoint record; loaded_through never moves back unless reset."""
	state = {k: v for k, v in previous.items() if not k.startswith('_')}
	state.update(fields)
	if not reset and previous.get(STATE_LOADED_THROUGH) is not None and state.get(STATE_LOADED_THROUGH) is not None:
		state[STATE_LOADED_THROUGH] = max(float(previous[STATE_LOADED_THROUGH]), float(state[STATE_LOADED_THROUGH]))
	state[STATE_UPDATED] = int(time.time())
	state[state_intf.KV_KEY] = STATE_KEY
	if not state_intf.save_batch([state]):
		raise RuntimeError("the checkpoint could not be written")
	previous.clear()
	previous.update(state)
	return state


def stamper(state_intf, clock=time.time):
	"""The TemplateStore before_write that keeps STORED_AT (see there); raises when it cannot be written."""
	last = []

	def stamp():
		t = clock()
		if not last or t - last[0] >= STAMP_SECONDS:
			if not state_intf.save_batch([{state_intf.KV_KEY: STORED_KEY, STORED_AT: int(t)}]):
				raise RuntimeError("the time templates were stored could not be written")
			last[:] = [t]
	return stamp


def load_since(server_connection, store, state_intf, source, start_from=None, now=None, budget=None):
	"""
	Loads every template record indexed since the checkpoint (or since start_from, an index time)
	into the KV store, slice by slice in index-time order, and moves the checkpoint after each
	slice, so a run that stops is resumed by the next one. Returns the number of records read.
	"""
	now = int(now if now is not None else time.time())
	budget = RUN_BUDGET_SECONDS if budget is None else budget
	began = time.time()
	state = read_state(state_intf)
	end = now - LAG_SECONDS
	refresh_until = float(state.get(STATE_REFRESH_UNTIL) or 0)

	if start_from is not None:
		start = max(0, int(float(start_from)))
		refresh_until = max(refresh_until, end)
	elif state.get(STATE_LOADED_THROUGH) is not None and state.get(STATE_VERSION) == app_version():
		# The records indexed just before the checkpoint are read again, until one run that
		# starts OVERLAP_SECONDS after the checkpoint last moved has read them; then nothing is
		# read twice while no new record arrives.
		through = int(float(state[STATE_LOADED_THROUGH]))
		start = through if str(state.get(STATE_RECHECKED)) in ('1', '1.0', 'True', 'true') else max(0, through - OVERLAP_SECONDS)
	else:
		# First run of this version (a new install, or an upgrade): every template record in the
		# index, so a template an earlier version skipped is stored, and every stored record takes
		# what this version derives from its text.
		start = 0
		refresh_until = end
		write_state(state_intf, state, **{STATE_VERSION: app_version(), STATE_REFRESH_UNTIL: end, STATE_LOADED_THROUGH: 0,
			STATE_STATUS: STATUS_LOADING, STATE_DETAIL: 'reading every template record for version {}'.format(app_version()),
			STATE_VERSION_SINCE: now}, reset=True)

	started, ended = float(state.get(STATE_RUN_STARTED) or 0), float(state.get(STATE_RUN_ENDED) or 0)
	marker = {STATE_RUN_STARTED: now}
	if start_from is not None:
		marker[STATE_DICT_RESET] = now
	if started > ended:
		cut = ("the run that started at {} did not finish (stopped by the alert action's maxtime or a restart); "
			"this run continues from the checkpoint").format(time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(started)))
		logger.warning(cut[0].upper() + cut[1:] + ".")
		marker.update({STATE_STATUS: STATUS_LOADING, STATE_DETAIL: cut, STATE_LAST_CUT: cut})
	write_state(state_intf, state, **marker)

	if end <= start:
		write_state(state_intf, state, **{STATE_RUN_ENDED: int(time.time()), STATE_STATUS: STATUS_CURRENT, STATE_DETAIL: ''})
		return 0

	slices = plan_slices(index_time_plan(server_connection, source, start, end), start, end, SLICE_RECORDS)
	read = 0

	for index, (a, b, planned) in enumerate(slices):
		if index and time.time() - began > budget:
			stopped = "stopped after {} s with records indexed from {} left; the next run continues".format(int(time.time() - began), a)
			write_state(state_intf, state, **{STATE_STATUS: STATUS_LOADING, STATE_DETAIL: stopped, STATE_RUN_ENDED: int(time.time())})
			logger.warning("Consume KV " + stopped + ".")
			return read

		last = None
		count = 0
		slice_began = time.time()
		if planned:
			search = ('search {} _index_earliest={} _index_latest={} | {} | {} '
				'| fields templateHash, template, {}, {}, {}, {}, _indextime, host, source | fields - _raw').format(
				source, int(a), int(b), NULL_TEMPLATE_EVAL, LABELLED_FIELDS_EVAL,
				ENCODING_FIELD, LABELLED_FIELD, LABELLED_FORMAT_FIELD, LABELLED_ZONE_FIELD)
			chunk = []
			labelled = []
			refresh = a < refresh_until
			for result in export_results(server_connection, search):
				found = labelled_of(result)
				if found is None:
					chunk.append((result.get('templateHash'), result.get('template'), record_meta(result)))
				else:
					labelled.append(found + (record_meta(result),))
				try:
					seen = int(float(result.get('_indextime')))
					last = seen if last is None else max(last, seen)
				except (TypeError, ValueError):
					pass
				if len(chunk) >= CHUNK_RECORDS:
					store.store(chunk, refresh)
					count += len(chunk)
					chunk = []
				if len(labelled) >= CHUNK_RECORDS:
					store.store_labelled(labelled)
					count += len(labelled)
					labelled = []
			store.store(chunk, refresh)
			store.store_labelled(labelled)
			count += len(chunk) + len(labelled)
		read += count
		if planned:
			logger.info("Index time {} to {}: {} records read and stored in {:.1f} s ({}).".format(int(a), int(b), count, time.time() - slice_began, store.summary()))

		# The last slice ends at the newest record seen, not at this host's clock, so a record
		# an indexer stamps with a clock behind this one's is still read by the next run.
		through = b if index < len(slices) - 1 else (min(b, last + 1) if last is not None else None)
		fields = {STATE_STATUS: STATUS_LOADING, STATE_RECORDS: read}
		if through is not None:
			fields[STATE_LOADED_THROUGH] = through
		elif state.get(STATE_LOADED_THROUGH) is None:
			fields[STATE_LOADED_THROUGH] = start
		if index == len(slices) - 1 or (through is not None and through >= refresh_until):
			# The pass that compares stored records with this version's has gone past them.
			fields[STATE_REFRESH_UNTIL] = 0
		previous_through = float(state.get(STATE_LOADED_THROUGH) or 0)
		if through is not None and through > previous_through:
			fields[STATE_ADVANCED_AT], fields[STATE_RECHECKED] = now, 0
		elif index == len(slices) - 1 and now - float(state.get(STATE_ADVANCED_AT) or 0) >= OVERLAP_SECONDS + LAG_SECONDS:
			fields[STATE_RECHECKED] = 1
		write_state(state_intf, state, **fields)

	write_state(state_intf, state, **{STATE_RUN_ENDED: int(time.time()), STATE_STATUS: STATUS_CURRENT, STATE_DETAIL: ''})

	return read


# The saved search that recompiles the compiled alerts (savedsearches.conf).
RECOMPILE_SEARCH = 'Recompile Compiled Alerts'


def recompile_alerts(server_connection, store):
	"""
	Dispatches RECOMPILE_SEARCH when this run stored a new template or a text that replaces a stored
	one, so compiled alerts select its events from their next run on: an alert's word can be in a
	labelled template's literals, which select its events by id. Returns whether it dispatched.
	"""
	stored = store.counts[RECONCILE_CREATED] + store.counts[RECONCILE_REPLACED]
	if not stored:
		return False
	try:
		server_connection.post('/servicesNS/nobody/%s/saved/searches/%s/dispatch' % (
			APP_NAME, urllib.parse.quote(RECOMPILE_SEARCH, safe='')), {})
	except Exception as e:
		logger.warning("{} new templates stored, but '{}' could not be dispatched ({}); compiled alerts take "
			"them at its next scheduled run.".format(stored, RECOMPILE_SEARCH, e))
		return False
	logger.info("{} new templates stored; dispatched '{}'.".format(stored, RECOMPILE_SEARCH))
	return True


def update_kv_store(settings):
	"""
	Stores template records in the KV store.

	Two ways in:

	- Records in the results: a search that returns template records, piped to
	  `| sendalert tenx_dml_to_kv`, has exactly those records stored.
	- Anything else (the scheduled Consume KV search is `| makeresults`): every template record
	  indexed since the checkpoint is read by this action itself and stored, and the checkpoint
	  moves past them (load_since). The parameter `from` (an index time; 0 for all) loads from
	  there instead: `| makeresults | sendalert tenx_dml_to_kv param.from=0`.

	A run that stores a new template dispatches the recompile of compiled alerts (recompile_alerts).

	Returns the number of records read, or -1 in case of unexpected errors.
	"""
	state_intf = None
	state = {}
	try:
		server_uri = settings.get('server_uri')
		token = settings.get('session_key')
		configuration = settings.get('configuration') or {}

		tenx_config = tenx_util.get_tenx_config(server_uri=server_uri, token=token)

		logger.info("Loaded config - {}".format(json.dumps(tenx_config)))

		# On the defaults the templates would be written to the wrong index and collection.
		#
		if not tenx_config.get(tenx_util.CONFIG_LOADED, True):
			logger.error("The app's configuration could not be read; no templates were stored.")
			return -1

		variable_separator = tenx_config['variable_separator']
		timestamp_placeholder = tenx_config['timestamp_placeholder']

		server_connection = tenx_util.ServerConnection(
			server_uri=server_uri,
			user=settings.get('owner') or 'nobody',
			auth={'session_key': token})

		kv_intf = tenx_kv_intf.TenxKVInterface(
			collection_name=tenx_config['collection_name'],
			server_connection=server_connection,
			app_name=APP_NAME,
			owner='nobody')

		dml_builder = tenx_dml_builder.TenxDMLBuilder(
			timestamp_placeholder=timestamp_placeholder,
			variable_separator=variable_separator)

		reader = get_results_reader(settings)

		if reader is None:
			# Logging already happens inside get_results_reader
			return -1

		refused_intf = tenx_kv_intf.TenxKVInterface(
			collection_name=REFUSED_COLLECTION,
			server_connection=server_connection,
			app_name=APP_NAME,
			owner='nobody')

		stored_intf = tenx_kv_intf.TenxKVInterface(
			collection_name=STATE_COLLECTION,
			server_connection=server_connection,
			app_name=APP_NAME,
			owner='nobody')

		store = TemplateStore(kv_intf, dml_builder, verify=config_flag(tenx_config.get('verify_template_hash', 'true')),
			refused_intf=refused_intf, before_write=stamper(stored_intf))

		if 'templateHash' in (reader.fieldnames or []):
			records = []
			labelled = []
			for result in reader:
				found = labelled_of(result)
				if found is None:
					records.append(record_of(result) + (record_meta(result),))
				else:
					labelled.append(found + (record_meta(result),))
				if len(records) >= CHUNK_RECORDS:
					store.store(records)
					records = []
			store.store(records)
			store.store_labelled(labelled)
			read = sum(store.counts.values()) + store.invalid + store.id_refused
		else:
			source = (configuration.get('source') or DEFAULT_SOURCE).strip()
			if source.startswith('|'):
				logger.error("The source parameter must be an event search, not {!r}; no templates were stored.".format(source))
				return -1

			state_intf = tenx_kv_intf.TenxKVInterface(
				collection_name=STATE_COLLECTION,
				server_connection=server_connection,
				app_name=APP_NAME,
				owner='nobody')

			start_from = str(configuration.get('from') or '').strip() or None
			read = load_since(server_connection, store, state_intf, source, start_from=start_from)

		logger.info("Processing summary: read={}, written={}, {}".format(read, store.written, store.summary()))
		recompile_alerts(server_connection, store)

		return read
	except Exception as e:
		logger.error("Unexpected error in tenx dml to kv handler - {}.".format(e), exc_info=1)
		if state_intf is not None:
			try:
				write_state(state_intf, read_state(state_intf), **{STATE_STATUS: STATUS_FAILED, STATE_DETAIL: str(e)[:500], STATE_RUN_ENDED: int(time.time())})
			except Exception:
				logger.warning("The checkpoint record could not be marked failed.", exc_info=1)
		return -1


if __name__ == "__main__":
	if len(sys.argv) > 1 and sys.argv[1] == "--execute":
		startTime = tenx_util.current_time_ms()
		payload = json.loads(sys.stdin.read())
		num_read = update_kv_store(payload)

		if num_read < 0:
			logger.warning("Failed updating KV store")
			sys.exit(2)

		logger.info("Read {} template records".format(num_read))
		logger.info("Total runtime - {}ms".format(tenx_util.current_time_ms() - startTime))
	else:
		logger.error("Unsupported execution mode (expected --execute flag)")
		sys.exit(1)
