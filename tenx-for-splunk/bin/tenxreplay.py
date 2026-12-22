"""
Tenx Replay Command
===================

    | tenxreplay              rebuild the field replay macros and the replay field lists
    | tenxreplay apply=false  report what it would write, and write nothing
    | tenxreplay by_index_time=true  the time range is when the compact events were indexed,
                                     whatever their event dates (the saved searches)
    | tenxreplay skip_unchanged=true rebuild only when something it reads, or the code that
                                     rebuilds, changed since the last rebuild run this way
                                     (the hourly saved search)
    | tenxreplay full=true  count the indexed field names over every compact event, with the
                            lexicons of every bucket, and drop those no compact event carries any longer

`tx` expands a compact event and then runs the `tenx-replay` macro, which applies the search-time
rules of the event's original sourcetype: the indexed field tenx_sourcetype, set by the sender.
This command writes that macro from the running instance's own
configuration (see tenx_replay_builder.py for the rules and their order):

1. the original sourcetypes, sources, hosts and indexes present in the compact events, over the
   search's time range (`| tstats ... where index=* `tenx-events` by tenx_sourcetype, source, host,
   index`), and over all time for a sourcetype the replay does not cover yet. With
   by_index_time the range selects the events indexed in it, over every event date (all time,
   no end), so events dated a year ago or ahead of now are found when they are indexed;
2. the props stanzas this app can see, as merged by Splunk, and the [default] stanza;
3. the lookup definitions this app can see, with their fields;
4. the indexed fields of the compact events, which the replay keeps when it clears the fields
   Splunk set on the unexpanded event (fields.conf INDEXED = true on every event, and, per original
   sourcetype, the fields tstats counts among the field names of a sample of the compact events of
   each original sourcetype in each index, the indexed field names of the indexes that hold compact
   events (walklex, over the buckets that hold events of the last 7 days) and those counted
   before). A name counted once stays in [tenx:sampled] counted: a run counts those names over the
   compact events indexed since the last recorded count, and a name new to the record over those
   indexed in the last 7 days. With full=true, or when no record was counted with the current
   `tenx-events`, walklex reads every bucket and every name is counted over every compact event;
   full=true then drops the names no compact event carries any longer.

What the written replay already covers stays covered (see tenx_replay_builder.keep_covered and
coverage), so a sourcetype that stopped sending keeps its replay for searches over its older
events, and the sources, hosts and indexes recorded for a sourcetype accumulate until it expires.
It expires (replay_expire_days after a rebuild last saw it) only when no compact event of any
date carries it any longer: one tstats over all time for those sourcetypes alone.

It writes the macro; one unit per original sourcetype (tenx-replay-u<hash>: that sourcetype's
rules alone, limited to the source:: and host:: stanzas matching what was recorded for it), which
the search rewrite strings together; one tenx_replay.conf stanza
per original sourcetype listing the fields a calculated field or a lookup produces and the
sources, hosts and indexes recorded (the search rewrite reads `indexes` to pick the units a search
needs), with `renamed = 1` once compact events are indexed under that sourcetype (the search rewrite then
expands a search that names it); the stanza [tenx:narrowing]: every field whose value some props stanza takes from
somewhere other than the event's text, which the prefilter must not narrow on (see
tenx_prefilter_parser.py), written whatever field_narrowing says so that the setting takes effect
however it is changed; and the stanza [tenx:plan]: the macro's rule table, from which the prefilter
chooses the rules a `tx` search reads (tenx_replay_plan.py). Every rule, the macro and the units are run against this Splunk before
anything is written. Nothing is written when the result is unchanged. One row per original
sourcetype is returned. The "Rebuild Field Replay" saved search runs it hourly with skip_unchanged:
one tstats of the compact events, one walklex over the buckets that hold events of the last 7
days and reads of each sender's newest event, over the seconds of those events alone, with
REST reads of the template store and the configuration, give a digest of what a rebuild reads and leaves written; when it equals the one the last rebuild recorded, nothing is rebuilt. A new day, or an app
upgrade that changes the code that rebuilds, always rebuilds. "Rebuild Field
Replay When New" runs `| tenxreplay only_new=true` every five minutes over the last ten: one
tstats and one read of tenx_replay.conf, and a rebuild over the last 7 days only when an
original sourcetype, or a sourcetype with a source, host or index, appears that the written
replay does not cover, or the last rebuild was made by other code than this version's. (The template consumer cannot do this check: a template record holds
only the hash and the template text, not the sourcetype of the events that use it.)

A compiled alert stores the search rewrite's text, which names the replay units for the indexes
it searches, and "Recompile Compiled Alerts" rewrites it every 15 minutes. So that an alert does
not wait for that run, whenever this command changes what the rewrite chooses for an index (a
stanza's indexes or unit, a stanza added or removed, the negative record [tenx:nocarrier]) it
dispatches "Recompile Compiled Alerts" once, after its writes. A failed dispatch is logged and
changes nothing else: the scheduled run still comes.

Logging
-------
Logs to: $SPLUNK_HOME/var/log/splunk/tenx_replay_command.log
"""

import hashlib
import json
import logging
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


APP_NAME = 'tenx-for-splunk'
# The app's own folder, wherever Splunk keeps it (etc/apps, or etc/peer-apps on an indexer cluster peer).
apphome = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(os.path.join(apphome, 'bin'))
sys.path.append(os.path.join(apphome, 'lib'))

from splunklib.searchcommands import dispatch, GeneratingCommand, Configuration, Option, validators

import tenx_tls
import tenx_util
import tenx_replay_builder as builder
import tenx_prefilter_parser as prefilter

tenx_util.setup_logger('tenx_replay_command', logging.INFO)

MACRO = 'tenx-replay'
# The extraction `tx` runs (macros.conf [tenx-extract]).
TX_EXTRACT = 'tenx-extract'
# The compact events (macros.conf [tenx-events]).
EVENTS_MACRO = 'tenx-events'
# Every index, narrowed by the indexes the macro names when it names any: with no index term, a search reads only the
# default indexes of the user who runs it.
EVENTS = 'index=* `tenx-events`'
CONF = 'tenx_replay'
# default/savedsearches.conf: rewrites every managed compiled alert whose compiled text changed.
RECOMPILE_SEARCH = 'Recompile Compiled Alerts'
SAMPLE_EVENTS = 100000
# An original sourcetype written as an indexed-field term (tenx_sourcetype::<name>), and an index name written in a search.
SOURCETYPE_TERM = re.compile(r'^[A-Za-z0-9_.:/-]+$')
INDEX_NAME = re.compile(r'^[A-Za-z0-9_-]+$')
# A pair sampled before is sampled again only for the templates stored since that sample began, read with one
# search when they are at most this many; with more, or when that sample is older than SAMPLE_VALID_SECONDS (the
# hourly rebuild's window), every pair is sampled again.
NEW_TEMPLATES_MOST = 500
SAMPLE_VALID_SECONDS = 7 * 86400
# The sample of the compact events of no listed pair, in [tenx:sampled] pairs.
EVERY_OTHER = '*'
# What a walklex row without a field name is given, so such rows are seen.
NO_NAME = 'tenx_no_name'
# Senders (index, host, source, sourcetype) per search that reads the most recent event of each.
SENDERS_PER_SEARCH = 200
# The widest span, in seconds, of the newest event times of the senders one search reads.
SENDER_SPAN_SECONDS = 60
# Field names per tstats that counts which of them the compact events carry.
COUNTED_PER_SEARCH = 400
# Every event date: from the epoch, with no end (an end of 'now' leaves out events dated ahead).
ALL_TIME = ('0', None)
# What the state read's tstats gives a compact event without tenx_sourcetype.
NO_CARRIER = 'tenx_no_carrier'
# [tenx:sampled] keys: the digest of what the last rebuild read and left written, and of the rules and units it left
# out (see _record_state).
STATE_KEY = 'state'
OUTCOME_KEY = 'outcome'
# [tenx:sampled] key: when a rebuild over compact events of every index time last completed (_whole_read).
WHOLE_READ_KEY = 'whole_read'
# [tenx:sampled] key: the BUILDER of the last rebuild.
BUILDER_KEY = 'builder'


def json_path(path):
	"""`path` with output_mode=json in its query once; splunkd refuses a request that names it twice."""
	if re.search(r'[?&]output_mode=', path):
		return path
	return path + ('&' if '?' in path else '?') + 'output_mode=json'


def digest(value):
	"""A short stable digest of a JSON value."""
	return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()[:32]


def source_digest(paths):
	"""A short stable digest of the content of the files `paths`."""
	h = hashlib.sha256()
	for path in paths:
		with open(path, 'rb') as f:
			h.update(hashlib.sha256(f.read()).digest())
	return h.hexdigest()[:32]


# The code that writes the replay macros and records. A rebuild made by other code is made again, so an app upgrade
# that changes the text a rebuild writes takes effect at the next scheduled run.
BUILDER = source_digest([os.path.abspath(__file__), builder.__file__, builder.plan.__file__])


def listed_entries(reply, names=None):
	"""The (name, content, sharing, readers) of each entry of a REST listing, sorted; only `names` when given."""
	out = []
	for e in (reply or {}).get('entry', []):
		if names is None or names(e.get('name') or ''):
			acl = e.get('acl') or {}
			out.append([e.get('name'), e.get('content'), acl.get('sharing'), (acl.get('perms') or {}).get('read')])
	return sorted(out, key=lambda x: json.dumps(x, sort_keys=True, default=str))


# The roles that may change a macro tenxreplay writes, as metadata/default.meta gives the shipped ones.
WRITERS = ('admin', 'sc_admin')


def shared_with_everyone(acl):
	"""
	Whether a macro listing's acl shares it with every app, lets every role read it and lets no role
	outside WRITERS change it.
	"""
	acl = acl or {}
	perms = acl.get('perms') or {}

	def roles(key):
		value = perms.get(key) or []
		return [r.strip() for r in value.split(',')] if isinstance(value, str) else list(value)

	return acl.get('sharing') == 'global' and '*' in roles('read') and set(roles('write')) <= set(WRITERS)


@Configuration()
class TenxReplayCommand(GeneratingCommand):

	apply = Option(require=False, validate=validators.Boolean(), default=True)
	# Check first: rebuild only when the compact events of the search's time range carry an
	# original sourcetype, or a sourcetype and source, that the written replay does not cover.
	only_new = Option(require=False, validate=validators.Boolean(), default=False)
	# Time range of the rebuild (present sourcetypes) when only_new finds something new.
	lookback = Option(require=False, default='-7d')
	# Read the search's time range (and lookback) as the time the compact events were indexed,
	# over every event date: a sourcetype whose events are dated a year ago, or in the future, is
	# found when they are indexed. The saved searches set it.
	by_index_time = Option(require=False, validate=validators.Boolean(), default=False)
	# Rebuild only when what a rebuild reads changed since the last rebuild run with it (_state, _record_state).
	skip_unchanged = Option(require=False, validate=validators.Boolean(), default=False)
	# Read the lexicons of every bucket of the compact indexes and count every name over every compact event,
	# instead of over those indexed since the last recorded count (_indexed_fields).
	full = Option(require=False, validate=validators.Boolean(), default=False)
	# (earliest, latest) of the index-time range while by_index_time is set (see generate).
	index_range = None

	def _rest(self, path, data=None, method=None):
		info = self._metadata.searchinfo
		request = urllib.request.Request(
			info.splunkd_uri + json_path(path),
			data=urllib.parse.urlencode(data).encode() if data is not None else None,
			method=method or ('POST' if data is not None else 'GET'),
			headers={'Authorization': 'Splunk ' + info.session_key})
		with urllib.request.urlopen(request, context=tenx_tls.context_for(info.splunkd_uri), timeout=120) as response:
			body = response.read().decode()
			return json.loads(body) if body.strip() else {}

	def _ns(self, path):
		return '/servicesNS/nobody/%s/%s' % (APP_NAME, path)

	def _oneshot(self, search, earliest, latest):
		# latest None: no end, so events dated in the future are read too ('now' leaves them out).
		data = {'search': search, 'exec_mode': 'oneshot', 'count': '0', 'earliest_time': earliest}
		if latest is not None:
			data['latest_time'] = latest
		result = self._rest('/servicesNS/%s/%s/search/jobs' % (
			urllib.parse.quote(self._metadata.searchinfo.username), APP_NAME), data)
		return result.get('results', [])

	def _time_range(self):
		"""The search's time range; All time has no end, so it holds events dated in the future."""
		info = self._metadata.searchinfo
		earliest = info.earliest_time if info.earliest_time not in (None, '', 0, '0') else '0'
		latest = info.latest_time if info.latest_time not in (None, '', 0, '0') else None
		return str(earliest), (None if latest is None else str(latest))

	def _events(self, all_time=False):
		"""
		`tenx-events`, held to the index-time range when by_index_time is set (the event-time range
		is then all time, see generate). all_time: every compact event of the index-time range too.
		"""
		if self.index_range is None or all_time:
			return EVENTS
		return EVENTS + ' ' + builder.index_time_terms(*self.index_range)

	def _stanzas(self):
		default = dict((e['name'], e['content']) for e in
			self._rest(self._ns('properties/props/default?count=0')).get('entry', []))
		stanzas = [builder.Stanza('default', default)]
		entries, skipped = builder.shared_globally(self._rest(self._ns('configs/conf-props?count=0')).get('entry', []))
		if skipped:
			self.logger.warning("tenxreplay: props stanzas not shared with every app are not replayed "
								"(see tenx_replay_builder, one macro for every app): %s", builder._listed(skipped))
		for entry in entries:
			content = entry.get('content', {})
			if str(content.get('disabled', '0')).strip().lower() in ('1', 'true'):
				continue
			stanzas.append(builder.Stanza(entry['name'], content, default))
		return stanzas

	def _lookup_fields(self):
		fields = {}
		for entry in self._rest(self._ns('data/transforms/lookups?count=0')).get('entry', []):
			content = entry.get('content', {})
			cols = content.get('fields_array') or [c for c in str(content.get('fields_list') or '').split(',') if c]
			fields[entry['name']] = [c.strip() for c in cols]
		return fields

	def _transforms(self):
		return dict((e['name'], e.get('content', {})) for e in
			self._rest(self._ns('configs/conf-transforms?count=0')).get('entry', []))

	def _indexed_fields(self, earliest, latest, named=(), groups=(), indexes=(), sampled=frozenset(), began=None,
						now=None, record=None, whole=False):
		"""
		(every indexed field name of the compact events, the names declared indexed,
		{original sourcetype: the indexed fields of its compact events}).

		The first is what the prefilter must not narrow on (builder.fields_not_in_text): fields.conf
		INDEXED = true, and the names that tstats counts on the compact events among those of a sample of
		the compact events of each (original sourcetype, index) in `groups` (_sample_fields), those
		tenx-extract holds already, `named`, those of `record`, and the indexed field names of the `indexes` that hold
		compact events (_lexicon_fields), read from the buckets that hold events of the last SAMPLE_VALID_SECONDS
		(their whole lexicons). The replay's clearing step keeps the
		second on every replayed event and the third per original sourcetype (builder.build
		keep_by_sourcetype), counted over the events the replay works on, those carrying tenx_sourcetype.
		An indexed field one sender writes for one sourcetype is then no reason to keep the field of the
		same name that Splunk set on another sourcetype's compact events when it read them.

		`record` (builder.parse_counted) holds what earlier counts found, so a name stays once counted:
		the names of `record` are counted over the compact events indexed since its count
		(COUNT_OVERLAP_SECONDS before it), a name new to it over those indexed in the last
		SAMPLE_VALID_SECONDS, the range the samples read, and the counts are added to it. Without a record,
		or with `whole`, the lexicons of every bucket are read and every name is counted over every compact
		event. Sets self.counted to the record this run leaves.
		"""
		at = time.time() if now is None else now
		declared = set()
		for entry in self._rest(self._ns('configs/conf-fields?count=0')).get('entry', []):
			if str(entry.get('content', {}).get('INDEXED', '')).strip().lower() in ('1', 'true'):
				declared.add(entry['name'])
		names = set(declared)
		whole = whole or record is None
		known = (record or {}).get('names') or {}
		seen = self._lexicon_fields(*(ALL_TIME if whole else self._recent(at)), indexes=indexes)
		seen |= (self._sample_fields(earliest, latest, groups, sampled, began, now) | set(named)
				 | set(builder.tx_extract_names(self._tx_extract_definition())) | set(known))
		candidates = sorted(seen - set(builder.DEFAULT_KEEP) - set(builder.SPLUNK_COMPUTED))
		candidates = [c for c in candidates if not c.startswith(('_', 'tenx_', 'date_')) and '"' not in c
					  and '\\' not in c and builder.safe_text(c)]
		if whole:
			counted = builder.merge_counted(None, candidates, *self._count(candidates, None))
		else:
			since = record['through'] - builder.COUNT_OVERLAP_SECONDS
			old = [c for c in candidates if c in known]
			new = [c for c in candidates if c not in known]
			counted = builder.merge_counted(record, old, *self._count(old, since))
			counted = builder.merge_counted(counted, new, *self._count(new, min(since, int(at) - SAMPLE_VALID_SECONDS)))
		self.counted = counted
		carried, by_sourcetype = builder.counted_fields(counted)
		names.update(carried)

		def usable(found):
			# Splunk's own fields.conf lists its default fields; those are kept anyway.
			return sorted(n for n in found if n not in builder.DEFAULT_KEEP and n not in builder.SPLUNK_COMPUTED
						  and '*' not in n and '::' not in n and not n.startswith(('_', 'tenx_', 'date_')))
		return usable(names), usable(declared), dict((st, usable(found)) for st, found in by_sourcetype.items())

	def _count(self, names, since):
		"""
		(the names of `names` some compact event carries, {original sourcetype: the names its compact events carry}),
		counted with two tstats per COUNTED_PER_SEARCH names over the compact events indexed from `since` (an epoch),
		of every event date, or over every compact event when `since` is None.
		"""
		events = self._events(all_time=True)
		if since is not None:
			events += ' ' + builder.index_time_terms(since, None)
		carried, by_st = set(), {}
		for at in range(0, len(names), COUNTED_PER_SEARCH):
			chunk = names[at:at + COUNTED_PER_SEARCH]
			funcs = ', '.join('dc("%s") as f%d' % (c, n) for n, c in enumerate(chunk))
			counts = self._oneshot('| tstats %s where %s' % (funcs, events), *ALL_TIME)
			row = counts[0] if counts else {}
			carried.update(c for n, c in enumerate(chunk) if str(row.get('f%d' % n, '0')) not in ('0', ''))
			for row in self._oneshot('| tstats %s where %s by %s' % (funcs, events, builder.CARRIER_FIELD), *ALL_TIME):
				st = row.get(builder.CARRIER_FIELD)
				if st:
					by_st.setdefault(st, set()).update(
						c for n, c in enumerate(chunk) if str(row.get('f%d' % n, '0')) not in ('0', ''))
		return carried, by_st

	@staticmethod
	def _recent(now):
		"""The event-time range whose buckets the scheduled walklex reads: the last SAMPLE_VALID_SECONDS, with no end."""
		return str(int(now) - SAMPLE_VALID_SECONDS), None

	def _lexicon_fields(self, earliest, latest, indexes):
		"""
		The indexed field names in the lexicon of each bucket of `indexes` (walklex). Splunk reads the lexicon
		only of a bucket with a merged lexicon or a single tsidx file, so most hot buckets are left out;
		_sample_fields covers the newest events. Empty when walklex does not run here.
		"""
		named = [ix for ix in sorted(indexes) if INDEX_NAME.match(ix)]
		if not named:
			return set()
		read = self.__dict__.setdefault('lexicon_read', {})
		if (tuple(named), earliest, latest) in read:
			return set(read[(tuple(named), earliest, latest)])
		names = self._read_lexicon(named, earliest, latest)
		read[(tuple(named), earliest, latest)] = names
		return set(names)

	def _read_lexicon(self, named, earliest, latest):
		try:
			rows = self._oneshot('| walklex type=field %s | fillnull value=%s field | stats count by field | fields field' % (
				' '.join('index=%s' % ix for ix in named), NO_NAME), earliest, latest)
		except Exception as e:
			self.logger.warning("tenxreplay: walklex did not run (%s); the indexed field names come from the sample alone", e)
			return set()
		# walklex writes each name with a space before it.
		names = set(str(r.get('field') or '').strip() for r in rows) - {'', NO_NAME}
		if rows and not names:
			self.logger.warning("tenxreplay: walklex returned rows without a field name; the indexed field names come "
								"from the sample alone")
		return names

	def _sample_state(self):
		"""([tenx:sampled] pairs, when the run that sampled them began); (set(), None) when none is recorded."""
		try:
			entries = self._rest(self._ns('configs/conf-%s?count=0' % CONF)).get('entry', [])
			content = next(e.get('content', {}) for e in entries if e.get('name') == builder.SAMPLED_STANZA)
			return set(p for p in str(content.get('pairs') or '').split(',') if p), float(content.get('began'))
		except Exception:
			return set(), None

	def _new_templates(self, began, now):
		"""
		The hashes of the template records Consume KV stored since `began`, read by their stored_hour with the
		prefilter's margin (tenx_prefilter_parser, CACHE_LAG_SECONDS); None when more than NEW_TEMPLATES_MOST,
		when `began` is older than SAMPLE_VALID_SECONDS, or when the store cannot be read.
		"""
		if now is None or now - began > SAMPLE_VALID_SECONDS:
			return None
		hours = range(prefilter.hour_of(began - prefilter.CACHE_LAG_SECONDS), prefilter.hour_of(now) + 1)
		try:
			rows = self._rest(prefilter.records_path(hours, False, limit=NEW_TEMPLATES_MOST + 1))
		except Exception as e:
			self.logger.warning("tenxreplay: the template store could not be read (%s); every pair is sampled", e)
			return None
		if not isinstance(rows, list) or len(rows) > NEW_TEMPLATES_MOST:
			return None
		return sorted(set(str(r['pattern_hash']) for r in rows if r.get('pattern_hash')))

	def _write_sampled(self, have, pairs, began):
		"""Records in [tenx:sampled] the pairs sampled and when the run began."""
		want = {'pairs': ','.join(sorted(pairs)), 'began': '%d' % int(began)}
		if have is None:
			self._rest(self._ns('configs/conf-%s' % CONF), dict(want, name=builder.SAMPLED_STANZA))
		else:
			self._rest(self._ns('configs/conf-%s/%s' % (CONF, urllib.parse.quote(builder.SAMPLED_STANZA, safe=''))), want)

	def _write_counted(self, have, exists, now):
		"""Records self.counted in [tenx:sampled] when builder.counted_changed says so; a failed write is logged."""
		want = builder.counted_value(self.counted, now, self.events_digest)
		if not builder.counted_changed(have, want):
			return
		try:
			if exists:
				self._rest(self._ns('configs/conf-%s/%s' % (CONF, urllib.parse.quote(builder.SAMPLED_STANZA, safe=''))),
						   {builder.COUNTED_KEY: want})
			else:
				self._rest(self._ns('configs/conf-%s' % CONF), {'name': builder.SAMPLED_STANZA, builder.COUNTED_KEY: want})
		except Exception as e:
			self.logger.warning("tenxreplay: could not record the indexed field names counted (%s); the next run counts "
								"from the last record", e)

	def _count_record(self):
		"""The count record of [tenx:sampled] (builder.parse_counted) for the current `tenx-events`; None when there is none."""
		self.events_digest = digest(self._macro_definition(EVENTS_MACRO))
		return builder.parse_counted(self._sampled_record().get(builder.COUNTED_KEY), self.events_digest)

	def _sample_fields(self, earliest, latest, groups=(), sampled=frozenset(), began=None, now=None):
		"""
		The field names of a sample of the compact events: one event of each template and sender among the
		SAMPLE_EVENTS most recent of each (original sourcetype, index) in `groups`, and among the SAMPLE_EVENTS
		most recent of every other compact event, since the fields a reader attaches follow the event's
		structure; and the most recent event of each index, host, source and sourcetype, so a sender whose
		events are not among the most recent still brings the indexed fields it writes (an event_field of one
		Fluent Bit, a _meta of one forwarder).

		A pair in `sampled`, which a run that began at `began` sampled, is not sampled again: the names its
		sample found are held in tenx-extract, and the events of the templates stored since then are read
		instead (_new_templates). Sets self.sampled_pairs to the pairs to record, or None when this run sampled
		nothing, so a quiet run writes nothing and the next one reads the templates stored since the last sample.
		"""
		listed = sorted(set((st, ix) for st, ix in groups if SOURCETYPE_TERM.match(st) and INDEX_NAME.match(ix)))
		parts = dict(('%s %s' % (ix, st), 'index=%s %s::%s' % (ix, builder.CARRIER_FIELD, st)) for st, ix in listed)
		parts[EVERY_OTHER] = 'NOT (%s)' % ' OR '.join('(%s)' % t for t in parts.values()) if parts else ''
		new = None if began is None else self._new_templates(began, now)
		chosen = [k for k in parts if new is None or k not in sampled]
		reads = [parts[k] for k in chosen]
		if new:
			reads.append('(%s)' % ' OR '.join(prefilter.hash_selector(h) for h in new))
		found = set()
		for part in reads:
			found.update(r.get('field') for r in self._oneshot(
				'search %s | head %d | eval tenx_th=if(match(_raw, "^~[^,(]"), replace(_raw, "^~([^,(]+)[\\s\\S]*$", "\\1"), "-") '
				'| dedup tenx_th index host source sourcetype | fieldsummary | fields field' % (
					' '.join(t for t in (self._events(), part) if t), SAMPLE_EVENTS), earliest, latest))
		self.sampled_pairs = set(parts) if reads or set(parts) - set(sampled) or began is None else None
		senders = self.__dict__.get('senders_read', {}).get((earliest, latest))
		if senders is None:
			senders = self._sender_names(self._oneshot(
				'| tstats max(_time) as t where %s by index host source sourcetype' % self._events(), earliest, latest))
		found.update(senders)
		found.discard(None)
		return found

	def _sender_names(self, rows):
		"""
		The field names of the newest event of each sender in `rows` (index, host, source, sourcetype, t). One
		search reads the senders whose newest events fall within SENDER_SPAN_SECONDS, over those seconds alone.
		"""
		found = set()
		senders = []
		for r in rows:
			values = [r.get(k) for k in ('index', 'host', 'source', 'sourcetype')]
			try:
				t = int(float(r.get('t')))
			except (TypeError, ValueError):
				continue
			if all(v and builder.safe_text(v) for v in values):
				senders.append((t, '(index=%s host=%s source=%s sourcetype=%s earliest=%d latest=%d)' % (
					tuple(builder.spl_string(v) for v in values) + (t, t + 1))))
		senders.sort()
		batches = []
		for t, clause in senders:
			if not batches or len(batches[-1]) == SENDERS_PER_SEARCH or t - batches[-1][0][0] > SENDER_SPAN_SECONDS:
				batches.append([])
			batches[-1].append((t, clause))
		for batch in batches:
			found.update(r.get('field') for r in self._oneshot(
				'search %s (%s) | dedup index host source sourcetype | fieldsummary | fields field' % (
					self._events(), ' OR '.join(c for _, c in batch)), str(batch[0][0]), str(batch[-1][0] + 1)))
		found.discard(None)
		return found

	def _sampled_record(self):
		"""The content of [tenx:sampled]; {} when there is none."""
		for e in self._rest(self._ns('configs/conf-%s?count=0' % CONF)).get('entry', []):
			if e.get('name') == builder.SAMPLED_STANZA:
				return dict(e.get('content') or {})
		return {}

	def _state(self, earliest, latest, now):
		"""
		What a rebuild over this time range reads, as a dict: the (index, host, source, sourcetype, original
		sourcetype) groups of the compact events, with their original sourcetypes and indexes ranked by event count;
		the indexed field names of the lexicons of their indexes' buckets that hold events of the last
		SAMPLE_VALID_SECONDS, and the field names of each sender's newest event; the templates stored since the last
		sample; digests of the configuration the replay is built from and of the code that builds it; and the day. None when the templates stored
		since the last sample cannot be listed. The lexicon and sender names are kept for the rebuild that may
		follow, which then does not read them again.
		"""
		try:
			began = float(self._sampled_record().get('began'))
		except (TypeError, ValueError):
			return None
		new = self._new_templates(began, now)
		if new is None:
			return None
		rows = self._oneshot('| tstats fillnull_value=%s count max(_time) as t where %s by index host source sourcetype %s' % (
			NO_CARRIER, self._events(), builder.CARRIER_FIELD), earliest, latest)
		groups, senders, by_st, by_ix = set(), {}, {}, {}
		for r in rows:
			key = tuple(str(r.get(k) or '') for k in ('index', 'host', 'source', 'sourcetype'))
			st, count = str(r.get(builder.CARRIER_FIELD) or ''), int(float(r.get('count') or 0))
			groups.add(key + (st,))
			try:
				senders[key] = max(senders.get(key, 0.0), float(r.get('t')))
			except (TypeError, ValueError):
				pass
			by_ix[key[0]] = by_ix.get(key[0], 0) + count
			if st != NO_CARRIER:
				by_st[st] = by_st.get(st, 0) + count
		names = self._sender_names([dict(zip(('index', 'host', 'source', 'sourcetype'), k), t=t)
									for k, t in sorted(senders.items())])
		self.__dict__.setdefault('senders_read', {})[(earliest, latest)] = names
		ranked = lambda counts: [k for k, _ in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]
		return {'day': builder.day_of(now), 'by_index_time': bool(self.by_index_time), 'all_time': (earliest, latest) == ALL_TIME,
				'groups': sorted(groups), 'sourcetypes': ranked(by_st), 'indexes': ranked(by_ix),
				'lexicon': sorted(self._lexicon_fields(*self._recent(now), indexes=by_ix)), 'senders': sorted(names),
				'templates': sorted(new), 'config': self._config_digest(), 'builder': BUILDER}

	def _config_digest(self):
		"""A digest of the configuration the replay is built from, read over REST as the rebuild reads it."""
		return digest([listed_entries(self._rest(p)) for p in (
			self._ns('properties/props/default?count=0'), self._ns('configs/conf-props?count=0'),
			self._ns('data/transforms/lookups?count=0'), self._ns('configs/conf-transforms?count=0'),
			self._ns('configs/conf-fields?count=0'), self._ns('configs/conf-tenx_config/config'),
			'/servicesNS/nobody/-/data/lookup-table-files?count=0', '/servicesNS/nobody/-/storage/collections/config?count=0')])

	def _state_digest(self, state):
		"""The digest of `state` and of what the rebuild writes as it stands now: tenx_replay.conf and its macros."""
		conf = []
		for e in self._rest(self._ns('configs/conf-%s?count=0' % CONF)).get('entry', []):
			content = dict(e.get('content') or {})
			if e.get('name') == builder.SAMPLED_STANZA:
				content.pop(STATE_KEY, None)
				content.pop(OUTCOME_KEY, None)
				content.pop(WHOLE_READ_KEY, None)
				content.pop(BUILDER_KEY, None)
			conf.append([e.get('name'), content])
		macros = listed_entries(self._rest(self._ns('configs/conf-macros?count=0')),
								lambda n: n.startswith(MACRO) or n == TX_EXTRACT)
		return digest([state, sorted(conf, key=lambda x: x[0] or ''), macros])

	def _record_state(self, state, outcome):
		"""
		Records in [tenx:sampled] the digest of `state` and of what this rebuild left written, which lets the next
		run with skip_unchanged stop early, and `outcome`, the rules and units it left out. The state is recorded only
		when `outcome` is the one recorded before, so a rule that failed once is checked again by the next run.
		"""
		try:
			have = self._sampled_record()
			want = {OUTCOME_KEY: outcome, STATE_KEY: self._state_digest(state) if have.get(OUTCOME_KEY) == outcome else ''}
			self._rest(self._ns('configs/conf-%s/%s' % (CONF, urllib.parse.quote(builder.SAMPLED_STANZA, safe=''))), want)
		except Exception as e:
			self.logger.warning("tenxreplay: could not record what this rebuild read (%s); the next run rebuilds", e)

	def _indexed_value_false(self):
		"""
		fields.conf stanzas whose INDEXED_VALUE is anything but true: Splunk does not look their
		value up as a term of the raw text, so the prefilter must not narrow on them either.
		"""
		names = []
		for entry in self._rest(self._ns('configs/conf-fields?count=0')).get('entry', []):
			value = str(entry.get('content', {}).get('INDEXED_VALUE', '') or '').strip().lower()
			if value not in ('', '1', 'true'):
				names.append(entry['name'])
		return names

	def _dry_run(self, spl):
		"""
		Runs `spl` as a oneshot job and returns None when it ran cleanly, else the error Splunk
		reported (builder.dry_run_error reads the reply). The checks against the running Splunk
		go through this one method: see builder.failing_rules and builder.macro_dry_run.
		"""
		try:
			body = self._rest('/servicesNS/%s/%s/search/jobs' % (
				urllib.parse.quote(self._metadata.searchinfo.username), APP_NAME),
				{'search': spl, 'exec_mode': 'oneshot', 'count': '1', 'earliest_time': '-1s', 'latest_time': 'now'})
			return builder.dry_run_error(200, body)
		except urllib.error.HTTPError as e:
			return builder.dry_run_error(e.code, e.read().decode('utf-8', 'replace'))

	def _lookup_problems(self):
		"""Lookups the replay must not write: see builder.lookup_problems."""
		definitions = self._rest(self._ns('data/transforms/lookups?count=0')).get('entry', [])
		files = self._rest('/servicesNS/nobody/-/data/lookup-table-files?count=0').get('entry', [])
		collections = self._rest('/servicesNS/nobody/-/storage/collections/config?count=0').get('entry', [])
		return builder.lookup_problems(definitions, files, collections)

	def _present(self, earliest, latest, sourcetypes=None, all_time=False):
		"""
		(original sourcetype, source, host, count, index) of the compact events in the time range,
		of every original sourcetype or only of `sourcetypes`.
		"""
		where = ''
		if sourcetypes:
			where = ' (%s)' % ' OR '.join('%s=%s' % (builder.CARRIER_FIELD, builder.spl_string(st)) for st in sorted(sourcetypes))
		rows = self._oneshot('| tstats count where %s%s by %s, source, host, index' % (
			self._events(all_time), where, builder.CARRIER_FIELD), earliest, latest)
		return [(r[builder.CARRIER_FIELD], r.get('source', ''), r.get('host', ''), int(r.get('count', 0) or 0),
				 r.get('index', '')) for r in rows if r.get(builder.CARRIER_FIELD)]

	def _renamed(self, earliest, latest):
		"""The original sourcetypes that compact events in the time range are indexed under."""
		rows = self._oneshot('| tstats count where %s by %s, sourcetype' % (self._events(), builder.CARRIER_FIELD),
							 earliest, latest)
		return sorted(set(r[builder.CARRIER_FIELD] for r in rows
						  if r.get(builder.CARRIER_FIELD) and r.get(builder.CARRIER_FIELD) == r.get('sourcetype')))

	def _typed(self, stanzas):
		"""
		(the original sourcetypes read as typed, whether events sent whole under another sourcetype occur): see
		tenx_replay_builder.read_as_typed(), and whether tenx-label-clear has to clear
		(tenx_replay_builder.label_clear_needed()). Three tstats over every compact event of any date.
		"""
		counts = {}
		for key, term in (('all', ''), ('tilde', ' TERM(~*)'), ('labelled', ' TERM(~)')):
			for r in self._oneshot('| tstats count where %s%s by %s, sourcetype' % (
					self._events(all_time=True), term, builder.CARRIER_FIELD), *ALL_TIME):
				if r.get(builder.CARRIER_FIELD):
					counts.setdefault((r[builder.CARRIER_FIELD], r.get('sourcetype', '')), {})[key] = r.get('count', 0)
		label_sts = builder.label_sourcetypes(stanzas)
		return builder.read_as_typed(counts, label_sts) + (builder.label_clear_needed(counts, label_sts),)

	def _config(self):
		"""tenx_config.conf [config]: the replay limits and field_narrowing. Unreadable: the defaults."""
		try:
			return self._rest(self._ns('configs/conf-tenx_config/config')).get('entry', [{}])[0].get('content', {})
		except Exception as e:
			self.logger.warning("tenxreplay: could not read tenx_config.conf [config] (%s); using the defaults", e)
			return {}

	def _macro_path(self, name):
		return self._ns('configs/conf-macros/%s' % urllib.parse.quote(name, safe=''))

	def _write_units(self, units, keep=(), retired=None, now=None, settings=None):
		"""
		Writes each covered sourcetype's unit (`tenx-replay-u<hash>`), and turns the unit of a sourcetype no longer covered into
		the no-op unit, so a saved search or compiled alert that names it keeps running (as `tx`)
		until it is recompiled. A new macro is shared with every app, readable by every role, as
		default.meta shares the shipped ones. Only definitions that change are written.
		"""
		existing, shared = {}, {}
		for entry in self._rest(self._ns('configs/conf-macros?count=0&search=%s' % urllib.parse.quote(
				builder.UNIT_PREFIX[:len('tenx-replay-')]))).get('entry', []):
			if entry['name'].startswith(builder.UNIT_PREFIX):
				existing[entry['name']] = entry.get('content', {}).get('definition')
				shared[entry['name']] = shared_with_everyone(entry.get('acl'))
		want = {}
		for st, unit in sorted(units.items()):
			want[builder.unit_macro(st)] = unit.spl()
		no_op = builder.no_op_unit().spl()
		no_op_names = set()
		for name in existing:
			# `keep`: the units of sourcetypes still covered whose new unit did not run; the
			# previous text stays.
			if name.startswith(builder.UNIT_PREFIX) and name not in want and name not in keep:
				no_op_names.add(name)
		settings = settings or builder.DEFAULT_SETTINGS
		self.retired, delete = builder.retire_units(
			no_op_names, retired or {}, time.time() if now is None else now,
			settings.get('replay_unit_grace_days', builder.DEFAULT_SETTINGS['replay_unit_grace_days']),
			settings.get('replay_max_sourcetypes', builder.DEFAULT_SETTINGS['replay_max_sourcetypes']))
		for name in self.retired:
			want[name] = no_op
		changed = []
		# A unit no-op past replay_unit_grace_days, or past the cap on no-op units, is deleted, so
		# local/macros.conf does not grow with every tenx_sourcetype value ever seen.
		for name in delete:
			self._rest(self._macro_path(name), method='DELETE')
			changed.append('-' + name)
			del existing[name]
		for name, definition in sorted(want.items()):
			if name not in existing:
				try:
					self._rest(self._ns('configs/conf-macros'), {'name': name, 'definition': definition})
				except urllib.error.HTTPError as e:
					if e.code != 409:
						raise
					# It exists after all (the listing missed it): update it instead.
					self._rest(self._macro_path(name), {'definition': definition})
				self._share(name)
				changed.append(name)
				continue
			if existing[name] != definition:
				self._rest(self._macro_path(name), {'definition': definition})
				changed.append(name)
			# Checked on every rebuild, not only after a create: an ACL write that failed once (the
			# rebuild stops there) left the macro shared with this app only, and the rewrite in any
			# other app would fail with "macro cannot be found". A macro whose write list names a role
			# outside WRITERS gets the same ACL as a new one.
			if not shared.get(name):
				self._share(name)
				changed.append('acl:' + name)
		return changed

	def _write_nocarrier(self, have, want):
		"""Writes the negative record [tenx:nocarrier] indexes = `want` (deleted when empty)."""
		path = self._ns('configs/conf-%s/%s' % (CONF, urllib.parse.quote(builder.NOCARRIER_STANZA, safe='')))
		if have is None:
			if not want:
				return []
			self._rest(self._ns('configs/conf-%s' % CONF), {'name': builder.NOCARRIER_STANZA, 'indexes': want})
		elif not want:
			self._rest(path, method='DELETE')
		elif str(have.get('indexes', '') or '') != want:
			self._rest(path, {'indexes': want})
		else:
			return []
		return ['nocarrier']

	def _compact_indexes(self, earliest, latest):
		"""{index: count} of every compact event in the time range, carrier or not."""
		rows = self._oneshot('| tstats count where %s by index' % self._events(), earliest, latest)
		return dict((r.get('index', ''), int(r.get('count', 0) or 0)) for r in rows if r.get('index'))

	def _check_indexes(self, rows):
		"""
		The 5-minute check's own writes, made before any rebuild so the window in which a search can
		lack fields is this check's interval and no longer: an index that now holds carrier events
		leaves the negative record (the rewrite then runs the full replay there), and a covered
		sourcetype seen in an index its stanza does not list gets that index added (the rewrite then
		chains its unit there).
		"""
		try:
			entries = dict((e['name'], e.get('content', {})) for e in
						   self._rest(self._ns('configs/conf-%s?count=0' % CONF)).get('entry', []))
		except urllib.error.HTTPError:
			return []
		changed = []
		carriers = set((r[4] or '').lower() for r in rows if len(r) > 4 and r[4])
		have = entries.get(builder.NOCARRIER_STANZA)
		if have is not None:
			listed = builder.parse_listed(have.get('indexes', ''))
			if listed is not builder.ALL and carriers & set(i.lower() for i in listed):
				want = ','.join(sorted(i for i in listed if i.lower() not in carriers))
				changed += self._write_nocarrier(have, want)
		adds = {}
		for st, key, ix in builder.uncovered_values(rows, entries):
			if key == 'indexes':
				adds.setdefault(st, set()).add(ix)
		for st, ixs in sorted(adds.items()):
			listed = builder.parse_listed(entries[st].get('indexes', ''))
			if listed is builder.ALL or not listed:
				continue
			value = builder.listed_value(set(listed) | ixs)
			self._rest(self._ns('configs/conf-%s/%s' % (CONF, urllib.parse.quote(st, safe=''))), {'indexes': value})
			changed.append('indexes:' + st)
		self.rewrite_changed += changed
		return changed

	def _write_retired(self, had, want, exists):
		"""Writes [tenx:retired] (unit name = day it became the no-op unit); a key is removed by rewriting the stanza."""
		if had == want:
			return []
		path = self._ns('configs/conf-%s/%s' % (CONF, urllib.parse.quote(builder.RETIRED_STANZA, safe='')))
		if exists and (not want or set(had) - set(want)):
			self._rest(path, method='DELETE')
			exists = False
		if want and not exists:
			self._rest(self._ns('configs/conf-%s' % CONF), dict(want, name=builder.RETIRED_STANZA))
		elif want:
			self._rest(path, dict((k, v) for k, v in want.items() if had.get(k) != v))
		return ['retired']

	def _share(self, name):
		self._rest(self._macro_path(name) + '/acl', {'sharing': 'global', 'owner': 'nobody', 'perms.read': '*',
													 'perms.write': ','.join(WRITERS)})

	def _write_plan(self, have, selection):
		"""
		The [tenx:plan] stanza: the generation and rule table of the macro just written (builder.Selection),
		which tenxprefilter reads to choose the rules a `tx` search needs; removed when the macro has none.
		A table of another generation than the macro's is never used (the macro then runs whole).
		"""
		path = self._ns('configs/conf-%s/%s' % (CONF, urllib.parse.quote(builder.PLAN_STANZA, safe='')))
		if selection is None:
			if have is not None:
				self._rest(path, method='DELETE')
				return ['-' + builder.PLAN_STANZA]
			return []
		want = {'generation': selection[0], 'rules': json.dumps(selection[1], separators=(',', ':'))}
		if have is None:
			self._rest(self._ns('configs/conf-%s' % CONF), dict(want, name=builder.PLAN_STANZA))
		elif any(str(have.get(k, '')) != v for k, v in want.items()):
			self._rest(path, want)
		else:
			return []
		return [builder.PLAN_STANZA]

	def _tx_extract_definition(self):
		"""The definition of tenx-extract as written now; None when it cannot be read."""
		try:
			return self._macro_definition(TX_EXTRACT)
		except (OSError, ValueError):
			return None

	def _macro_definition(self, name):
		"""The definition of the macro `name` as this app sees it."""
		current = self._rest(self._ns('configs/conf-macros/%s' % urllib.parse.quote(name, safe='')))
		return current.get('entry', [{}])[0].get('content', {}).get('definition')

	def _write_tx_extract(self, definition):
		"""Writes tenx-extract when its definition changed and it runs cleanly here; returns the names written."""
		if self._tx_extract_definition() == definition:
			return []
		error = self._dry_run('| makeresults | eval _raw="x" | %s | stats count' % definition)
		if error:
			self.logger.warning("tenxreplay: the %s macro does not run (%s); the previous one is kept", TX_EXTRACT, error)
			self.tx_extract_failed = True
			return []
		self._rest(self._ns('configs/conf-macros/%s' % urllib.parse.quote(TX_EXTRACT, safe='')), {'definition': definition})
		return [TX_EXTRACT]

	def _write_label_read(self, name, definition):
		"""
		Writes tenx-label-read or tenx-label-clear when its definition changed and it runs cleanly here; returns the
		names written. The replay leaves as read the events tenx-label-read marks, so both are written before the
		replay macros.
		"""
		try:
			if self._macro_definition(name) == definition:
				return []
		except (OSError, ValueError):
			pass
		error = self._dry_run('| makeresults | eval _raw="x", tenx_compact_raw="~(x" | %s | stats count' % definition)
		if error:
			self.logger.warning("tenxreplay: the %s macro does not run (%s); the previous one is kept", name, error)
			return []
		self._rest(self._ns('configs/conf-macros/%s' % urllib.parse.quote(name, safe='')), {'definition': definition})
		return [name]

	def _write(self, replay, not_in_text, last_seen, narrowing, units=None, cov=None, failed=(), now=None,
			   settings=None, nocarrier=None, tx_extract=None, renamed=(), label_read=None, label_clear=None):
		try:
			existing = dict((e['name'], e.get('content', {})) for e in
				self._rest(self._ns('configs/conf-%s?count=0' % CONF)).get('entry', []))
		except urllib.error.HTTPError:
			existing = {}
		had = dict((k, str(v)) for k, v in (existing.get(builder.RETIRED_STANZA) or {}).items()
				   if k.startswith(builder.UNIT_PREFIX))
		changed = self._write_label_read(builder.LABEL_READ_MACRO, label_read) if label_read is not None else []
		changed += self._write_label_read(builder.LABEL_CLEAR_MACRO, label_clear) if label_clear is not None else []
		# Units first: a tenx_replay.conf stanza tells the search rewrite that its unit exists.
		changed += self._write_units(units or {}, keep=set(builder.unit_macro(st) for st in failed), retired=had,
									now=now, settings=settings)
		changed += self._write_retired(had, dict((k, str(v)) for k, v in self.retired.items()),
									   builder.RETIRED_STANZA in existing)
		cov = cov or {}
		current = self._rest(self._ns('configs/conf-macros/%s' % urllib.parse.quote(MACRO, safe='')))
		definition = current.get('entry', [{}])[0].get('content', {}).get('definition')
		if definition != replay.spl():
			self._rest(self._ns('configs/conf-macros/%s' % urllib.parse.quote(MACRO, safe='')), {'definition': replay.spl()})
			changed.append(MACRO)
		changed += self._write_plan(existing.get(builder.PLAN_STANZA), replay.selection)
		if tx_extract is not None:
			changed += self._write_tx_extract(tx_extract)
		# The names a sample found are kept only in tenx-extract, so a sample counts once it is written there.
		sampled = builder.SAMPLED_STANZA in existing
		if getattr(self, 'sampled_pairs', None) is not None and not getattr(self, 'tx_extract_failed', False):
			try:
				self._write_sampled(existing.get(builder.SAMPLED_STANZA), self.sampled_pairs, now or time.time())
				sampled = True
			except Exception as e:
				self.logger.warning("tenxreplay: could not record the sampled pairs (%s); the next run samples them again", e)
		if getattr(self, 'counted', None) is not None:
			self._write_counted((existing.get(builder.SAMPLED_STANZA) or {}).get(builder.COUNTED_KEY), sampled,
								now or time.time())
		infos = self._recorded_infos(replay, units or {}, failed)
		for st, info in infos.items():
			seen = cov.get(st)
			want = {'computed_fields': ','.join(info['computed']), 'aliased_fields': ','.join(info['aliased']),
					'masked_at_index_time': ', '.join(info.get('masking', [])),
					'sources': builder.listed_value(seen['sources']) if seen else builder.sources_value(info['sources']),
					'last_seen': str(last_seen[st]), builder.LEFT_OUT_KEY: self._left_out(st, replay, units or {})}
			if seen:
				want.update(hosts=builder.listed_value(seen['hosts']), indexes=builder.listed_value(seen['indexes']),
							unit='' if st in failed else builder.unit_macro(st))
				# The unit's size, which keeps the search rewrite's chain of units within Splunk's command limit.
				want[builder.COMMANDS_KEY] = ('' if st in failed or st not in (units or {}) else
											  str(builder.top_level_commands(units[st].spl())))
			have = existing.get(st)
			# Kept once set: the events indexed under the sourcetype stay searchable after this time range.
			if st in renamed or (have or {}).get(builder.RENAMED_KEY) == '1':
				want[builder.RENAMED_KEY] = '1'
			if have is None:
				self._rest(self._ns('configs/conf-%s' % CONF), dict(want, name=st))
				changed.append(st)
				self.rewrite_changed.append(st)
			elif any(have.get(k, '') != v for k, v in want.items()):
				moved = any(k in want and have.get(k, '') != want[k] for k in ('indexes', 'unit', builder.LEFT_OUT_KEY,
																			   builder.COMMANDS_KEY, builder.RENAMED_KEY))
				self._rest(self._ns('configs/conf-%s/%s' % (CONF, urllib.parse.quote(st, safe=''))), want)
				changed.append(st)
				if moved:
					self.rewrite_changed.append(st)
		if nocarrier is not None:
			moved = self._write_nocarrier(existing.get(builder.NOCARRIER_STANZA), nocarrier)
			changed += moved
			self.rewrite_changed += moved
		want = ','.join(not_in_text)
		have = existing.get(builder.NARROWING_STANZA)
		if not narrowing:
			# No compact event carries tenx_sourcetype: no list, so with field_narrowing = true no
			# field comparison restricts the prefilter.
			if have is not None:
				self._rest(self._ns('configs/conf-%s/%s' % (CONF, urllib.parse.quote(builder.NARROWING_STANZA, safe=''))),
						   method='DELETE')
				changed.append('-' + builder.NARROWING_STANZA)
		elif have is None:
			self._rest(self._ns('configs/conf-%s' % CONF), {'name': builder.NARROWING_STANZA, 'fields_not_in_text': want})
			changed.append(builder.NARROWING_STANZA)
		elif have.get('fields_not_in_text', '') != want:
			self._rest(self._ns('configs/conf-%s/%s' % (CONF, urllib.parse.quote(builder.NARROWING_STANZA, safe=''))),
				{'fields_not_in_text': want})
			changed.append(builder.NARROWING_STANZA)
		for st in existing:
			if st not in infos and st not in ('default', builder.NARROWING_STANZA, builder.RETIRED_STANZA,
															  builder.NOCARRIER_STANZA, builder.PLAN_STANZA, builder.SAMPLED_STANZA):
				self._rest(self._ns('configs/conf-%s/%s' % (CONF, urllib.parse.quote(st, safe=''))), method='DELETE')
				changed.append('-' + st)
				self.rewrite_changed.append('-' + st)
		return changed

	@staticmethod
	def _recorded_infos(replay, units, failed=()):
		"""
		{original sourcetype: what its tenx_replay.conf stanza records} for every sourcetype the macro
		replays or that has a unit (or a unit that did not run): the macro's own entry where it has one,
		else the unit's.
		"""
		infos = dict((st, info) for st in units for s, info in units[st].per_sourcetype.items() if s == st)
		for st in failed:
			infos.setdefault(st, {'stanzas': [], 'aliases': 0, 'calculated': 0, 'lookups': 0, 'computed': [], 'aliased': [],
								  'masking': [], 'sources': [], 'warnings': ['its unit does not run']})
		infos.update(replay.per_sourcetype)
		return infos

	@staticmethod
	def _left_out(st, replay, units):
		"""The LEFT_OUT_KEY value of `st` (tenx_replay_builder.left_out_value)."""
		return builder.left_out_value(st in replay.per_sourcetype, getattr(units.get(st), 'replays_nothing', False))

	def _recompile_alerts(self):
		"""
		Dispatches "Recompile Compiled Alerts" when this run changed what the search rewrite chooses
		for an index, so a compiled alert on that index gets the new text now instead of at the
		next scheduled run (every 15 minutes). Returns whether it dispatched.
		"""
		if not (self.apply and self.rewrite_changed):
			return False
		changed, self.rewrite_changed = self.rewrite_changed, []
		try:
			self._rest(self._ns('saved/searches/%s/dispatch' % urllib.parse.quote(RECOMPILE_SEARCH, safe='')), {})
		except Exception as e:
			self.logger.warning("tenxreplay: the replay record changed (%s) but '%s' could not be dispatched (%s); "
								"compiled alerts get the new text at its next scheduled run", changed[:20],
								RECOMPILE_SEARCH, e)
			return False
		self.dispatched += changed
		self.logger.info("tenxreplay: the replay record changed (%s); dispatched '%s'", changed[:20], RECOMPILE_SEARCH)
		return True

	def _whole_read(self):
		"""True when a rebuild over compact events of every index time completed here ([tenx:sampled] WHOLE_READ_KEY)."""
		try:
			return bool(self._sampled_record().get(WHOLE_READ_KEY))
		except Exception:
			return False

	def _built_by_this(self):
		"""True when the last rebuild was made by this code ([tenx:sampled] BUILDER_KEY)."""
		return self._sampled_record().get(BUILDER_KEY) == BUILDER

	def _record_rebuild(self, now, whole):
		"""Records in [tenx:sampled] the code that made this rebuild and, when `whole`, that it read every index time."""
		want = {BUILDER_KEY: BUILDER}
		if whole:
			want[WHOLE_READ_KEY] = '%d' % int(now)
		try:
			have = dict((e.get('name'), e.get('content') or {})
						for e in self._rest(self._ns('configs/conf-%s?count=0' % CONF)).get('entry', []))
			if builder.SAMPLED_STANZA not in have:
				self._rest(self._ns('configs/conf-%s' % CONF), dict(want, name=builder.SAMPLED_STANZA))
			elif whole or have[builder.SAMPLED_STANZA].get(BUILDER_KEY) != BUILDER:
				self._rest(self._ns('configs/conf-%s/%s' % (CONF, urllib.parse.quote(builder.SAMPLED_STANZA, safe=''))), want)
		except Exception as e:
			self.logger.warning("tenxreplay: could not record this rebuild (%s); the next run rebuilds", e)

	def _covered(self):
		try:
			entries = self._rest(self._ns('configs/conf-%s?count=0' % CONF)).get('entry', [])
		except urllib.error.HTTPError:
			return {}
		return dict((e['name'], dict((k, str(e.get('content', {}).get(k, '') or ''))
									 for k in ('sources', 'hosts', 'indexes', 'last_seen')))
					for e in entries if e['name'] not in ('default', builder.NARROWING_STANZA, builder.RETIRED_STANZA,
														  builder.NOCARRIER_STANZA, builder.PLAN_STANZA, builder.SAMPLED_STANZA))

	def generate(self):
		self.rewrite_changed, self.dispatched = [], []
		self.sampled_pairs, self.tx_extract_failed, self.counted = None, False, None
		earliest, latest = self._time_range()
		self.index_range = None
		first = False
		if self.by_index_time:
			# The time range selects by index time; every event date is read.
			self.index_range, (earliest, latest) = (earliest, latest), ALL_TIME
			# No replay recorded yet (a new install, or one that replaced the app's local files): the rebuild reads
			# every compact event, whenever it was indexed, so those indexed before the range get fields too. Once
			# such a rebuild completed with no original sourcetype to record, the next runs read their own range.
			first = not self._covered() and not self._whole_read()
			if first and not self.only_new:
				self.index_range = None
		if self.only_new:
			try:
				rows = self._present(earliest, latest)
				seen = [(r[0], r[1]) for r in rows]
				covered = self._covered()
				new = builder.uncovered(seen, covered) + builder.uncovered_values(rows, covered)
				built = self._built_by_this()
				if self.apply:
					self._check_indexes(rows)
					self._recompile_alerts()
			except Exception as e:
				self.logger.exception("tenxreplay: the coverage check failed")
				self.error_exit(e, "tenxreplay: could not check what the replay covers (%s); nothing was written." % e)
				return
			if not new and not first and built:
				yield {'sourcetype': '', 'written': 'indexes recorded' if self.dispatched else 'no change',
					   'checked': len(seen), 'recompile_dispatched': 'yes' if self.dispatched else 'no',
					   'warnings': ['every original sourcetype and source in this time range is covered']}
				return
			self.logger.info("tenxreplay: not covered %s, built by this version: %s; rebuilding over %s", new[:20], built,
							 'all time' if first else self.lookback)
			if first:
				self.index_range = None
			elif self.index_range is not None:
				self.index_range = (self.lookback, None)
			else:
				earliest, latest = self.lookback, None
		now = time.time()
		state = None
		if self.skip_unchanged and self.apply and not self.only_new and not self.full:
			try:
				state = self._state(earliest, latest, now)
				if state is not None and self._sampled_record().get(STATE_KEY) == self._state_digest(state):
					yield {'sourcetype': '', 'written': 'no change', 'recompile_dispatched': 'no',
						   'warnings': ['nothing a rebuild reads has changed since the last rebuild']}
					return
			except Exception as e:
				self.logger.warning("tenxreplay: could not read whether anything changed (%s); rebuilding", e)
				state = None
		try:
			config = self._config()
			settings = builder.replay_settings(config)
			recorded = self._covered()
			covered, expired = builder.expire_covered(recorded, now, settings['replay_expire_days'])
			if expired:
				# A sourcetype that still has compact events, of any date, keeps its replay and unit.
				counts = dict((r[0], r[3]) for r in self._present(*ALL_TIME, sourcetypes=expired, all_time=True))
				covered, expired = builder.keep_present(recorded, covered, expired, counts, now)
			if expired:
				self.logger.warning("tenxreplay: no compact event carried %s for more than replay_expire_days = %d days; "
									"their replay is removed", builder._listed(expired), settings['replay_expire_days'])
			rows = self._present(earliest, latest)
			# A sourcetype the replay does not cover yet has its sources, hosts and indexes read over
			# all time, so its unit (the search rewrite) has the source:: and
			# host:: rules of its older events too; afterwards each rebuild adds what it sees.
			first = sorted(set(r[0] for r in rows if builder.usable_sourcetype(r[0])) - set(covered))
			if first and (self.index_range is not None or (earliest, latest) != ALL_TIME):
				rows += [r[:3] + (0,) + r[4:] for r in self._present(*ALL_TIME, sourcetypes=first, all_time=True)]
			present = [tuple(p) + (0,) * (4 - len(p)) for p in
					   builder.keep_covered([r[:4] for r in rows], covered)]
			cov = builder.coverage(rows, covered)
			# indexes holding carrier events: seen now, or recorded for a sourcetype (a list that is *
			# names none, and that sourcetype is chained for every index anyway)
			carrier_ix = set(r[4] for r in rows if len(r) > 4 and r[4])
			for value in cov.values():
				if value['indexes'] is not builder.ALL:
					carrier_ix |= set(value['indexes'])
			compact_ix = self._compact_indexes(earliest, latest)
			sampled, began = self._sample_state()
			nocarrier = builder.nocarrier_value(compact_ix, carrier_ix)
			stanzas = self._stanzas()
			lookups = self._lookup_fields()
			transforms = self._transforms()
			named = builder.rule_field_names(stanzas, [p[0] for p in present if builder.usable_sourcetype(p[0])],
											 transforms, lookups)
			keep_all, keep, keep_by_st = self._indexed_fields(
				earliest, latest, named, groups=[(r[0], r[4]) for r in rows if r[3]], indexes=set(compact_ix) | carrier_ix,
				sampled=sampled, began=began, now=now, record=self._count_record(), whole=self.full)
			not_raw = self._indexed_value_false()
			renamed = self._renamed(earliest, latest)
			typed, whole, clear = self._typed(stanzas)
		except Exception as e:
			self.logger.exception("tenxreplay: reading the configuration failed")
			self.error_exit(e, "tenxreplay: could not read the instance's configuration (%s); nothing was written." % e)
			return
		last_seen = builder.last_seen_of(present, covered, now)
		replay = builder.build_capped(stanzas, present, lookups, keep, settings, last_seen, transforms=transforms,
									  keep_by_sourcetype=keep_by_st, select=True, recorded=cov, typed=typed, whole=whole)
		# Every covered sourcetype gets a unit, including those the macro's size limits leave out of it:
		# their units are what the search rewrite replays them with.
		unit_sts = builder.unit_sourcetypes(present, last_seen, settings)
		units, failed, rejected = {}, set(), {}
		if unit_sts:
			# Check every rule against this Splunk before writing, so one rule it cannot run
			# is left out (and named in the log) instead of failing every `tx` search.
			try:
				bad_lookups = self._lookup_problems()
				replay = builder.build_capped(stanzas, present, lookups, keep, settings, last_seen,
											  bad_lookups=bad_lookups, transforms=transforms, keep_by_sourcetype=keep_by_st,
											  select=True, recorded=cov, typed=typed, whole=whole)
				units = builder.build_units(stanzas, cov, unit_sts, lookups, keep, settings,
											bad_lookups=bad_lookups, transforms=transforms, keep_by_sourcetype=keep_by_st,
												typed=typed, whole=whole)
				rejected = builder.failing_rules(builder.all_rules(replay, units), self._dry_run)
				if rejected:
					replay = builder.build_capped(stanzas, present, lookups, keep, settings, last_seen,
												  rejected=rejected, bad_lookups=bad_lookups, transforms=transforms,
												  keep_by_sourcetype=keep_by_st, select=True, recorded=cov, typed=typed, whole=whole)
					units = builder.build_units(stanzas, cov, unit_sts, lookups, keep, settings,
												rejected=rejected, bad_lookups=bad_lookups, transforms=transforms,
												keep_by_sourcetype=keep_by_st, typed=typed, whole=whole)
				error = self._dry_run(builder.macro_dry_run(replay))
				bad_units = {} if error else builder.failing_units(units, self._dry_run, settings['replay_max_macro_chars'] or 262144)
			except Exception as e:
				self.logger.exception("tenxreplay: checking the rules against Splunk failed")
				self.error_exit(e, "tenxreplay: could not check the rules against Splunk (%s); nothing was written." % e)
				return
			# A unit that does not run is left out alone: the others, the full macro and every
			# stanza (with its sources, hosts and indexes) are still written. Its stanza says
			# `unit =` (blank), so the search rewrite runs `tenx-replay` for a search that needs
			# it (tenx_replay_builder.rewrite_replay), and its previous unit, if any, is kept.
			for st, why in sorted(bad_units.items()):
				self.logger.warning("tenxreplay: the unit of %s does not run (%s); it is not written, and the search "
									"rewrite runs %s where that sourcetype is needed", st, why, MACRO)
				units.pop(st, None)
				failed.add(st)
			if not error:
				self.logger.info("tenxreplay: %d rules checked against Splunk, %d refused, %d lookups not runnable by "
								 "every user; the generated macro and %d units ran cleanly on made-up events",
								 len(builder.all_rules(replay, units)), len(rejected), len(bad_lookups), len(units))
			if error:
				self.logger.error("tenxreplay: the generated macro does not run: %s", error)
				self.error_exit(RuntimeError(error), "tenxreplay: the generated macro does not run (%s); the "
								"previous macros are kept and nothing was written." % error)
				return
		if expired:
			replay.warnings.insert(0, 'expired after replay_expire_days = %d: %s' % (settings['replay_expire_days'], builder._listed(expired)))
		for note in replay.warnings + [w for st in sorted(units) for w in units[st].warnings if 'replays nothing' in w]:
			self.logger.warning("tenxreplay: %s", note)
		for st, info in sorted(replay.per_sourcetype.items()):
			if info.get('masking'):
				self.logger.warning("tenxreplay: original sourcetype %s is masked at index time (%s); its compact events "
									"hold those values unmasked", st, ', '.join(info['masking']))
		not_in_text = builder.fields_not_in_text(stanzas, transforms, lookups, keep_all, not_raw)
		computed = set()
		for info in self._recorded_infos(replay, units, failed).values():
			computed.update(info.get('computed', ()), info.get('aliased', ()))
		label_sts = builder.label_sourcetypes(stanzas)
		label_read = builder.label_read_definition(label_sts, builder.compact_index_read_as_typed(
			stanzas, [p[:3] for p in present], label_sts, transforms, lookups))
		written = []
		if self.apply:
			try:
				written = self._write(replay, not_in_text, last_seen, builder.narrowing_wanted(config, replay), units, cov,
									  failed, now, settings, nocarrier, builder.tx_extract(keep_all, computed), renamed,
									  label_read,
									  builder.label_clear_definition(clear))
			except Exception as e:
				self.logger.exception("tenxreplay: writing the macro failed")
				self._recompile_alerts()
				self.error_exit(e, "tenxreplay: could not write the %s macro (%s)." % (MACRO, e))
				return
			self._record_rebuild(now, self.by_index_time and self.index_range is None)
			self._recompile_alerts()
			if state is not None:
				self._record_state(state, digest([sorted(map(list, rejected)), sorted(failed), bool(self.tx_extract_failed)]))
		self.logger.info("tenxreplay: %d sourcetypes, %d steps, written %s, warnings %s",
			len(replay.per_sourcetype), len(replay.steps), written, replay.warnings)
		events = {}
		for st, _, _, count in present:
			events[st] = events.get(st, 0) + count
		for st, info in sorted(self._recorded_infos(replay, units, failed).items()):
			row = {
				'sourcetype': st,
				'compact_events': events.get(st, 0),
				'stanzas': info['stanzas'],
				'aliases': info['aliases'],
				'calculated_fields': info['calculated'],
				'lookups': info['lookups'],
				'computed_fields': info['computed'],
				'masked_at_index_time': info.get('masking', []),
				'warnings': info['warnings'] + replay.warnings,
				'kept_indexed_fields': sorted(set(keep) | set(keep_by_st.get(st, ()))),
				'fields_not_in_text': len(not_in_text),
				'macro_chars': len(replay.spl()),
				'unit': builder.unit_macro(st),
				'unit_chars': len(units[st].spl()) if st in units else 0,
				'indexes': builder.listed_value(cov.get(st, {}).get('indexes', set())),
				'written': 'yes' if written else ('no change' if self.apply else 'dry run'),
				'recompile_dispatched': 'yes' if self.dispatched else 'no',
				'left_out': self._left_out(st, replay, units),
				'read_as_typed': 'yes' if st in typed else 'no',
			}
			if not self.apply:
				row['definition'] = replay.spl()
				row['unit_definition'] = units[st].spl() if st in units else ''
			yield row
		if not self._recorded_infos(replay, units, failed):
			yield {'sourcetype': '', 'compact_events': 0,
				   'warnings': ['no compact event in this time range carries %s' % builder.CARRIER_FIELD],
				   'written': 'yes' if written else 'no change', 'recompile_dispatched': 'yes' if self.dispatched else 'no'}

dispatch(TenxReplayCommand, sys.argv, sys.stdin, sys.stdout, __name__)
