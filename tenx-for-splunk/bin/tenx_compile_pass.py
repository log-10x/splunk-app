"""
Tenx Compile Pass
=================

One pass of Compile Scheduled Searches (the `tenxcompile` command): compiles the scheduled saved searches of every
app in the app each lives in, so a detection written for the original events runs on compact events with no step
by a person for each search. Scheduling the "Compile Scheduled Searches" saved search, which ships
unscheduled, turns it on.

Searches: each scheduled, enabled saved search visible to the user the pass runs as, in any app, that the app
does not manage yet (no tenx_original_search), whose search calls no `tx`, `tenxsearch` or tenx- macro, and
that is not real-time, an accelerated report, one of this app's own searches (OWN_SEARCHES) or marked
tenx_auto_compile = off. A search the pass compiled and a person edited since is compiled again from its new text.

The pass compiles only a search that can read compact events, and skips (row SKIPPED, the rule in its reason):
- a search of an app that ships with Splunk (splunk_app()), which it does not compile;
- after the compile, a NATIVE, REJECTED or RETRYABLE search whose leading search, with its macros expanded,
  names only indexes that hold no compact events, or only sourcetypes compact events do not have (Scope).
A skipped search is left as written and not listed on Health.

Each other search is compiled as the /tenx-alert endpoint compiles it (tenx_alert_compiler, in the search's app), and:
- NATIVE, clean or flagged only for review codes the pass applies (tenx_alert_persist.auto_applicable): its
  tenx_original_search, tenx_compiled_search, tenx_confirmed_review, tenx_shipped_search (ShippedSearches) and
  tenx_auto_compile = applied are written first, then its search, through the REST endpoints of the saved search's
  app, in the namespace of its own scope (nobody's for a search shared with its app or every app, its owner's for a
  private one; a private copy and a shared search of one name are two searches). The Recompile Compiled Alerts pass
  keeps it current from then on. When the search write fails, the keys are cleared again.
- PASSTHROUGH without a review: left as written (passed).
- NATIVE with another review code, PASSTHROUGH that names or reads compact events, and REJECTED: left as written
  and listed, with the reason, in the record LISTED_KEY of tenx_kv_state, which Health shows.
- RETRYABLE: left for the next pass.

The pass takes the recompile pass's lock (tenx_recompile_pass.PassLock), so the two never write at once, and,
scheduled, ends after listing the searches when nothing it reads changed since its last full pass
(tenx_recompile_pass.LastPass, record RECORD_KEY).

When the app of a search the pass compiled ships a new text for it (tenx_alert_persist.shipped_update), the
Recompile Compiled Alerts pass compiles that text as a first compile does (update_shipped), and this pass leaves the
search to it.

restore() puts tenx_original_search back as the search of every search the pass compiled, or of one named
search, or the text its app ships now when that is new, clears the other keys and sets tenx_auto_compile = off, so
the pass leaves that search as written. A search put back as its app ships it keeps tenx_shipped_search, and
Recompile Compiled Alerts writes a later shipped text as written (tenx_alert_persist.restored_update).
"""

import fnmatch
import logging
import os
import re
import time
import urllib.parse

import tenx_alert_persist as persist
import tenx_alert_recompile
import tenx_kv_intf
import tenx_recompile_pass
import tenx_replay_builder
import tenx_util
from tenx_search_report import read_conf_text
from tenx_alert_compiler import AlertStrategy, COMPILE_FAILED
from tenx_search_builder import ResolvedState, _spl_value

logger = logging.getLogger(__name__)

APP_NAME = 'tenx-for-splunk'
# tenx_kv_state records: the last full pass (LastPass), and the searches it left as written.
RECORD_KEY = 'compile_scheduled'
LISTED_KEY = 'compile_scheduled_listed'
LISTED_MOST = 200
# This app's own saved searches (default/savedsearches.conf).
OWN_SEARCHES = frozenset(['Consume KV', 'Backfill KV', 'Template Store Gap', 'Template Store Integrity',
	'Template Store Writes', 'Recompile Compiled Alerts', 'Compile Scheduled Searches', 'Rebuild Field Replay',
	'Rebuild Field Replay When New', 'Keep Template Answers', 'Labelled Field Check', 'Compact Index Lines',
	'Compact Index Searches Without tx'])
# A call of `tx` or a tenx- macro, or of the tx or a tenx command.
CALLS_TENX = re.compile(r'`\s*(?:tx|tenx-[\w-]+)\s*(?:\([^`]*\))?`|(?:^|[|\[])\s*(?:tx|tenx\w*)\b', re.I)
# The apps that ship with Splunk Enterprise or Splunk Cloud Platform for the platform's own work (monitoring,
# telemetry, diagnostics, agent and data management), whose saved searches the pass skips. The apps where a
# person writes searches (search, launcher) and the content apps (Splunk_SA_CIM, Enterprise Security) are not
# here. The Cloud names include those a Splunk Cloud Platform 10.8.0.2 trial lists.
SPLUNK_APPS = frozenset([
	# Splunk Enterprise
	'dmc', 'introspection_generator_addon', 'learned', 'python_upgrade_readiness_app', 'splunk-dashboard-studio',
	'splunk_archiver', 'splunk_httpinput', 'splunk_instrumentation', 'splunk_internal_metrics',
	'splunk_metrics_workspace', 'splunk_monitoring_console', 'splunk_rapid_diag', 'splunk_secure_gateway',
	'SplunkDeploymentServerConfig',
	# Splunk Cloud Platform
	'audit_trail', 'cloud_administration', 'splunk-data-management', 'splunk-unified-dataset-management',
	'splunk_ingest_actions', 'splunk_instance_monitoring', 'splunkclouduf', 'zzz_cloud_build_defaults'])
# Splunk Cloud Platform installs its managed apps under names with this prefix.
SPLUNK_APP_PREFIXES = ('100-',)
# Indexes no compact event is in, besides the internal ones (a name starting with _).
NO_COMPACT_INDEXES = frozenset(['summary', 'history'])
# Why the pass skipped a search (the reason of a SKIPPED row).
SKIP_APP = 'an app that ships with Splunk'
SKIP_INDEX = 'names only indexes that hold no compact events ({})'
SKIP_SOURCETYPE = 'names only sourcetypes that compact events do not have ({})'

# What the pass did with a search (the `action` of its row).
COMPILED = 'compiled'
WOULD_COMPILE = 'would compile'
PASSED = 'passed'
SKIPPED = 'skipped'
LISTED = 'listed'
RETRY = 'retry'
ERROR = 'error'
RESTORED = 'restored'
KEPT = 'edited by hand, kept'

METADATA_KEYS = (persist.ORIGINAL_SEARCH_KEY, persist.COMPILED_SEARCH_KEY, persist.CONFIRMED_REVIEW_KEY,
	persist.SHIPPED_KEY, persist.AUTO_COMPILE_KEY)
LISTED_FIELDS = ('enableSched', 'disabled', 'auto_summarize', 'dispatch.earliest_time')


def is_true(value):
	"""A Splunk boolean setting."""
	return str(value or '').strip().lower() in ('1', 'true', 't', 'yes', 'y', 'on')


def calls_tenx(search):
	"""Whether a search calls `tx`, `tenxsearch`, a tenx- macro or another of this app's commands."""
	return bool(CALLS_TENX.search(search or ''))


def list_savedsearches(server_connection):
	"""Every savedsearches stanza the pass's user can see, with its owner, app, the settings read here and the app's keys."""
	res = server_connection.get('/servicesNS/-/-/configs/conf-savedsearches', {'count': 0})
	stanzas = []
	for entry in res.get('entry', []) or []:
		acl = entry.get('acl', {}) or {}
		content = entry.get('content', {}) or {}
		stanza = {'name': entry.get('name'), 'owner': acl.get('owner') or 'nobody', 'app': acl.get('app') or APP_NAME,
			'sharing': acl.get('sharing') or '', 'search': content.get('search', '') or ''}
		for key in LISTED_FIELDS + METADATA_KEYS:
			stanza[key] = content.get(key, '') or ''
		stanzas.append(stanza)
	return stanzas


class ShippedSearches:
	"""
	The search an app ships for a saved search shared with its app or every app: the `search` of its stanza in the
	app's default/savedsearches.conf, in the folder that holds this app. None for a private search, or when the
	app ships no such stanza or its file cannot be read. Each app's file is read once.
	"""

	def __init__(self, apps_dir=None):
		self.apps_dir = apps_dir or os.path.dirname(tenx_recompile_pass.apphome)
		self._apps = {}
		self._scope = None

	def _read(self, app):
		path = os.path.join(self.apps_dir, app, 'default', 'savedsearches.conf')
		try:
			with open(path, encoding='utf-8-sig') as f:
				return read_conf_text(f.read())
		except FileNotFoundError:
			return {}
		except (OSError, UnicodeDecodeError) as e:
			logger.warning("The searches {} ships were not read ({}).".format(app, e))
			return {}

	def text(self, stanza):
		app = stanza.get('app') or ''
		if _namespace(stanza) != 'nobody' or not app or app in ('.', '..') or '/' in app or os.sep in app:
			return None
		if app not in self._apps:
			self._apps[app] = self._read(app)
		search = (self._apps[app].get(stanza.get('name')) or {}).get('search') or ''
		return search if search.strip() else None

	def digest(self, stanza):
		"""The SHIPPED_KEY value of a stanza: the digest of the text its app ships, empty when it ships none."""
		text = self.text(stanza)
		return persist.text_digest(text) if text else ''

	def apply(self, server_connection, compiler, stanza, text, lock=None):
		"""update_shipped for the Recompile Compiled Alerts pass, with one Scope for the pass."""
		if self._scope is None:
			builder = getattr(compiler, 'builder', None)
			self._scope = Scope(getattr(builder, 'tenx_config', None), getattr(builder, 'search_manager', None))
		return update_shipped(server_connection, compiler, stanza, text, lock, self._scope)


def source_of(stanza):
	"""The search the pass compiles for a stanza, or None when the pass leaves it alone (see above)."""
	if not is_true(stanza.get('enableSched')) or is_true(stanza.get('disabled')) or is_true(stanza.get('auto_summarize')):
		return None
	if str(stanza.get('dispatch.earliest_time') or '').strip().lower().startswith('rt'):
		return None
	if stanza.get('app') == APP_NAME and stanza.get('name') in OWN_SEARCHES:
		return None
	auto = (stanza.get(persist.AUTO_COMPILE_KEY) or '').strip()
	if auto == persist.AUTO_OFF:
		return None
	if (stanza.get(persist.ORIGINAL_SEARCH_KEY) or '').strip() and not (
			auto == persist.AUTO_APPLIED and persist.is_drifted(stanza)):
		return None
	search = (stanza.get('search') or '').strip()
	if not search or calls_tenx(search):
		return None
	return search


def picker(app=None, names=None):
	"""The stanzas a run by hand is limited to: those of `app`, and whose name matches the wildcard `names`; None for all."""
	if not app and not names:
		return None
	return lambda s: (not app or s.get('app') == app) and (not names or fnmatch.fnmatchcase(s.get('name') or '', names))


def splunk_app(app):
	"""Whether `app` is one of the apps that ship with Splunk (SPLUNK_APPS, SPLUNK_APP_PREFIXES)."""
	app = app or ''
	return app in SPLUNK_APPS or app.startswith(SPLUNK_APP_PREFIXES)


def static_index(name):
	"""Whether an index value (a wildcard allowed) matches only indexes no compact event is in."""
	return name.startswith('_') or name in NO_COMPACT_INDEXES


def named(parsed, specifier, field):
	"""
	The lower-case values a parsed search names for a field, as field=x, field::x or field IN (...): [] for none,
	None when that cannot be told (a negation, field!=x, an OR with a term that does not name it).
	"""
	a, b = parsed.get_passing_specifiers(specifier), parsed.get_passing_values(field)
	if a is None or b is None:
		return None
	return sorted(set(str(v).lower() for v in a + b if str(v)))


def left_as_written(build):
	"""Whether the compile leaves a search nested in another as written: it built, and reads no compact events."""
	return (build is not None and build.state == ResolvedState.SUCCESS and not build.engaged
		and not getattr(build, 'nested_engaged', False))


class Scope:
	"""
	Whether a search can read compact events, from the indexes and sourcetypes its leading search names once the
	compile expanded its macros (BuildResult.leading). An internal index (a name starting with _), summary and
	history hold none. Where the field replay has a record (tenx_replay.conf, in the config as
	tenx_util.REPLAY_COVERAGE), an index it lists for compact events, a registered compact sourcetype
	(tenx_source_types, and tenx_encoded) and an original sourcetype it lists can hold them, and for any other
	index or sourcetype a search names one tstats over all time looks for compact events there (once a pass). The
	record's list of indexes whose compact events carry no tenx_sourcetype covers only the rebuild's time range;
	the tstats finds older ones. Without a record, only the internal indexes, summary and history count.
	A search stays in scope when it names no index and no sourcetype, names a wildcard (other than _*), a negation,
	tenx_sourcetype or a name the parser cannot read, when a compact source is registered (sourcetypes only), when
	the tstats does not finish, and when a search nested in it is one the compile changes.
	"""

	def __init__(self, tenx_config, manager=None):
		config = tenx_config or {}
		coverage = config.get(tenx_util.REPLAY_COVERAGE)
		self.recorded = isinstance(coverage, dict) and bool(coverage)
		self.indexes, self.sourcetypes = set(), set()
		for name, stanza in (coverage.items() if self.recorded else ()):
			usable = tenx_replay_builder.usable_sourcetype(name)
			if usable:
				self.sourcetypes.add(name.lower())
			if usable or name == tenx_replay_builder.NOCARRIER_STANZA:
				listed = tenx_replay_builder.parse_listed((stanza or {}).get('indexes', '') if isinstance(stanza, dict) else '')
				if listed is not tenx_replay_builder.ALL:
					self.indexes |= set(ix.lower() for ix in listed)
		compact = set(t for t in config.get('tenx_source_types') or [] if t) | {'tenx_encoded'}
		self.sourcetypes |= set(t.lower() for t in compact)
		self.sources = [s for s in config.get('tenx_sources') or [] if s]
		# Compact events in a tstats where clause; one indexed under its original sourcetype carries tenx_sourcetype.
		renamed = set(config.get(tenx_util.RENAMED_SOURCE_TYPES) or [])
		self.compact = ' OR '.join(['sourcetype=%s' % _spl_value(t) for t in sorted(compact - renamed)]
			+ ['source=%s' % _spl_value(s) for s in self.sources] + ['tenx_sourcetype=*'])
		self.manager = manager
		self.found = {}

	def holds_compact(self, field, values):
		"""Whether compact events of any date are in the indexes or sourcetypes `values`; None when not told."""
		where = ' OR '.join('%s=%s' % (field, _spl_value(v)) for v in values)
		probe = '| tstats count where %s(%s) (%s) by %s' % ('' if field == 'index' else 'index=* ', where, self.compact, field)
		if probe not in self.found:
			run = getattr(self.manager, 'run_probe', None)
			rows = run(probe, '0', 'now') if run is not None else None
			self.found[probe] = None if rows is None else bool(rows)
		return self.found[probe]

	def none_compact(self, field, values, static=lambda value: False):
		"""Whether no value of `values` (index or sourcetype, lower case) can hold compact events."""
		rest = [v for v in values if not static(v)]
		if not rest:
			return True
		known = self.indexes if field == 'index' else self.sourcetypes
		if not self.recorded or any('*' in v or v in known for v in rest):
			return False
		return self.holds_compact(field, rest) is False

	def skip_reason(self, build):
		"""The reason a search is out of scope (SKIP_INDEX, SKIP_SOURCETYPE), or '' when it can read compact events."""
		parsed = getattr(build, 'leading', None)
		if parsed is None:
			return ''
		if not all(left_as_written(b) for b in list(build.leading_subsearches) + list(build.nested)):
			return ''
		indexes = named(parsed, 'index_specifier', 'index')
		if indexes and self.none_compact('index', indexes, static_index):
			return SKIP_INDEX.format(', '.join(indexes))
		if self.sources or parsed.get_passing_values('tenx_sourcetype') != []:
			return ''
		sourcetypes = named(parsed, 'sourcetype_specifier', 'sourcetype')
		if sourcetypes and self.none_compact('sourcetype', sourcetypes):
			return SKIP_SOURCETYPE.format(', '.join(sourcetypes))
		return ''


def listed(stanzas):
	"""(rows, searches) of the stanzas the pass compiles: what LastPass digests."""
	picked = [(s, source_of(s)) for s in stanzas if not splunk_app(s.get('app'))]
	picked = [(s, src) for s, src in picked if src is not None]
	rows = sorted([str(s.get(k, '') or '') for k in ('name', 'owner', 'sharing', 'app', 'search') + METADATA_KEYS]
		for s, _ in picked)
	return rows, [src for _, src in picked]


def last_pass(server_connection, tenx_config, started=None, version=None):
	"""The LastPass of this pass."""
	return tenx_recompile_pass.LastPass(server_connection, tenx_config, started, version, record_key=RECORD_KEY,
		listed=listed)


def _cleared(auto=''):
	return dict([(k, '') for k in METADATA_KEYS[:-1]] + [(persist.AUTO_COMPILE_KEY, auto)])


def _namespace(stanza):
	"""The owner of the namespace of the stanza's own scope: nobody for a shared search, its owner for a private one."""
	return tenx_alert_recompile.namespace_owner(stanza['owner'], stanza.get('sharing'))


def _search_url(stanza):
	return tenx_alert_recompile.saved_searches_base_url(_namespace(stanza), stanza['app']) + '/' + urllib.parse.quote(
		stanza['name'], safe='')


def _conf_url(stanza):
	return tenx_alert_recompile.conf_savedsearches_url(_namespace(stanza), stanza['name'], stanza['app'])


def write_compiled(server_connection, stanza, result, shipped=''):
	"""Writes the keys, then the compiled search; when the search write fails, clears the keys and raises."""
	confirmed = persist.confirmation(result) if result.needs_review else ''
	server_connection.post(_conf_url(stanza), persist.build_tenx_metadata(
		result.original_search, result.compiled_search, confirmed, persist.AUTO_APPLIED, shipped or ''))
	try:
		server_connection.post(_search_url(stanza), {'search': result.compiled_search})
	except Exception:
		try:
			server_connection.post(_conf_url(stanza), _cleared())
		except Exception as e:
			logger.warning("The keys of {} ({}, {}) were not cleared ({}).".format(stanza['name'], stanza['app'],
				stanza['owner'], e))
		raise


def row(stanza, action, strategy='', reason='', codes=()):
	"""One result row of the pass."""
	return {'app': stanza.get('app', ''), 'owner': stanza.get('owner', ''), 'sharing': stanza.get('sharing', ''),
		'name': stanza.get('name', ''), 'strategy': strategy, 'action': action, 'reason': reason or '', 'review_codes': ','.join(codes)}


def compile_one(server_connection, compiler, stanza, source, dry_run=False, lock=None, scope=None, shipped=''):
	"""
	Compiles one search and acts on the result (see above); returns its row. scope (Scope) skips a search that cannot
	read compact events; shipped is written as SHIPPED_KEY. Raises LockLost from lock.renew().
	"""
	try:
		result = compiler.compile(source, app=stanza['app'])
	except Exception as e:
		logger.warning("Compile Scheduled Searches: {} ({}, {}) not compiled - {!r}".format(
			stanza['name'], stanza['app'], stanza['owner'], e), exc_info=1)
		return row(stanza, ERROR, reason=COMPILE_FAILED)
	strategy, codes = result.strategy.name, result.review_codes
	skip = scope.skip_reason(getattr(result, 'build', None)) if scope is not None and result.strategy != AlertStrategy.PASSTHROUGH else ''
	if skip:
		return row(stanza, SKIPPED, strategy, skip)
	if result.strategy == AlertStrategy.RETRYABLE:
		return row(stanza, RETRY, strategy, result.reason, codes)
	if result.strategy == AlertStrategy.PASSTHROUGH and not result.needs_review:
		return row(stanza, PASSED, strategy, result.reason, codes)
	if result.strategy != AlertStrategy.NATIVE or not persist.auto_applicable(result):
		return row(stanza, LISTED, strategy, result.reason, codes)
	if dry_run:
		return row(stanza, WOULD_COMPILE, strategy, result.reason, codes)
	if lock is not None:
		lock.renew()
	try:
		write_compiled(server_connection, stanza, result, shipped)
	except Exception as e:
		logger.warning("Compile Scheduled Searches: {} ({}, {}) not written - {}".format(
			stanza['name'], stanza['app'], stanza['owner'], e))
		return row(stanza, ERROR, strategy, 'not written: {}'.format(e), codes)
	return row(stanza, COMPILED, strategy, result.reason, codes)


def update_shipped(server_connection, compiler, stanza, text, lock=None, scope=None):
	"""
	Compiles `text`, the new search the app of a compiled search ships (persist.shipped_update), as compile_one does.
	A compile the pass does not write leaves `text` as the search, with SHIPPED_KEY its digest, and this pass then
	compiles it as a search edited by hand. A compile to retry, or one that fails, writes nothing. Returns the row.
	"""
	shipped = persist.text_digest(text)
	done = compile_one(server_connection, compiler, stanza, text, lock=lock, scope=scope, shipped=shipped)
	if done['action'] in (COMPILED, RETRY, ERROR):
		return done
	if lock is not None:
		lock.renew()
	try:
		server_connection.post(_search_url(stanza), {'search': text})
		server_connection.post(_conf_url(stanza), {persist.SHIPPED_KEY: shipped})
	except Exception as e:
		logger.warning("Recompile Compiled Alerts: the search {} ships for {} ({}) was not written - {}".format(
			stanza['app'], stanza['name'], stanza['owner'], e))
		return dict(done, action=ERROR, reason='not written: {}'.format(e))
	return done


def record_listed(server_connection, rows, now):
	"""Stores the searches the pass left as written (LISTED_KEY of tenx_kv_state) for Health; a failure is logged."""
	left = [r for r in rows if r['action'] == LISTED]
	state = tenx_kv_intf.TenxKVInterface(collection_name=tenx_recompile_pass.STATE_COLLECTION,
		server_connection=server_connection, owner='nobody', app_name=APP_NAME)
	searches = ['{} / {} ({}): {}'.format(r['app'], r['name'], r['strategy'], r['reason']) for r in left[:LISTED_MOST]]
	if not state.save_batch([{state.KV_KEY: LISTED_KEY, 'updated': int(now), 'records': len(left), 'searches': searches}]):
		logger.warning("Compile Scheduled Searches: the list of searches left as written was not stored.")


def compile_scheduled(server_connection, compiler, last=None, lock=None, dry_run=False, now=None, pick=None,
		shipped=None):
	"""
	One pass (see above). Returns (summary, rows): summary['pass'] is 'full', 'skipped' (nothing changed, `last`),
	'busy' (the lock is another pass's), 'stopped' (the lock was lost) or 'dry run' (nothing written). pick (picker())
	limits the pass to some searches; such a pass records nothing in tenx_kv_state. shipped (ShippedSearches) gives
	the text each app ships.
	"""
	now = time.time() if now is None else now
	summary = {'pass': 'dry run' if dry_run else 'full', 'note': ''}
	rows = []
	if not dry_run and lock is not None and not lock.take():
		summary['pass'], summary['note'] = 'busy', lock.why
		return summary, rows
	try:
		stanzas = list_savedsearches(server_connection)
		if pick is not None:
			stanzas, last = [s for s in stanzas if pick(s)], None
		if not dry_run and last is not None and last.unchanged(stanzas):
			summary['pass'], summary['note'] = 'skipped', last.why
			return summary, rows
		builder = getattr(compiler, 'builder', None)
		manager = getattr(builder, 'search_manager', None)
		probes = tenx_recompile_pass.PassProbes(manager, share=True) if manager is not None else None
		if probes is not None:
			builder.search_manager = probes
		scope = Scope(getattr(builder, 'tenx_config', None), getattr(builder, 'search_manager', None))
		try:
			for stanza in stanzas:
				source = source_of(stanza)
				if source is None:
					continue
				if splunk_app(stanza.get('app')):
					rows.append(row(stanza, SKIPPED, reason=SKIP_APP))
					continue
				if shipped is not None and persist.shipped_update(stanza, shipped.text(stanza)) is not None:
					continue
				rows.append(compile_one(server_connection, compiler, stanza, source, dry_run,
					None if dry_run else lock, scope, shipped.digest(stanza) if shipped is not None else ''))
		except tenx_recompile_pass.LockLost as e:
			summary['pass'], summary['note'] = 'stopped', str(e)
			return summary, rows
		finally:
			if probes is not None:
				builder.search_manager = manager
		if dry_run:
			return summary, rows
		if pick is None:
			record_listed(server_connection, rows, now)
		settled = not any(r['action'] in (RETRY, ERROR) for r in rows) and not (probes and probes.unfinished)
		if last is not None and settled:
			wrote = any(r['action'] == COMPILED for r in rows)
			last.record(list_savedsearches(server_connection) if wrote else stanzas)
		return summary, rows
	finally:
		if lock is not None and not dry_run:
			lock.release()


def restore(server_connection, name=None, app=None, lock=None, pick=None, shipped=None):
	"""
	Puts tenx_original_search back as the search of every search the pass compiled (those pick() keeps, when given),
	or of the managed searches named `name` (in `app` when given), clears the other keys and sets
	tenx_auto_compile = off. Where its app ships a new text for it (shipped, ShippedSearches), that text is put back,
	and a search put back as its app ships it keeps SHIPPED_KEY. A search edited by hand since it was compiled keeps
	its text. Returns (summary, rows).
	"""
	summary = {'pass': 'restore', 'note': ''}
	rows = []
	if lock is not None and not lock.take():
		summary['pass'], summary['note'] = 'busy', lock.why
		return summary, rows
	try:
		for stanza in list_savedsearches(server_connection):
			auto = (stanza.get(persist.AUTO_COMPILE_KEY) or '').strip()
			original = (stanza.get(persist.ORIGINAL_SEARCH_KEY) or '').strip()
			if name is None:
				if auto != persist.AUTO_APPLIED or (pick is not None and not pick(stanza)):
					continue
			elif stanza['name'] != name or (app and stanza['app'] != app) or not (original or auto == persist.AUTO_APPLIED):
				continue
			if lock is not None:
				lock.renew()
			live = (stanza.get('search') or '').strip()
			action = RESTORED
			as_shipped = persist.written_as_shipped(stanza)
			back = persist.shipped_update(stanza, shipped.text(stanza) if shipped is not None else None)
			back = (back or (live if as_shipped else original)).strip()
			keys = _cleared(persist.AUTO_OFF)
			try:
				if back and live != back:
					if persist.is_drifted(stanza) and not as_shipped:
						action = KEPT
					else:
						server_connection.post(_search_url(stanza), {'search': back})
				if action == RESTORED and back and shipped is not None and persist.text_digest(back) == shipped.digest(stanza):
					keys[persist.SHIPPED_KEY] = persist.text_digest(back)
				server_connection.post(_conf_url(stanza), keys)
			except Exception as e:
				logger.warning("Compile Scheduled Searches: {} ({}, {}) not restored - {}".format(
					stanza['name'], stanza['app'], stanza['owner'], e))
				rows.append(row(stanza, ERROR, reason='not restored: {}'.format(e)))
				continue
			rows.append(row(stanza, action))
	except tenx_recompile_pass.LockLost as e:
		summary['pass'], summary['note'] = 'stopped', str(e)
	finally:
		if lock is not None:
			lock.release()
	return summary, rows
