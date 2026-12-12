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

Each is compiled as the /tenx-alert endpoint compiles it (tenx_alert_compiler, in the search's app), and:
- NATIVE, clean or flagged only for review codes the pass applies (tenx_alert_persist.auto_applicable): its
  tenx_original_search, tenx_compiled_search, tenx_confirmed_review and tenx_auto_compile = applied are written
  first, then its search, through the REST endpoints of the saved search's app and owner. The Recompile Compiled
  Alerts pass keeps it current from then on. When the search write fails, the four keys are cleared again.
- PASSTHROUGH without a review: left as written (passed).
- NATIVE with another review code, PASSTHROUGH that names or reads compact events, and REJECTED: left as written
  and listed, with the reason, in the record LISTED_KEY of tenx_kv_state, which Health shows.
- RETRYABLE: left for the next pass.

The pass takes the recompile pass's lock (tenx_recompile_pass.PassLock), so the two never write at once, and,
scheduled, ends after listing the searches when nothing it reads changed since its last full pass
(tenx_recompile_pass.LastPass, record RECORD_KEY).

restore() puts tenx_original_search back as the search of every search the pass compiled, or of one named
search, clears the other three keys and sets tenx_auto_compile = off, so the pass leaves that search as written.
"""

import fnmatch
import logging
import re
import time
import urllib.parse

import tenx_alert_persist as persist
import tenx_alert_recompile
import tenx_kv_intf
import tenx_recompile_pass
from tenx_alert_compiler import AlertStrategy

logger = logging.getLogger(__name__)

APP_NAME = 'tenx-for-splunk'
# tenx_kv_state records: the last full pass (LastPass), and the searches it left as written.
RECORD_KEY = 'compile_scheduled'
LISTED_KEY = 'compile_scheduled_listed'
LISTED_MOST = 200
# This app's own saved searches (default/savedsearches.conf).
OWN_SEARCHES = frozenset(['Consume KV', 'Backfill KV', 'Template Store Gap', 'Template Store Integrity',
	'Template Store Writes', 'Recompile Compiled Alerts', 'Compile Scheduled Searches', 'Rebuild Field Replay',
	'Rebuild Field Replay When New', 'Keep Template Answers'])
# A call of `tx` or a tenx- macro, or of the tx or a tenx command.
CALLS_TENX = re.compile(r'`\s*(?:tx|tenx-[\w-]+)\s*(?:\([^`]*\))?`|(?:^|[|\[])\s*(?:tx|tenx\w*)\b', re.I)

# What the pass did with a search (the `action` of its row).
COMPILED = 'compiled'
WOULD_COMPILE = 'would compile'
PASSED = 'passed'
LISTED = 'listed'
RETRY = 'retry'
ERROR = 'error'
RESTORED = 'restored'
KEPT = 'edited by hand, kept'

METADATA_KEYS = (persist.ORIGINAL_SEARCH_KEY, persist.COMPILED_SEARCH_KEY, persist.CONFIRMED_REVIEW_KEY,
	persist.AUTO_COMPILE_KEY)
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
			'search': content.get('search', '') or ''}
		for key in LISTED_FIELDS + METADATA_KEYS:
			stanza[key] = content.get(key, '') or ''
		stanzas.append(stanza)
	return stanzas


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


def listed(stanzas):
	"""(rows, searches) of the stanzas the pass compiles: what LastPass digests."""
	picked = [(s, source_of(s)) for s in stanzas]
	picked = [(s, src) for s, src in picked if src is not None]
	rows = sorted([str(s.get(k, '') or '') for k in ('name', 'owner', 'app', 'search') + METADATA_KEYS] for s, _ in picked)
	return rows, [src for _, src in picked]


def last_pass(server_connection, tenx_config, started=None, version=None):
	"""The LastPass of this pass."""
	return tenx_recompile_pass.LastPass(server_connection, tenx_config, started, version, record_key=RECORD_KEY,
		listed=listed)


def _cleared(auto=''):
	return dict([(k, '') for k in METADATA_KEYS[:-1]] + [(persist.AUTO_COMPILE_KEY, auto)])


def _search_url(stanza):
	return tenx_alert_recompile.saved_searches_base_url(stanza['owner'], stanza['app']) + '/' + urllib.parse.quote(
		stanza['name'], safe='')


def _conf_url(stanza):
	return tenx_alert_recompile.conf_savedsearches_url(stanza['owner'], stanza['name'], stanza['app'])


def write_compiled(server_connection, stanza, result):
	"""Writes the four keys, then the compiled search; when the search write fails, clears the keys and raises."""
	confirmed = persist.confirmation(result) if result.needs_review else ''
	server_connection.post(_conf_url(stanza), persist.build_tenx_metadata(
		result.original_search, result.compiled_search, confirmed, persist.AUTO_APPLIED))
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
	return {'app': stanza.get('app', ''), 'owner': stanza.get('owner', ''), 'name': stanza.get('name', ''),
		'strategy': strategy, 'action': action, 'reason': reason or '', 'review_codes': ','.join(codes)}


def compile_one(server_connection, compiler, stanza, source, dry_run=False, lock=None):
	"""Compiles one search and acts on the result (see above); returns its row. Raises LockLost from lock.renew()."""
	try:
		result = compiler.compile(source, app=stanza['app'])
	except Exception as e:
		return row(stanza, ERROR, reason=str(e))
	strategy, codes = result.strategy.name, result.review_codes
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
		write_compiled(server_connection, stanza, result)
	except Exception as e:
		logger.warning("Compile Scheduled Searches: {} ({}, {}) not written - {}".format(
			stanza['name'], stanza['app'], stanza['owner'], e))
		return row(stanza, ERROR, strategy, 'not written: {}'.format(e), codes)
	return row(stanza, COMPILED, strategy, result.reason, codes)


def record_listed(server_connection, rows, now):
	"""Stores the searches the pass left as written (LISTED_KEY of tenx_kv_state) for Health; a failure is logged."""
	left = [r for r in rows if r['action'] == LISTED]
	state = tenx_kv_intf.TenxKVInterface(collection_name=tenx_recompile_pass.STATE_COLLECTION,
		server_connection=server_connection, owner='nobody', app_name=APP_NAME)
	searches = ['{} / {} ({}): {}'.format(r['app'], r['name'], r['strategy'], r['reason']) for r in left[:LISTED_MOST]]
	if not state.save_batch([{state.KV_KEY: LISTED_KEY, 'updated': int(now), 'records': len(left), 'searches': searches}]):
		logger.warning("Compile Scheduled Searches: the list of searches left as written was not stored.")


def compile_scheduled(server_connection, compiler, last=None, lock=None, dry_run=False, now=None, pick=None):
	"""
	One pass (see above). Returns (summary, rows): summary['pass'] is 'full', 'skipped' (nothing changed, `last`),
	'busy' (the lock is another pass's), 'stopped' (the lock was lost) or 'dry run' (nothing written). pick (picker())
	limits the pass to some searches; such a pass records nothing in tenx_kv_state.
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
		try:
			for stanza in stanzas:
				source = source_of(stanza)
				if source is not None:
					rows.append(compile_one(server_connection, compiler, stanza, source, dry_run,
						None if dry_run else lock))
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


def restore(server_connection, name=None, app=None, lock=None, pick=None):
	"""
	Puts tenx_original_search back as the search of every search the pass compiled (those pick() keeps, when given),
	or of the managed searches named `name` (in `app` when given), clears the other three keys and sets
	tenx_auto_compile = off. A search edited by hand since it was compiled keeps its text. Returns (summary, rows).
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
			try:
				if original and live != original:
					if persist.is_drifted(stanza):
						action = KEPT
					else:
						server_connection.post(_search_url(stanza), {'search': original})
				server_connection.post(_conf_url(stanza), _cleared(persist.AUTO_OFF))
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
