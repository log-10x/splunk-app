"""
Tenx Alert Recompile
====================

Keeps compiled alerts current. A compiled alert selects compact events by the template hashes
that matched its words when it was compiled, so a template that appears later (a new log
statement after a deploy) is not selected until the alert is compiled again. This module
recompiles every alert the app manages from the search as the user wrote it, and rewrites an
alert only when its compiled search changed.

It is used by the /tenx-alert endpoint (the Compile Alert view's "Recompile all managed
alerts") for the calling user's alerts, and by the `tenxrecompile` command, which the
"Recompile Compiled Alerts" saved search runs on a schedule for every user's alerts.

Every write goes to the namespace of the alert's own scope (namespace_owner): its owner's for a private alert,
so it stays private to the user who created it, and nobody's for one shared with its app or with every app, in
the app that holds it, so the shared alert itself changes; an alert in another app keeps that app's macros.
"""

import logging
import urllib.parse
import urllib.error

import tenx_alert_persist
import tenx_recompile_pass

logger = logging.getLogger(__name__)

APP_NAME = 'tenx-for-splunk'

# Owner value that lists every user's objects the caller can see.
ALL_OWNERS = '-'


# The acl.sharing values of a saved search shared with its app or with every app.
SHARED = ('app', 'global')


def namespace_owner(owner, sharing):
	"""The owner of the namespace a saved search is written through: nobody when it is shared, else its owner."""
	return 'nobody' if str(sharing or '').strip().lower() in SHARED else owner


def saved_search_namespace(server_connection, owner, name, app=APP_NAME):
	"""
	(owner, app) of the namespace the saved search `name` that `owner` sees in `app` is written through: nobody's
	and the app that holds it for a shared one, else (owner, app), which is also where a new one is created.
	"""
	try:
		res = server_connection.get(saved_searches_base_url(owner, app) + '/' + urllib.parse.quote(name, safe=''))
	except urllib.error.HTTPError as e:
		if e.code == 404:
			return owner, app
		raise
	for entry in (res or {}).get('entry', []) or []:
		if entry.get('name') == name:
			acl = entry.get('acl', {}) or {}
			if namespace_owner(owner, acl.get('sharing')) != owner:
				return 'nobody', acl.get('app') or app
	return owner, app


def saved_searches_base_url(owner, app=APP_NAME):
	"""The saved/searches collection in an app's namespace for the given owner."""
	return '/servicesNS/' + urllib.parse.quote(owner, safe='') + '/' + urllib.parse.quote(app, safe='') + '/saved/searches'


def conf_savedsearches_url(owner, name, app=APP_NAME):
	"""
	The raw conf-editing endpoint for one savedsearches stanza. Unlike saved/searches, it
	accepts arbitrary keys, which is how the search as written is stored.
	"""
	return ('/servicesNS/' + urllib.parse.quote(owner, safe='') + '/' + urllib.parse.quote(app, safe='') +
		'/configs/conf-savedsearches/' + urllib.parse.quote(name, safe=''))


def write_tenx_metadata(server_connection, owner, name, original_search, compiled_search, confirmed=None, app=APP_NAME):
	"""Stores the search as written, the compiled fingerprint and, when given, the confirmed review on an existing stanza."""
	server_connection.post(
		conf_savedsearches_url(owner, name, app),
		tenx_alert_persist.build_tenx_metadata(original_search, compiled_search, confirmed))


def write_saved_search(server_connection, owner, name, data, app=APP_NAME):
	"""
	Updates the saved search, or creates it when the stanza does not exist yet. `data` must not
	contain 'name'. Returns 'created' or 'updated'.
	"""
	base_url = saved_searches_base_url(owner, app)

	try:
		server_connection.post(base_url + '/' + urllib.parse.quote(name, safe=''), data)
		return 'updated'
	except urllib.error.HTTPError as e:
		if e.code != 404:
			raise

		create_data = dict(data)
		create_data['name'] = name
		server_connection.post(base_url, create_data)
		return 'created'


def list_managed_savedsearches(server_connection, owner, shipped=None):
	"""
	The savedsearches stanzas visible to `owner` (ALL_OWNERS for every user) that the compiler may manage:
	every one of this app, and one of another app that holds a search as written (a detection compiled
	where it lives) or that the restore of Compile Scheduled Searches put back as its app ships it (SHIPPED_KEY).
	Each comes with its owner, its app and the custom keys that saved/searches hides, and,
	with shipped (tenx_compile_pass.ShippedSearches) on one that records SHIPPED_KEY, SHIPPED_NOW.
	"""
	url = '/servicesNS/' + owner + '/-/configs/conf-savedsearches'
	res = server_connection.get(url, {'count': 0})

	stanzas = []

	for entry in res.get('entry', []) or []:
		acl = entry.get('acl', {}) or {}
		content = entry.get('content', {}) or {}
		app = acl.get('app') or APP_NAME

		if app != APP_NAME and not (content.get(tenx_alert_persist.ORIGINAL_SEARCH_KEY)
				or content.get(tenx_alert_persist.SHIPPED_KEY)):
			continue

		stanzas.append({
			'name': entry.get('name'),
			'owner': acl.get('owner') or owner,
			'sharing': acl.get('sharing') or '',
			'app': app,
			'search': content.get('search', ''),
			tenx_alert_persist.ORIGINAL_SEARCH_KEY: content.get(tenx_alert_persist.ORIGINAL_SEARCH_KEY, ''),
			tenx_alert_persist.COMPILED_SEARCH_KEY: content.get(tenx_alert_persist.COMPILED_SEARCH_KEY, ''),
			tenx_alert_persist.CONFIRMED_REVIEW_KEY: content.get(tenx_alert_persist.CONFIRMED_REVIEW_KEY, ''),
			tenx_alert_persist.AUTO_COMPILE_KEY: content.get(tenx_alert_persist.AUTO_COMPILE_KEY, ''),
			tenx_alert_persist.SHIPPED_KEY: content.get(tenx_alert_persist.SHIPPED_KEY, ''),
		})
		if shipped is not None and stanzas[-1][tenx_alert_persist.SHIPPED_KEY]:
			stanzas[-1][tenx_recompile_pass.SHIPPED_NOW] = shipped.digest(stanzas[-1])

	return stanzas


def recompile_all(server_connection, owner, compiler, migrate_legacy=True, last_pass=None, share=True, kept=None,
		lock=None, shipped=None):
	"""
	Recompiles every managed saved search visible to `owner` from its search as written,
	applying only results whose compiled form changed and that are clean, or need only the review
	its owner confirmed for the same search (tenx_alert_persist.CONFIRMED_REVIEW_KEY), or, on a search the
	Compile Scheduled Searches pass compiled, only the review that pass applies (tenx_alert_persist.auto_applicable).
	A result with a review reason not confirmed is counted `needs_review` and not applied; one to retry (`skipped`) or
	rejected (`rejected`) is not touched, nor an alert a person has edited by hand (counted as `drifted`).

	migrate_legacy=False leaves `| tenxsearch` saved searches alone: the scheduled pass only
	refreshes alerts already compiled through the app, and converting a saved search is left
	to a person pressing "Recompile all managed alerts".

	First, an alert compiled before 1.2.2 whose stored search still begins with the `search`
	command that kept it from finding anything is rewritten without it (counted as `repaired`,
	see tenx_alert_persist.repaired_search), whether or not its compile needs review: the scheduled
	pass, every 15 minutes, repairs those alerts after an upgrade with nobody pressing a button.

	last_pass (tenx_recompile_pass.LastPass, the scheduled pass only): the pass ends after listing the
	alerts when nothing it reads changed since the last pass that completed (`pass` = 'skipped'), and a
	pass that completes with every alert settled is recorded there.

	share: each lookup term and the timestamp formats are read once in the pass, or answered from
	`kept` (tenx_recompile_pass.KeptAnswers), and the answer serves every alert that asks again
	(tenx_recompile_pass.PassProbes); the summary counts them.

	lock (tenx_recompile_pass.PassLock): the pass runs only when it takes the lock, before it lists the
	alerts (`pass` = 'busy' otherwise), and stops before a write once the lock is lost (`pass` = 'stopped').

	shipped (tenx_compile_pass.ShippedSearches): a search the Compile Scheduled Searches pass compiled whose app
	ships a new text for it (tenx_alert_persist.shipped_update) is compiled from that text as that pass compiles a
	search the first time (shipped.apply), and counted `shipped_updated`, or `skipped` or `errors`. A search that pass's
	restore put back as its app ships it takes a new shipped text as written (tenx_alert_persist.restored_update).
	"""
	summary = {'examined': 0, 'repaired': 0, 'recompiled': 0, 'migrated': 0, 'shipped_updated': 0, 'unchanged': 0,
		'needs_review': 0, 'skipped': 0, 'rejected': 0, 'drifted': 0, 'errors': 0, 'updated': [], 'pass': 'full',
		'template_reads': 0, 'answers_shared': 0, 'answers_kept': 0}
	if lock is not None and not lock.take():
		logger.info("Recompile pass not run: {}.".format(lock.why))
		summary['pass'], summary['note'] = 'busy', lock.why
		return summary
	try:
		return _locked_pass(server_connection, owner, compiler, migrate_legacy, last_pass, share, kept, lock, summary,
			shipped)
	finally:
		if lock is not None:
			lock.release()


def _locked_pass(server_connection, owner, compiler, migrate_legacy, last_pass, share, kept, lock, summary, shipped=None):
	"""recompile_all once it has taken the lock."""
	stanzas = list_managed_savedsearches(server_connection, owner, shipped)

	if last_pass is not None:
		skip = last_pass.unchanged(stanzas)
		logger.info("Recompile pass {}: {}.".format('skipped' if skip else 'runs', last_pass.why))
		if skip:
			summary['pass'] = 'skipped'
			return summary

	builder = getattr(compiler, 'builder', None)
	manager = getattr(builder, 'search_manager', None)
	probes = tenx_recompile_pass.PassProbes(manager, share, kept) if manager is not None else None
	if probes is not None:
		builder.search_manager = probes
	try:
		_recompile_stanzas(server_connection, compiler, stanzas, summary, migrate_legacy, lock, shipped)
	except tenx_recompile_pass.LockLost as e:
		logger.warning("Recompile pass stopped: {}.".format(e))
		summary['pass'] = 'stopped'
		return summary
	finally:
		if probes is not None:
			builder.search_manager = manager
			summary.update(probes.counts)

	if last_pass is not None and not (summary['errors'] or summary['skipped'] or (probes and probes.unfinished)):
		last_pass.record(list_managed_savedsearches(server_connection, owner, shipped) if summary['updated'] else stanzas)

	return summary


def _write_restored(server_connection, stanza, text, summary, lock=None):
	"""Writes the new shipped text of a restored search as written, then its SHIPPED_KEY; counts into summary."""
	name, app = stanza['name'], stanza.get('app') or APP_NAME
	ns_owner = namespace_owner(stanza['owner'], stanza.get('sharing'))
	if lock is not None:
		lock.renew()
	try:
		write_saved_search(server_connection, ns_owner, name, {'search': text}, app)
		server_connection.post(conf_savedsearches_url(ns_owner, name, app),
			{tenx_alert_persist.SHIPPED_KEY: tenx_alert_persist.text_digest(text)})
	except Exception as e:
		logger.warning("The search {} ships for {} ({}) was not written - {}".format(app, name, stanza['owner'], e))
		summary['errors'] += 1
		return
	logger.info("Recompile pass: {} ships a new search for {} ({}), written as it is.".format(app, name, stanza['owner']))
	summary['shipped_updated'] += 1
	summary['updated'].append(name)


def _recompile_stanzas(server_connection, compiler, stanzas, summary, migrate_legacy, lock=None, shipped=None):
	"""recompile_all's loop over the listed stanzas; counts into summary. Raises LockLost from lock.renew()."""
	for stanza in stanzas:
		restored = tenx_alert_persist.restored_update(stanza, shipped.text(stanza)) if shipped is not None else None

		if restored is not None:
			_write_restored(server_connection, stanza, restored, summary, lock)
			continue

		source = tenx_alert_persist.recompile_source(stanza)

		if source is None:
			continue

		is_legacy = tenx_alert_persist.is_legacy_tenxsearch(stanza)

		if is_legacy and not migrate_legacy:
			continue

		summary['examined'] += 1
		name = stanza['name']
		stanza_owner = stanza['owner']
		stanza_app = stanza.get('app') or APP_NAME
		ns_owner = namespace_owner(stanza_owner, stanza.get('sharing'))

		update = tenx_alert_persist.shipped_update(stanza, shipped.text(stanza)) if shipped is not None else None

		if update is not None:
			done = shipped.apply(server_connection, compiler, stanza, update, lock)
			logger.info("Recompile pass: {} ships a new search for {} ({}): {}".format(stanza_app, name, stanza_owner, done))
			key = {'retry': 'skipped', 'error': 'errors'}.get(done['action'], 'shipped_updated')
			summary[key] += 1
			if key == 'shipped_updated':
				summary['updated'].append(name)
			continue

		if tenx_alert_persist.is_drifted(stanza):
			summary['drifted'] += 1
			continue

		repaired = tenx_alert_persist.repaired_search(stanza)

		if repaired is not None:
			if lock is not None:
				lock.renew()
			try:
				write_tenx_metadata(server_connection, ns_owner, name, source, repaired, app=stanza_app)
				write_saved_search(server_connection, ns_owner, name, {'search': repaired}, stanza_app)
			except Exception as e:
				logger.warning("Repair failed for {} ({}) - {}".format(name, stanza_owner, e))
				summary['errors'] += 1
				continue
			stanza = dict(stanza, search=repaired)
			stanza[tenx_alert_persist.COMPILED_SEARCH_KEY] = repaired
			summary['repaired'] += 1
			summary['updated'].append(name)

		try:
			result = compiler.compile(source, app=stanza_app)
			confirmed = tenx_alert_persist.confirmed_codes(
				stanza.get(tenx_alert_persist.CONFIRMED_REVIEW_KEY), source)
			# A search the Compile Scheduled Searches pass compiled takes the review that pass applies.
			auto = (stanza.get(tenx_alert_persist.AUTO_COMPILE_KEY) == tenx_alert_persist.AUTO_APPLIED
				and tenx_alert_persist.auto_applicable(result))
			decision = tenx_alert_persist.decide(result, confirm=auto, confirmed=confirmed)

			if decision.action != tenx_alert_persist.APPLY:
				summary[{tenx_alert_persist.REVIEW: 'needs_review', tenx_alert_persist.REJECT: 'rejected'}.get(
					decision.action, 'skipped')] += 1
				continue

			# Hashes are sorted, so an unchanged template set gives the identical string.
			if result.compiled_search == stanza['search']:
				summary['unchanged'] += 1
				continue

			if lock is not None:
				lock.renew()
			# The metadata first: for a legacy alert the search as written lives only in the
			# body about to be replaced, so a failed search write must not lose it.
			write_tenx_metadata(server_connection, ns_owner, name, result.original_search, result.compiled_search,
				(tenx_alert_persist.confirmation(result) if result.needs_review else '') if auto else None, app=stanza_app)
			write_saved_search(server_connection, ns_owner, name, {'search': result.compiled_search}, stanza_app)

			summary['migrated' if is_legacy else 'recompiled'] += 1
			if name not in summary['updated']:
				summary['updated'].append(name)
		except tenx_recompile_pass.LockLost:
			raise
		except Exception as e:
			logger.warning("Recompile failed for {} ({}) - {}".format(name, stanza_owner, e))
			summary['errors'] += 1
