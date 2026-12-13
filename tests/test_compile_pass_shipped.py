"""
A search Compile Scheduled Searches compiled records the digest of the search its app ships
(default/savedsearches.conf); when the app ships a new text, Recompile Compiled Alerts compiles that text by the
rules of a first compile, and restore puts it back.
"""
import tenx_alert_persist as persist
import tenx_alert_recompile
import tenx_compile_pass as cp
import tenx_recompile_pass

import test_compile_pass as base

APP = 'DA-ESS-ContentUpdate'
FIELD = base.FIELD
NEW = 'index=wineventlog sourcetype=tenx_encoded EventCode=4625'
T0 = 1797000000


def ship(apps, searches, app=APP):
	"""Writes the app's default/savedsearches.conf with these stanzas; a search's new lines become continuations."""
	folder = apps / app / 'default'
	folder.mkdir(parents=True, exist_ok=True)
	text = ''.join('[%s]\ncron_schedule = */5 * * * *\nsearch = %s\n\n' % (name, search.replace('\n', ' \\\n'))
		for name, search in searches.items())
	(folder / 'savedsearches.conf').write_text(text)
	return cp.ShippedSearches(str(apps))


def compiled_once(tmp_path, search=FIELD, **settings):
	splunk = base.Splunk([base.stanza('Logons', search, **settings)])
	shipped = ship(tmp_path, {'Logons': search})
	_, rows = base.run(splunk, shipped=shipped)
	return splunk, rows['Logons']


def recompile(splunk, apps, config=base.REPLAYED, templates=base.TEMPLATES, **kwargs):
	return tenx_alert_recompile.recompile_all(splunk, tenx_alert_recompile.ALL_OWNERS,
		base.compiler_for(config, templates), shipped=cp.ShippedSearches(str(apps)), **kwargs)


def test_a_compile_records_the_digest_of_the_shipped_search_and_compiles_as_it_does_without_it(tmp_path):
	splunk, done = compiled_once(tmp_path)
	plain = base.Splunk([base.stanza('Logons', FIELD)])
	base.run(plain)

	s = splunk.stanzas[0]
	assert done['action'] == cp.COMPILED and s[persist.SHIPPED_KEY] == persist.text_digest(FIELD)
	assert s['search'] == plain.stanzas[0]['search'] and s[persist.ORIGINAL_SEARCH_KEY] == FIELD


def test_an_unchanged_shipped_search_leaves_the_compiled_search_as_it_is(tmp_path):
	splunk, _ = compiled_once(tmp_path)
	before, posts = dict(splunk.stanzas[0]), len(splunk.posts)

	summary = recompile(splunk, tmp_path)

	assert summary['shipped_updated'] == 0 and summary['unchanged'] == 1
	assert splunk.stanzas[0] == before and len(splunk.posts) == posts


def test_a_new_shipped_search_is_compiled_from_its_new_text(tmp_path):
	splunk, _ = compiled_once(tmp_path)
	ship(tmp_path, {'Logons': NEW})

	summary = recompile(splunk, tmp_path)

	s = splunk.stanzas[0]
	assert summary['shipped_updated'] == 1 and summary['updated'] == ['Logons']
	assert s[persist.ORIGINAL_SEARCH_KEY] == NEW and s[persist.SHIPPED_KEY] == persist.text_digest(NEW)
	assert s['search'] == s[persist.COMPILED_SEARCH_KEY] == base.compiler_for().compile(NEW, app=APP).compiled_search
	assert s[persist.AUTO_COMPILE_KEY] == persist.AUTO_APPLIED
	assert recompile(splunk, tmp_path)['shipped_updated'] == 0


def test_a_shipped_search_split_over_lines_is_the_same_text(tmp_path):
	splunk, _ = compiled_once(tmp_path)
	ship(tmp_path, {'Logons': FIELD.replace(' ', '\n    ')})

	assert recompile(splunk, tmp_path)['shipped_updated'] == 0


def test_a_new_shipped_search_the_pass_leaves_runs_as_written_and_a_later_one_is_taken_too(tmp_path):
	splunk, _ = compiled_once(tmp_path)
	ship(tmp_path, {'Logons': base.PLAIN})

	summary = recompile(splunk, tmp_path)

	s = splunk.stanzas[0]
	assert summary['shipped_updated'] == 1
	assert s['search'] == base.PLAIN and s[persist.SHIPPED_KEY] == persist.text_digest(base.PLAIN)
	_, rows = base.run(splunk, shipped=cp.ShippedSearches(str(tmp_path)))
	assert rows['Logons']['action'] == cp.PASSED and s['search'] == base.PLAIN

	ship(tmp_path, {'Logons': NEW})
	_, rows = base.run(splunk, shipped=cp.ShippedSearches(str(tmp_path)))
	assert rows == {}
	assert recompile(splunk, tmp_path)['shipped_updated'] == 1
	assert s[persist.ORIGINAL_SEARCH_KEY] == NEW and s['search'] == s[persist.COMPILED_SEARCH_KEY]


def test_a_new_shipped_search_for_a_person_is_written_and_listed_on_health(tmp_path):
	splunk, _ = compiled_once(tmp_path)
	ship(tmp_path, {'Logons': base.NAMES_COMPACT})

	recompile(splunk, tmp_path)
	_, rows = base.run(splunk, shipped=cp.ShippedSearches(str(tmp_path)))

	assert splunk.stanzas[0]['search'] == base.NAMES_COMPACT
	assert rows['Logons']['action'] == cp.LISTED and splunk.kv[cp.LISTED_KEY]['records'] == 1


def test_a_search_a_person_edited_keeps_the_person_text(tmp_path):
	splunk, _ = compiled_once(tmp_path)
	splunk.stanzas[0]['search'] = 'index=x by hand'
	ship(tmp_path, {'Logons': NEW})

	summary = recompile(splunk, tmp_path)

	assert summary['shipped_updated'] == 0 and summary['drifted'] == 1
	assert splunk.stanzas[0]['search'] == 'index=x by hand'


def test_a_search_compiled_from_a_local_edit_keeps_that_edit(tmp_path):
	splunk = base.Splunk([base.stanza('Logons', FIELD)])
	base.run(splunk, shipped=ship(tmp_path, {'Logons': 'index=wineventlog EventCode=4624 shipped'}))
	compiled = splunk.stanzas[0]['search']
	ship(tmp_path, {'Logons': NEW})

	assert recompile(splunk, tmp_path)['shipped_updated'] == 0 and splunk.stanzas[0]['search'] == compiled


def test_a_private_search_has_no_shipped_search(tmp_path):
	shipped = ship(tmp_path, {'Logons': FIELD})

	assert shipped.text({'name': 'Logons', 'app': APP, 'owner': 'nobody', 'sharing': 'app'}) == FIELD
	assert shipped.text({'name': 'Logons', 'app': APP, 'owner': 'alice', 'sharing': 'user'}) is None
	assert shipped.text({'name': 'Logons', 'app': 'other', 'owner': 'nobody'}) is None
	assert shipped.text({'name': 'Logons', 'app': '..', 'owner': 'nobody'}) is None


def test_a_compile_that_fails_writes_nothing_and_is_tried_again(tmp_path):
	splunk, _ = compiled_once(tmp_path)
	before = dict(splunk.stanzas[0])
	ship(tmp_path, {'Logons': NEW})

	summary = tenx_alert_recompile.recompile_all(splunk, tenx_alert_recompile.ALL_OWNERS, base.Raising(),
		shipped=cp.ShippedSearches(str(tmp_path)))

	assert summary['errors'] == 1 and summary['shipped_updated'] == 0 and splunk.stanzas[0] == before
	assert recompile(splunk, tmp_path)['shipped_updated'] == 1


def test_restore_puts_back_the_search_the_app_ships_now(tmp_path):
	splunk, _ = compiled_once(tmp_path)
	ship(tmp_path, {'Logons': NEW})

	_, rows = cp.restore(splunk, shipped=cp.ShippedSearches(str(tmp_path)))

	s = splunk.stanzas[0]
	assert rows[0]['action'] == cp.RESTORED and s['search'] == NEW
	assert s[persist.AUTO_COMPILE_KEY] == persist.AUTO_OFF and s[persist.SHIPPED_KEY] == persist.text_digest(NEW)
	assert s[persist.ORIGINAL_SEARCH_KEY] == '' and s[persist.COMPILED_SEARCH_KEY] == ''


def test_restore_of_a_shipped_search_written_as_it_is_keeps_it(tmp_path):
	splunk, _ = compiled_once(tmp_path)
	ship(tmp_path, {'Logons': base.PLAIN})
	recompile(splunk, tmp_path)

	_, rows = cp.restore(splunk, shipped=cp.ShippedSearches(str(tmp_path)))

	assert rows[0]['action'] == cp.RESTORED and splunk.stanzas[0]['search'] == base.PLAIN


def test_the_scheduled_recompile_pass_runs_when_the_shipped_search_changes(tmp_path):
	splunk, _ = compiled_once(tmp_path)

	def scheduled(now):
		last = tenx_recompile_pass.LastPass(splunk, base.REPLAYED, started=now, version='1.4.0')
		return recompile(splunk, tmp_path, last_pass=last)

	assert scheduled(T0)['pass'] == 'full'
	assert scheduled(T0 + 900)['pass'] == 'skipped'
	ship(tmp_path, {'Logons': NEW})

	summary = scheduled(T0 + 1800)

	assert summary['pass'] == 'full' and summary['shipped_updated'] == 1


def test_a_restored_search_takes_a_later_shipped_search_as_written(tmp_path):
	splunk, _ = compiled_once(tmp_path)
	cp.restore(splunk, shipped=cp.ShippedSearches(str(tmp_path)))
	s = splunk.stanzas[0]
	assert s['search'] == FIELD and s[persist.SHIPPED_KEY] == persist.text_digest(FIELD)
	assert recompile(splunk, tmp_path)['shipped_updated'] == 0 and s['search'] == FIELD
	ship(tmp_path, {'Logons': NEW})

	summary = recompile(splunk, tmp_path)

	assert summary['shipped_updated'] == 1 and s['search'] == NEW and s[persist.SHIPPED_KEY] == persist.text_digest(NEW)
	assert s[persist.AUTO_COMPILE_KEY] == persist.AUTO_OFF and s[persist.ORIGINAL_SEARCH_KEY] == ''
	assert base.run(splunk, shipped=cp.ShippedSearches(str(tmp_path)))[1] == {}


def test_a_restored_search_a_person_edited_keeps_the_person_text(tmp_path):
	splunk, _ = compiled_once(tmp_path)
	cp.restore(splunk, shipped=cp.ShippedSearches(str(tmp_path)))
	splunk.stanzas[0]['search'] = 'index=x by hand'
	ship(tmp_path, {'Logons': NEW})

	assert recompile(splunk, tmp_path)['shipped_updated'] == 0 and splunk.stanzas[0]['search'] == 'index=x by hand'


def test_a_search_compiled_from_a_local_edit_is_restored_without_the_shipped_digest(tmp_path):
	splunk = base.Splunk([base.stanza('Logons', FIELD)])
	base.run(splunk, shipped=ship(tmp_path, {'Logons': 'index=wineventlog EventCode=4624 shipped'}))

	cp.restore(splunk, shipped=cp.ShippedSearches(str(tmp_path)))

	assert splunk.stanzas[0]['search'] == FIELD and splunk.stanzas[0][persist.SHIPPED_KEY] == ''


def test_the_scheduled_recompile_pass_runs_when_a_restored_search_ships_anew(tmp_path):
	splunk, _ = compiled_once(tmp_path)
	cp.restore(splunk, shipped=cp.ShippedSearches(str(tmp_path)))

	def scheduled(now):
		last = tenx_recompile_pass.LastPass(splunk, base.REPLAYED, started=now, version='1.4.0')
		return recompile(splunk, tmp_path, last_pass=last)

	assert scheduled(T0)['pass'] == 'full'
	assert scheduled(T0 + 900)['pass'] == 'skipped'
	ship(tmp_path, {'Logons': NEW})

	summary = scheduled(T0 + 1800)

	assert summary['pass'] == 'full' and summary['shipped_updated'] == 1 and splunk.stanzas[0]['search'] == NEW
