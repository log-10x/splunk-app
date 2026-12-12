"""
Compile Scheduled Searches (tenx_compile_pass, the `tenxcompile` command): the scheduled saved searches of every app
are compiled in the app each lives in, written only when the compile is clean or flagged only for the review codes
the pass applies, kept current by the recompile pass, and put back as written by its restore.
"""
import configparser
import json
import os
import urllib.error
import urllib.parse

import pytest

import tenx_alert_persist as persist
import tenx_alert_recompile
import tenx_compile_pass as cp
import tenx_search_builder
from tenx_alert_compiler import COMPILE_FAILED, TenxAlertCompiler
from support.local_search_manager import CsvTemplateStore, LocalSearchManager

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'tenx-for-splunk'))
BASE = {
	'tenx_source_types': ['tenx_encoded'], 'tenx_sources': [], 'dml_source_type': 'tenx_dml_pure',
	'timestamp_placeholder': '__TENX_TS__', 'variable_separator': '$',
	'tenx_extraction_name': 'REPORT-tenx', 'tenx_extraction': 'tenx-hash-vars-extraction',
}
# Compact events of index wineventlog carry their original sourcetype, which the field replay covers.
REPLAYED = dict(BASE, tenx_replay={'WinEventLog': {'indexes': 'wineventlog'}})
NOT_REPLAYED = dict(BASE, tenx_replay={})
TEMPLATES = [('h_cart1', 'cartstore get item $'), ('h_other', 'nothing to see $')]
NEWER = TEMPLATES + [('h_cart2', 'cartstore quota exceeded for $')]

FIELD = 'index=wineventlog sourcetype=tenx_encoded EventCode=4624'
NEGATED = 'index=wineventlog sourcetype=tenx_encoded cartstore NOT ignored'
NAMES_COMPACT = 'sourcetype=tenx_* cartstore'
PLAIN = 'index=main error'


def compiler_for(config=REPLAYED, templates=TEMPLATES):
	return TenxAlertCompiler(tenx_search_builder.TenxSearchBuilder(
		server_connection=None, tenx_config=config, search_manager=LocalSearchManager(CsvTemplateStore(templates))))


def stanza(name, search, app='DA-ESS-ContentUpdate', owner='nobody', **settings):
	s = {'name': name, 'search': search, 'app': app, 'owner': owner, 'enableSched': '1', 'disabled': '0'}
	s.update(settings)
	return s


class Splunk:
	"""The savedsearches listing of every app, the two write endpoints of a saved search, and tenx_kv_state."""

	def __init__(self, stanzas, fail_search_write=False):
		self.user = 'splunk-system-user'
		self.stanzas = stanzas
		self.posts = []
		self.kv = {}
		self.fail_search_write = fail_search_write

	def find(self, url):
		# A shared stanza is found through nobody's namespace only, a private one through its owner's only.
		for s in self.stanzas:
			owner = tenx_alert_recompile.namespace_owner(s['owner'], s.get('sharing'))
			ns = '/servicesNS/%s/%s/' % (urllib.parse.quote(owner, safe=''), urllib.parse.quote(s['app'], safe=''))
			name = urllib.parse.quote(s['name'], safe='')
			if url.startswith(ns) and (url.endswith('/saved/searches/' + name) or url.endswith('/conf-savedsearches/' + name)):
				return s
		raise urllib.error.HTTPError(url, 404, 'Not Found', {}, None)

	def get(self, url, params=None):
		if '/storage/collections/data/tenx_kv_state/' in url:
			key = urllib.parse.unquote(url.rsplit('/', 1)[1])
			if key not in self.kv:
				raise urllib.error.HTTPError(url, 404, 'Not Found', {}, None)
			return dict(self.kv[key])
		if url.endswith('/configs/conf-savedsearches'):
			return {'entry': [{'name': s['name'], 'acl': {'owner': s['owner'], 'app': s['app'], 'sharing': s.get('sharing', '')},
				'content': dict((k, v) for k, v in s.items() if k not in ('name', 'owner', 'app', 'sharing'))}
				for s in self.stanzas]}
		return {'entry': []}

	def post(self, url, data):
		if url.endswith('/tenx_kv_state/batch_save'):
			for record in json.loads(data):
				self.kv[record['_key']] = record
			return {}
		self.posts.append((url, dict(data)))
		s = self.find(url)
		if '/saved/searches/' in url:
			if self.fail_search_write:
				raise urllib.error.HTTPError(url, 403, 'Forbidden', {}, None)
			s['search'] = data['search']
		else:
			s.update(data)
		return {}


def run(splunk, config=REPLAYED, templates=TEMPLATES, **kwargs):
	summary, rows = cp.compile_scheduled(splunk, compiler_for(config, templates), now=1797000000, **kwargs)
	return summary, dict((r['name'], r) for r in rows)


def test_a_compile_flagged_for_field_conditions_the_replay_serves_is_written_in_its_own_app_and_owner():
	splunk = Splunk([stanza('Logons', FIELD, owner='nobody')])
	result = compiler_for().compile(FIELD, app='DA-ESS-ContentUpdate')
	assert result.review_codes == ('field_condition', 'no_keywords') and result.replayed

	summary, rows = run(splunk)

	assert summary['pass'] == 'full' and rows['Logons']['action'] == cp.COMPILED
	s = splunk.stanzas[0]
	assert s['search'] == result.compiled_search
	assert s[persist.ORIGINAL_SEARCH_KEY] == FIELD and s[persist.COMPILED_SEARCH_KEY] == result.compiled_search
	assert s[persist.AUTO_COMPILE_KEY] == persist.AUTO_APPLIED
	assert persist.confirmed_codes(s[persist.CONFIRMED_REVIEW_KEY], FIELD) == {'field_condition', 'no_keywords'}
	# the keys first, then the search, both in the saved search's own app and owner
	(first, _), (second, _) = splunk.posts
	assert first == '/servicesNS/nobody/DA-ESS-ContentUpdate/configs/conf-savedsearches/Logons'
	assert second == '/servicesNS/nobody/DA-ESS-ContentUpdate/saved/searches/Logons'


def test_a_field_condition_without_the_field_replay_is_left_for_a_person():
	splunk = Splunk([stanza('Logons', FIELD)])

	_, rows = run(splunk, config=NOT_REPLAYED)

	assert rows['Logons']['action'] == cp.LISTED and 'field_condition' in rows['Logons']['review_codes']
	assert splunk.posts == [] and splunk.stanzas[0]['search'] == FIELD


def test_a_compile_flagged_for_its_cost_only_is_written_without_the_replay():
	splunk = Splunk([stanza('Cart', NEGATED)])

	_, rows = run(splunk, config=NOT_REPLAYED)

	assert rows['Cart']['action'] == cp.COMPILED and rows['Cart']['review_codes'] == 'not'


def test_a_search_that_runs_as_written_is_left_and_one_naming_compact_events_is_listed():
	splunk = Splunk([stanza('Plain', PLAIN), stanza('Wild', NAMES_COMPACT)])

	_, rows = run(splunk)

	assert rows['Plain']['action'] == cp.PASSED and rows['Plain']['strategy'] == 'PASSTHROUGH'
	assert rows['Wild']['action'] == cp.LISTED and rows['Wild']['review_codes'] == 'names_compact'
	assert splunk.posts == []
	listed = splunk.kv[cp.LISTED_KEY]
	assert listed['records'] == 1 and listed['searches'][0].startswith('DA-ESS-ContentUpdate / Wild (PASSTHROUGH): ')


@pytest.mark.parametrize('settings', [
	{'enableSched': '0'}, {'disabled': '1'}, {'auto_summarize': '1'}, {'dispatch.earliest_time': 'rt-5m'},
	{persist.AUTO_COMPILE_KEY: persist.AUTO_OFF},
	{persist.ORIGINAL_SEARCH_KEY: FIELD, persist.COMPILED_SEARCH_KEY: 'x', 'search': 'x'},
	{'search': FIELD + ' | `tx` x'}, {'search': '| tx ' + FIELD}, {'search': FIELD + ' | `tenx-inflate`'},
	{'search': '| tenxsearch searchstring="x"'}, {'app': 'tenx-for-splunk', 'name': 'Template Store Gap'},
])
def test_searches_the_pass_leaves_alone(settings):
	s = stanza('Logons', FIELD)
	s.update(settings)
	splunk = Splunk([s])

	_, rows = run(splunk)

	assert rows == {} and splunk.posts == []


def test_own_searches_are_the_app_saved_searches():
	conf = configparser.RawConfigParser(strict=False, interpolation=None)
	conf.read(os.path.join(ROOT, 'default', 'savedsearches.conf'))
	assert set(conf.sections()) == cp.OWN_SEARCHES


@pytest.mark.parametrize('search, calls', [
	('index=a `tx` error', True), ('index=a ` tx ` error', True), ('| tx index=a error', True),
	('index=a [| tx index=b x | fields host]', True), ('index=a | `tenx-inflate`', True),
	('index=a | `tenx-message("x")`', True), ('| tenxsearch searchstring="x"', True),
	('index=a | txn', False), ('index=a tx', False), ('index=a | `wineventlog_security`', False),
])
def test_calls_tenx(search, calls):
	assert cp.calls_tenx(search) is calls


def test_a_search_write_refused_clears_the_keys_again():
	splunk = Splunk([stanza('Logons', FIELD)], fail_search_write=True)

	_, rows = run(splunk)

	assert rows['Logons']['action'] == cp.ERROR
	s = splunk.stanzas[0]
	assert s['search'] == FIELD and all(s[k] == '' for k in cp.METADATA_KEYS)
	assert cp.source_of(s) == FIELD


def test_a_dry_run_writes_nothing():
	splunk = Splunk([stanza('Logons', FIELD)])

	summary, rows = run(splunk, dry_run=True)

	assert summary['pass'] == 'dry run' and rows['Logons']['action'] == cp.WOULD_COMPILE
	assert splunk.posts == [] and splunk.kv == {}


class Busy:
	why = 'another recompile pass is running'

	def take(self):
		return False


def test_the_pass_does_not_run_while_another_holds_the_lock():
	splunk = Splunk([stanza('Logons', FIELD)])

	summary, rows = run(splunk, lock=Busy())

	assert summary['pass'] == 'busy' and rows == {} and splunk.posts == []


def test_a_compiled_search_is_left_to_the_recompile_pass_which_applies_the_same_review():
	splunk = Splunk([stanza('Logons', FIELD), stanza('Cart', 'index=wineventlog sourcetype=tenx_encoded cartstore EventCode=4624')])
	run(splunk)
	assert all(s[persist.AUTO_COMPILE_KEY] == persist.AUTO_APPLIED for s in splunk.stanzas)

	_, rows = run(splunk, templates=NEWER)
	assert rows == {}

	summary = tenx_alert_recompile.recompile_all(splunk, tenx_alert_recompile.ALL_OWNERS, compiler_for(templates=NEWER))

	assert summary['recompiled'] == 1 and summary['needs_review'] == 0
	assert '"~h_cart2"' in splunk.stanzas[1]['search']


def test_the_recompile_pass_holds_a_person_compile_flagged_for_a_reason_not_confirmed():
	result = compiler_for().compile(FIELD)
	splunk = Splunk([stanza('Logons', result.compiled_search, app='tenx-for-splunk', owner='alice', **{
		persist.ORIGINAL_SEARCH_KEY: FIELD, persist.COMPILED_SEARCH_KEY: result.compiled_search})])

	summary = tenx_alert_recompile.recompile_all(splunk, tenx_alert_recompile.ALL_OWNERS, compiler_for(templates=NEWER))

	assert summary['needs_review'] == 1 and splunk.posts == []


def test_a_compiled_search_a_person_edited_is_compiled_from_its_new_text():
	splunk = Splunk([stanza('Logons', FIELD)])
	run(splunk)
	edited = 'index=wineventlog sourcetype=tenx_encoded EventCode=4625'
	splunk.stanzas[0]['search'] = edited

	_, rows = run(splunk)

	assert rows['Logons']['action'] == cp.COMPILED
	assert splunk.stanzas[0][persist.ORIGINAL_SEARCH_KEY] == edited


def test_restore_puts_every_compiled_search_back_and_the_pass_leaves_it():
	splunk = Splunk([stanza('Logons', FIELD), stanza('Cart', NEGATED, app='SplunkEnterpriseSecuritySuite')])
	run(splunk)
	assert splunk.stanzas[0]['search'] != FIELD

	summary, rows = cp.restore(splunk)

	assert [r['action'] for r in rows] == [cp.RESTORED, cp.RESTORED]
	assert [s['search'] for s in splunk.stanzas] == [FIELD, NEGATED]
	for s in splunk.stanzas:
		assert s[persist.AUTO_COMPILE_KEY] == persist.AUTO_OFF
		assert all(s[k] == '' for k in cp.METADATA_KEYS[:-1])
	assert run(splunk)[1] == {}


def test_restore_of_one_named_search_in_its_app():
	splunk = Splunk([stanza('Logons', FIELD), stanza('Logons', FIELD, app='other')])
	run(splunk)

	_, rows = cp.restore(splunk, 'Logons', 'other')

	assert [(r['app'], r['action']) for r in rows] == [('other', cp.RESTORED)]
	assert splunk.stanzas[0]['search'] != FIELD and splunk.stanzas[1]['search'] == FIELD


def test_restore_keeps_a_search_a_person_edited():
	splunk = Splunk([stanza('Logons', FIELD)])
	run(splunk)
	splunk.stanzas[0]['search'] = 'index=x by hand'

	_, rows = cp.restore(splunk)

	assert rows[0]['action'] == cp.KEPT and splunk.stanzas[0]['search'] == 'index=x by hand'
	assert splunk.stanzas[0][persist.AUTO_COMPILE_KEY] == persist.AUTO_OFF


def test_restore_leaves_searches_the_pass_did_not_compile():
	result = compiler_for().compile(FIELD)
	splunk = Splunk([stanza('Mine', result.compiled_search, app='tenx-for-splunk', **{
		persist.ORIGINAL_SEARCH_KEY: FIELD, persist.COMPILED_SEARCH_KEY: result.compiled_search})])

	assert cp.restore(splunk)[1] == [] and splunk.posts == []


def test_a_run_held_to_one_app_and_a_name_wildcard_touches_no_other_search_and_records_nothing():
	splunk = Splunk([stanza('m_a_1', FIELD, app='search'), stanza('m_a_2', NEGATED, app='search'),
		stanza('other', FIELD, app='search'), stanza('m_a_3', FIELD, app='DA-ESS-ContentUpdate')])
	pick = cp.picker('search', 'm_a_*')

	_, rows = run(splunk, pick=pick)

	assert sorted(rows) == ['m_a_1', 'm_a_2'] and all(r['action'] == cp.COMPILED for r in rows.values())
	assert [s['search'] for s in splunk.stanzas[2:]] == [FIELD, FIELD] and splunk.kv == {}
	splunk.stanzas[3]['search'] = 'changed'
	splunk.stanzas[3][persist.AUTO_COMPILE_KEY] = persist.AUTO_APPLIED

	_, restored = cp.restore(splunk, pick=pick)

	assert sorted(r['name'] for r in restored) == ['m_a_1', 'm_a_2'] and splunk.stanzas[3]['search'] == 'changed'
	assert cp.picker(None, None) is None


class Pass:
	"""LastPass of the scheduled pass, over the fake: no conf to read, the stamp of no template stored."""

	def __init__(self, splunk, now):
		self.last = cp.last_pass(splunk, REPLAYED, started=now, version='1.4.0')


def test_a_scheduled_pass_with_nothing_changed_is_skipped_and_a_new_search_runs_it():
	splunk = Splunk([stanza('Logons', FIELD), stanza('Wild', NAMES_COMPACT)])
	t0 = 1797000000

	first, rows = run(splunk, last=Pass(splunk, t0).last)
	assert first['pass'] == 'full' and rows['Logons']['action'] == cp.COMPILED
	second, rows = run(splunk, last=Pass(splunk, t0 + 900).last)

	assert second['pass'] == 'skipped' and rows == {}
	assert splunk.kv[cp.RECORD_KEY]['started'] == t0

	splunk.stanzas.append(stanza('Cart', NEGATED))
	third, rows = run(splunk, last=Pass(splunk, t0 + 1800).last)

	assert third['pass'] == 'full' and rows['Cart']['action'] == cp.COMPILED and rows['Wild']['action'] == cp.LISTED


def test_the_pass_ships_unscheduled():
	conf = configparser.RawConfigParser(strict=False, interpolation=None)
	conf.read(os.path.join(ROOT, 'default', 'savedsearches.conf'))
	assert conf.get('Compile Scheduled Searches', 'enableSched') == '0'
	assert conf.get('Compile Scheduled Searches', 'search') == '| tenxcompile skip_unchanged=true'


@pytest.mark.parametrize('codes, replayed, applied', [
	(('not',), False, True), (('lookup_cut', 'no_prefilter'), False, True), (('no_keywords',), False, True),
	(('no_template',), False, True), (('field_condition',), False, False), (('field_condition', 'no_keywords'), True, True),
	(('names_compact',), True, False), (('reads_compact',), True, False),
])
def test_the_review_codes_the_pass_applies(codes, replayed, applied):
	from tenx_alert_compiler import AlertCompileResult, AlertStrategy
	result = AlertCompileResult(AlertStrategy.NATIVE, 'x', 'y', needs_review=True, review_codes=codes, replayed=replayed)
	assert persist.auto_applicable(result) is applied


def test_a_tstats_detection_ending_in_a_search_command_is_passed():
	# Detect Excessive User Account Lockouts (security_content), as scheduled.
	search = ('| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime '
		'FROM datamodel=Change.All_Changes\n  WHERE All_Changes.result="*lock*"\n  BY All_Changes.user All_Changes.result\n'
		'| `drop_dm_object_name("All_Changes")`\n| `drop_dm_object_name("Account_Management")`\n'
		'| `security_content_ctime(firstTime)`\n| `security_content_ctime(lastTime)`\n| search count > 5\n'
		'| `detect_excessive_user_account_lockouts_filter`')
	splunk = Splunk([stanza('Lockouts', search)])

	_, rows = run(splunk)

	assert rows['Lockouts']['action'] == cp.PASSED and rows['Lockouts']['strategy'] == 'PASSTHROUGH'
	assert splunk.posts == [] and splunk.kv[cp.LISTED_KEY]['records'] == 0


class Raising:
	"""A compiler, or the builder under one, that raises."""
	def compile(self, source, app=None):
		raise KeyError(slice(None, None, None))

	build = compile


@pytest.mark.parametrize('compiler', [Raising(), TenxAlertCompiler(Raising())], ids=['pass', 'compiler'])
def test_an_exception_in_the_compile_is_shown_as_a_plain_sentence(compiler):
	splunk = Splunk([stanza('Lockouts', PLAIN)])

	_, rows = cp.compile_scheduled(splunk, compiler, now=1797000000)

	assert rows[0]['reason'] == COMPILE_FAILED
	assert 'slice' not in json.dumps(splunk.kv)
