"""
Compile Scheduled Searches compiles only a search that can read compact events (tenx_compile_pass.Scope,
splunk_app): it skips the saved searches of the apps that ship with Splunk, and a search whose leading search
names only indexes, or only sourcetypes, that hold no compact events. A skipped search is left as written, is not
listed on Health, and carries no key of the pass after `restore=all`.
"""
import json
import os

import pytest

import tenx_alert_persist as persist
import tenx_compile_pass as cp
from tenx_alert_compiler import AlertStrategy
from support.local_search_manager import CsvTemplateStore, LocalSearchManager
from test_compile_pass import BASE, NOT_REPLAYED, REPLAYED, Splunk, compiler_for, run, stanza

# Two scheduled searches of Splunk's own apps on a Splunk Cloud Platform 10.8.0.2 trial, as written there.
VERSION_CONTROL = (
	'index=_internal ( \n        (source=*/var/log/splunk/metrics.log* group=version_control name=stats) OR \n'
	'        (sourcetype=splunkd_access uri="/services/configs/conf-server/_reload")) \n'
	'                [| rest /services/server/status splunk_server=local | return 1 host=splunk_server] \n'
	'                | eval status=coalesce(status, "X") \n'
	'                | stats latest(bytes) as bytes, \n                        latest(tracked_file_count) as tracked_file_count, \n'
	'                        latest(total_commits) as total_commits, \n'
	'                        count(eval(sourcetype="splunkd_access")) as count \n                        by status \n'
	'                | eval repo = if(isnull(total_commits), null(), json_object("bytes", bytes, "tracked_file_count", '
	'tracked_file_count, "total_commits", total_commits)), \n'
	'                        endpoint = if(isnotnull(total_commits), null(), json_object(status, count)) \n'
	'                | fields repo, endpoint \n                | mvcombine endpoint \n'
	'                | eval endpoint=if(mvcount(endpoint)=0, null(), mv_to_json_array(endpoint, true())) \n'
	'                | stats latest(repo) AS repository_snapshot, latest(endpoint) AS reload_rest_endpoint \n'
	'        | appendcols \n                [| rest splunk_server=local /services/server/info \n'
	'                | fields versionControlEnabled \n                | rename versionControlEnabled as enabled] \n'
	'        | makejson output=data')
TOTAL_VIEWS = ('| `splunk-total-views-summary` \n    | eval _time=relative_time(now(), "@h") \n'
	'    | logResults type="splunk-total-views-summary" \n    | collect index=summary source="splunk-total-views-summary"')
# The leading search of VERSION_CONTROL without its subsearch, and that subsearch: the local parser does not split a
# subsearch out of the leading search as splunkd's does.
VERSION_CONTROL_LEADING = VERSION_CONTROL.split('[| rest', 1)[0] + VERSION_CONTROL.split('host=splunk_server]', 1)[1]
STATUS_SUBSEARCH = '| rest /services/server/status splunk_server=local | return 1 host=splunk_server'
# A definition of the macro shaped as the field conditions the compile reported for it on the trial.
TOTAL_VIEWS_MACRO = ('search (sourcetype="WMI:LocalProcesses" windows_app=audit_trail) OR (sourcetype="WMI:Service" '
	'Name=audit_trail) OR app=audit_trail OR (sourcetype=audittrail app=audit_trail)')

SELECTOR = '(Channel=security OR source="XmlWinEventLog:Security")'


def compiler_with(config=REPLAYED, probe_rows=(), macros=None):
	c = compiler_for(config)
	manager = c.builder.search_manager
	manager.probe_rows = probe_rows
	manager.macros = macros or {}
	return c


def scope_of(text, config=REPLAYED, probe_rows=()):
	"""(skip reason, probes run) of a search under Scope."""
	c = compiler_with(config, probe_rows)
	manager = c.builder.search_manager
	build = c.builder.build(text)
	before = len(getattr(manager, 'probes', []))
	reason = cp.Scope(config, manager).skip_reason(build)
	return reason, getattr(manager, 'probes', [])[before:]


class TestSplunkApps:
	def test_the_two_searches_of_splunk_apps_are_skipped_and_not_compiled(self):
		splunk = Splunk([stanza('instrumentation.usage.versionControl.report', VERSION_CONTROL, app='splunk_instrumentation'),
			stanza('splunk-total-views-summary', TOTAL_VIEWS, app='splunk_instance_monitoring')])

		class NotCalled:
			builder = None

			def compile(self, source, app=None):
				raise AssertionError('compiled ' + source)

		summary, rows = cp.compile_scheduled(splunk, NotCalled(), now=1797000000)

		assert summary['pass'] == 'full'
		assert [(r['app'], r['action'], r['reason']) for r in rows] == [
			('splunk_instrumentation', cp.SKIPPED, cp.SKIP_APP), ('splunk_instance_monitoring', cp.SKIPPED, cp.SKIP_APP)]
		assert splunk.posts == [] and splunk.kv[cp.LISTED_KEY]['records'] == 0
		# their edits do not make a scheduled pass run
		assert cp.listed(splunk.stanzas) == ([], [])

	@pytest.mark.parametrize('app', sorted(cp.SPLUNK_APPS) + ['100-cloudworks'])
	def test_apps_that_ship_with_splunk(self, app):
		assert cp.splunk_app(app)

	@pytest.mark.parametrize('app', ['search', 'launcher', 'Splunk_SA_CIM', 'DA-ESS-ContentUpdate',
		'SplunkEnterpriseSecuritySuite', 'Splunk_TA_windows', 'tenx-for-splunk', 'my_app', '', None])
	def test_apps_where_searches_are_written(self, app):
		assert not cp.splunk_app(app)


class TestTheTwoSearchesInAnotherApp:
	def test_version_control_report_names_only_an_internal_index(self):
		c = compiler_with()
		result = c.compile(VERSION_CONTROL_LEADING, app='search')
		assert result.strategy == AlertStrategy.NATIVE and result.review_codes == ('field_condition', 'no_keywords')
		result.build.leading_subsearches = [c.builder.build(STATUS_SUBSEARCH)]

		assert cp.Scope(REPLAYED, c.builder.search_manager).skip_reason(result.build) == cp.SKIP_INDEX.format('_internal')

	def test_a_subsearch_the_compile_changes_keeps_the_search(self):
		c = compiler_with()
		result = c.compile(VERSION_CONTROL_LEADING, app='search')
		result.build.leading_subsearches = [c.builder.build('search index=wineventlog sourcetype=tenx_encoded EventCode=4624')]
		assert result.build.leading_subsearches[0].engaged

		assert cp.Scope(REPLAYED).skip_reason(result.build) == ''

	def test_version_control_report_is_skipped_by_the_pass(self):
		splunk = Splunk([stanza('versionControl', VERSION_CONTROL_LEADING, app='search')])

		_, rows = run(splunk)

		assert rows['versionControl']['action'] == cp.SKIPPED
		assert rows['versionControl']['reason'] == cp.SKIP_INDEX.format('_internal')
		assert splunk.posts == [] and splunk.kv[cp.LISTED_KEY]['records'] == 0

	def test_total_views_summary_naming_no_index_keeps_its_action(self):
		# Its conditions name no index, and an OR whose terms do not all name a sourcetype: compiled as before.
		macros = {None: {'splunk-total-views-summary': TOTAL_VIEWS_MACRO}}
		c = compiler_with(macros=macros)
		s = stanza('splunk-total-views-summary', TOTAL_VIEWS, app='search')
		before = cp.compile_one(None, c, s, TOTAL_VIEWS, dry_run=True)

		_, rows = cp.compile_scheduled(Splunk([dict(s)]), compiler_with(macros=macros), dry_run=True)

		assert rows[0]['action'] == before['action'] != cp.SKIPPED


class TestIndexes:
	@pytest.mark.parametrize('text, names', [
		('index=_internal ' + SELECTOR, '_internal'),
		('index=_audit sourcetype=tenx_encoded EventCode=4624', '_audit'),
		('index=_* ' + SELECTOR, '_*'),
		('index::_audit ' + SELECTOR, '_audit'),
		('index IN (_internal, _audit) ' + SELECTOR, '_audit, _internal'),
		('(index=_internal OR index=_audit) ' + SELECTOR, '_audit, _internal'),
		('index=summary ' + SELECTOR, 'summary'),
		('index=history ' + SELECTOR, 'history'),
		('index=_internal NOT sourcetype=splunkd ' + SELECTOR, '_internal'),
	])
	def test_internal_summary_and_history_need_no_record(self, text, names):
		for config in (REPLAYED, NOT_REPLAYED, dict(BASE)):
			assert scope_of(text, config) == (cp.SKIP_INDEX.format(names), [])

	@pytest.mark.parametrize('text', [
		'index=* ' + SELECTOR, 'index=m_* ' + SELECTOR, 'index=summary* ' + SELECTOR, 'index=*_internal ' + SELECTOR,
		'index!=_internal ' + SELECTOR, 'NOT index=_internal ' + SELECTOR, 'NOT index::_internal ' + SELECTOR,
		'index=_internal OR ' + SELECTOR, 'index=_internal OR index=wineventlog', 'index=wineventlog ' + SELECTOR,
		'(index=_internal OR index=wineventlog) ' + SELECTOR, SELECTOR, 'sourcetype=tenx_encoded EventCode=4624',
	])
	def test_wildcards_negations_and_recorded_indexes_keep_the_search(self, text):
		assert scope_of(text, REPLAYED) == ('', [])

	def test_an_index_outside_the_record_is_looked_up_once_over_all_time(self):
		reason, probes = scope_of('index=main ' + SELECTOR)

		assert reason == cp.SKIP_INDEX.format('main')
		assert probes == ['| tstats count where (index=main) (sourcetype=tenx_encoded OR tenx_sourcetype=*) by index']

	@pytest.mark.parametrize('rows', [[{'index': 'main', 'count': '3'}], None], ids=['compact events', 'not finished'])
	def test_an_index_outside_the_record_that_holds_compact_events_or_is_not_told_keeps_the_search(self, rows):
		assert scope_of('index=main ' + SELECTOR, probe_rows=rows)[0] == ''

	def test_without_a_record_an_ordinary_index_keeps_the_search(self):
		assert scope_of('index=main ' + SELECTOR, NOT_REPLAYED) == ('', [])

	def test_the_negative_record_lists_compact_indexes_too(self):
		config = dict(BASE, tenx_replay={'tenx:nocarrier': {'indexes': 'app_logs,web'}})
		assert scope_of('index=web ' + SELECTOR, config) == ('', [])
		assert scope_of('index=other ' + SELECTOR, config)[0] == cp.SKIP_INDEX.format('other')

	def test_one_lookup_a_pass_for_the_same_indexes(self):
		c = compiler_with()
		scope = cp.Scope(REPLAYED, c.builder.search_manager)
		for _ in range(3):
			assert scope.skip_reason(c.builder.build('index=main ' + SELECTOR))
		assert len(c.builder.search_manager.probes) == 1


class TestSourcetypes:
	@pytest.mark.parametrize('text', [
		'sourcetype=tenx_encoded ' + SELECTOR, 'sourcetype=WinEventLog ' + SELECTOR, 'sourcetype=wineventlog ' + SELECTOR,
		'sourcetype::WinEventLog ' + SELECTOR, 'sourcetype=Win* ' + SELECTOR, 'sourcetype=* ' + SELECTOR,
		'sourcetype!=access_combined ' + SELECTOR, 'NOT sourcetype=access_combined ' + SELECTOR,
		'sourcetype=access_combined OR ' + SELECTOR, 'sourcetype=access_combined tenx_sourcetype=x ' + SELECTOR,
		'(eventtype=wineventlog_security OR Channel=security OR source="XmlWinEventLog:Security") EventCode=4624',
	])
	def test_compact_original_wildcard_and_negated_sourcetypes_keep_the_search(self, text):
		assert scope_of(text) == ('', [])

	def test_a_sourcetype_compact_events_do_not_have_is_looked_up_and_skipped(self):
		reason, probes = scope_of('sourcetype=access_combined ' + SELECTOR)

		assert reason == cp.SKIP_SOURCETYPE.format('access_combined')
		assert probes == ['| tstats count where index=* (sourcetype=access_combined) '
			'(sourcetype=tenx_encoded OR tenx_sourcetype=*) by sourcetype']

	def test_a_sourcetype_compact_events_are_indexed_under_keeps_the_search(self):
		assert scope_of('sourcetype=access_combined ' + SELECTOR, probe_rows=[{'sourcetype': 'access_combined', 'count': '1'}])[0] == ''

	def test_without_a_record_or_with_a_compact_source_registered_a_sourcetype_keeps_the_search(self):
		assert scope_of('sourcetype=access_combined ' + SELECTOR, NOT_REPLAYED) == ('', [])
		assert scope_of('sourcetype=access_combined ' + SELECTOR, dict(REPLAYED, tenx_sources=['/var/log/x'])) == ('', [])

	def test_a_registered_compact_sourcetype_keeps_the_search(self):
		config = dict(REPLAYED, tenx_source_types=['tenx_encoded', 'my_compact'])
		assert scope_of('sourcetype=my_compact ' + SELECTOR, config) == ('', [])


class TestThePass:
	def test_a_search_it_would_compile_or_list_on_an_internal_index_is_skipped_unlisted_and_unwritten(self):
		compile_me = 'index=_internal sourcetype=tenx_encoded cartstore NOT ignored'
		list_me = 'index=_internal sourcetype=tenx_encoded EventCode=4624'
		assert cp.compile_one(None, compiler_for(NOT_REPLAYED), stanza('a', compile_me), compile_me, dry_run=True)['action'] \
			== cp.WOULD_COMPILE
		assert cp.compile_one(None, compiler_for(NOT_REPLAYED), stanza('b', list_me), list_me)['action'] == cp.LISTED
		splunk = Splunk([stanza('Compile', compile_me), stanza('List', list_me)])

		_, rows = run(splunk, config=NOT_REPLAYED)

		assert [rows[n]['action'] for n in ('Compile', 'List')] == [cp.SKIPPED, cp.SKIPPED]
		assert rows['List']['reason'] == cp.SKIP_INDEX.format('_internal')
		assert splunk.posts == [] and splunk.kv[cp.LISTED_KEY] == dict(splunk.kv[cp.LISTED_KEY], records=0, searches=[])

	@pytest.mark.parametrize('search', [
		'| rest /services/server/info | fields version',
		'| inputlookup assets.csv | where priority="high"',
		'| tstats count where index=wineventlog by host',
		'| tstats count from datamodel=Authentication where Authentication.action=failure by Authentication.user',
		'| mstats avg(cpu.pct) where index=metrics by host',
		'| makeresults | eval a=1 | collect index=summary source="x"',
		'| rest /services/server/status | collect index=summary',
	])
	def test_a_search_that_only_generates_or_writes_passes(self, search):
		splunk = Splunk([stanza('Gen', search)])

		_, rows = run(splunk)

		assert rows['Gen']['action'] == cp.PASSED and splunk.posts == []

	def test_restore_all_writes_nothing_on_a_search_the_pass_did_not_compile(self):
		compiled = 'index=wineventlog sourcetype=tenx_encoded EventCode=4624'
		splunk = Splunk([stanza('versionControl', VERSION_CONTROL, app='splunk_instrumentation'),
			stanza('Internal', 'index=_internal sourcetype=tenx_encoded EventCode=4624'), stanza('Plain', 'index=main error'),
			stanza('Logons', compiled)])
		_, rows = run(splunk)
		assert [rows[n]['action'] for n in ('versionControl', 'Internal', 'Plain', 'Logons')] == \
			[cp.SKIPPED, cp.SKIPPED, cp.PASSED, cp.COMPILED]
		splunk.posts = []

		_, restored = cp.restore(splunk)

		assert [(r['name'], r['action']) for r in restored] == [('Logons', cp.RESTORED)]
		assert all('/Logons' in url for url, _ in splunk.posts)
		for s in splunk.stanzas[:3]:
			assert not any(k in s for k in cp.METADATA_KEYS)
		assert splunk.stanzas[3]['search'] == compiled and splunk.stanzas[3][persist.AUTO_COMPILE_KEY] == persist.AUTO_OFF


# The Windows Security detections of Splunk's security_content (support/escu_windows_security_87.json): each opens
# with its source macro or a tstats over a data model.
SET_87 = json.load(open(os.path.join(os.path.dirname(__file__), 'support', 'escu_windows_security_87.json')))['detections']
ESCU_SOURCE = ('eventtype="wineventlog_security" OR Channel="security" OR source="XmlWinEventLog:Security" OR '
	'source="WinEventLog:Security"')
STACK_SOURCE = 'index=m_det_10x (' + ESCU_SOURCE + ')'
ESCU = dict(BASE, tenx_source_types=['tenx_encoded', 'XmlWinEventLog'], tenx_renamed_source_types=['XmlWinEventLog'])


@pytest.mark.parametrize('source, record, rows', [
	(ESCU_SOURCE, {'XmlWinEventLog': {'indexes': 'm_det_10x', 'renamed': '1'}}, ()),
	(STACK_SOURCE, {'XmlWinEventLog': {'indexes': 'm_det_10x', 'renamed': '1'}}, ()),
	(STACK_SOURCE, {'XmlWinEventLog': {'indexes': 'wineventlog', 'renamed': '1'}}, [{'index': 'm_det_10x', 'count': '382'}]),
	(STACK_SOURCE, {}, ()),
	(ESCU_SOURCE, {}, ()),
], ids=['escu macro', 'stack macro', 'stack macro, index outside the record', 'stack macro, no record', 'escu macro, no record'])
def test_the_87_windows_security_detections_get_the_action_they_get_without_the_scope(source, record, rows):
	assert len(SET_87) == 87
	config = dict(ESCU, tenx_replay=record)
	macros = {'DA-ESS-ContentUpdate': {'wineventlog_security': source}}
	stanzas = [stanza(str(d['n']), d['search']) for d in SET_87]
	c = compiler_with(config, rows, macros)
	before = dict((s['name'], cp.compile_one(None, c, s, s['search'], dry_run=True)['action']) for s in stanzas)

	_, after = cp.compile_scheduled(Splunk([dict(s) for s in stanzas]), compiler_with(config, rows, macros), dry_run=True)

	assert dict((r['name'], r['action']) for r in after) == before
	assert cp.SKIPPED not in before.values()
