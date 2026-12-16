"""
The labelled field check (bin/tenx_label_check.py, `| tenxlabelcheck`) against a stand-in Splunk whose fast mode
reads labelled events with the app's generated rules.
"""
import configparser
import json
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from support import labelled
import tenx_label_check as check

FIXTURES = json.load(open(os.path.join(os.path.dirname(__file__), 'support', 'labelled', 'events.json'), encoding='utf-8'))
CODES = check.names(check.default_transforms())


class Splunk(object):
	"""Answers the check's searches from events; fast and verbose take their fields from `fast` and `verbose`."""

	def __init__(self, events, fast=None, verbose=None, refused=(), props=(), no_template=(), refused_templates=(),
				 replay=None):
		self.events, self.refused, self.props, self.searches = events, list(refused), list(props), []
		# {search of (f): its rows}; none by default: no compact event carries an original sourcetype
		self.replay = replay or {}
		self.no_template, self.refused_templates = list(no_template), list(refused_templates)
		self.fast = fast or (lambda e: dict((k, v if len(v) > 1 else v[0]) for k, v in labelled.Rules(e['stanza']).fields(e['_raw']).items()))
		self.verbose = verbose or self.fast

	def __call__(self, search, level):
		self.searches.append((search, level))
		if search == check.SOURCETYPES:
			found = sorted(set(e['sourcetype'] for e in self.events))
			return [{'sourcetype': s, 'count': str(sum(e['sourcetype'] == s for e in self.events))} for s in found]
		if search == check.REFUSED:
			return self.refused
		if search == check.PROPS:
			return self.props
		if search == check.NO_TEMPLATE:
			return self.no_template
		if search == check.REFUSED_TEMPLATES:
			return self.refused_templates
		if search in (check.REPLAY_SEEN, check.REPLAY_READ, check.REPLAY_BUILT):
			return self.replay.get(search, [])
		st = re.search(r'\| search sourcetype="([^"]*)"', search).group(1)
		events = [e for e in self.events if e['sourcetype'] == st]
		if 'fieldsummary' in search:
			assert level == 'verbose'
			counts = {}
			for e in events:
				for k in self.verbose(e):
					counts[k] = counts.get(k, 0) + 1
			return [{'field': k, 'count': str(v)} for k, v in sorted(counts.items())]
		if 'stats count as tenx_events' in search:
			read = self.fast if level == 'fast' else self.verbose
			row = {'tenx_events': str(len(events))}
			# count(<field>) counts every value of a multivalue field
			for name, alias in re.findall(r'count\("((?:[^"\\]|\\.)*)"\) as (tenx_c\d+)', search):
				row[alias] = str(sum(len(v) if isinstance(v, list) else 1 for v in (read(e).get(name) for e in events) if v is not None))
			return [row]
		assert level == 'fast'
		listed = re.findall(r', "((?:[^"\\]|\\.)*)"', search.split('| fields ', 1)[1])
		return [dict([('_raw', e['_raw']), ('sourcetype', st)] + [(k, v) for k, v in self.fast(e).items() if k in listed])
			for e in events]


def events():
	return [{'_raw': f['event'], 'sourcetype': f['stanza'], 'stanza': f['stanza']} for f in FIXTURES]


def problems(rows):
	return dict((r['sourcetype'], r['problems']) for r in rows if r['status'] == check.FAIL)


def test_the_codes_are_read_from_the_generated_transforms():
	assert CODES == dict((c, n) for c, n in labelled.codes().items() if c != 'AA')


def test_labelled_events_read_by_the_rules_pass():
	splunk = Splunk(events())
	rows = check.check(splunk, CODES)
	assert sorted(r['sourcetype'] for r in rows) == sorted(set(f['stanza'] for f in FIXTURES))
	assert problems(rows) == {}
	win = next(r for r in rows if r['sourcetype'] == 'XmlWinEventLog')
	assert win['names'] == 10 and win['fields'] == 10


def test_a_missing_rule_fails_and_names_the_field():
	def fast(e):
		got = Splunk([]).fast(e)
		got.pop('EventCode', None)
		return got
	splunk = Splunk(events(), fast=fast, verbose=Splunk([]).fast)
	assert problems(check.check(splunk, CODES)) == {'XmlWinEventLog': [
		'(a) EventCode: 0 of 2 events', '(b) EventCode: 0 at fast mode, 2 at verbose']}


def test_a_value_given_twice_fails():
	def fast(e):
		got = Splunk([]).fast(e)
		if 'srcip' in got:
			got['srcip'] = [got['srcip'], got['srcip']]
		return got
	assert problems(check.check(Splunk(events(), fast=fast), CODES)) == {'fortigate_traffic': ['(a) srcip: 0 of 1 events']}


def test_a_field_named_for_a_code_fails():
	def verbose(e):
		return dict(Splunk([]).fast(e), C3='4688') if e['sourcetype'] == 'XmlWinEventLog' else Splunk([]).fast(e)
	assert problems(check.check(Splunk(events(), verbose=verbose), CODES)) == {'XmlWinEventLog': [
		'(b) C3: a field named for a code', '(b) C3: 0 at fast mode, 2 at verbose']}


class TestNamesAnAddOnSets:
	# A raw event gets the add-on's value for these too: Splunk_TA_fortinet_fortigate 1.6.10 sets action with a lookup,
	# Splunk_TA_windows 12.0.0 sets Keywords with a calculated field on its source.
	def changed(self, name, value):
		def fast(e):
			got = Splunk([]).fast(e)
			return dict(got, **{name: value}) if name in got else got
		return fast

	def test_a_lookup_with_output_is_not_checked(self):
		props = [{'title': 'fortigate_traffic', 'LOOKUP-a': 'ftnt_action_lookup ftnt_action OUTPUT action'}]
		srcip = [{'title': 'fortigate_traffic', 'LOOKUP-a': 'ftnt_ip_lookup ip OUTPUT host AS srcip'}]
		assert problems(check.check(Splunk(events(), fast=self.changed('srcip', 'x'), props=srcip), CODES)) == {}
		assert problems(check.check(Splunk(events(), fast=self.changed('srcip', 'x'), props=props), CODES)) == {
			'fortigate_traffic': ['(a) srcip: 0 of 1 events']}

	def test_a_lookup_with_outputnew_is_checked(self):
		props = [{'title': 'fortigate_traffic', 'LOOKUP-a': 'ftnt_ip_lookup ip OUTPUTNEW srcip'}]
		assert problems(check.check(Splunk(events(), fast=self.changed('srcip', 'x'), props=props), CODES)) == {
			'fortigate_traffic': ['(a) srcip: 0 of 1 events']}

	def test_a_name_splunk_sets_on_every_event_is_not_checked(self):
		# FortiGate UTM logs carry eventtype=..., which Splunk replaces with the matching event types.
		def fast(e):
			got = Splunk([]).fast(e)
			return dict(got, eventtype='x', host='h') if e['sourcetype'] == 'fortigate_traffic' else got

		labelled_events = events()
		for e in labelled_events:
			if e['sourcetype'] == 'fortigate_traffic':
				e['_raw'] += ' eventtype=signature host=fw1'
		assert problems(check.check(Splunk(labelled_events, fast=fast), CODES)) == {}

	def test_settings_of_the_events_source_count(self):
		props = [{'title': 'source::XmlWinEventLog:Security', 'EVAL-EventCode': 'EventCode'}]
		assert check.recalculated(props, 'XmlWinEventLog', {'XmlWinEventLog:Security'}) == {'EventCode'}
		assert check.recalculated(props, 'XmlWinEventLog', {'XmlWinEventLog:System'}) == set()

	def test_what_each_setting_sets(self):
		assert check.lookup_outputs('l EventCode, Error_Code OUTPUT action, action AS status') == ['action', 'status']
		assert check.lookup_outputs('l proto OUTPUT transport,protocol') == ['transport', 'protocol']
		assert check.lookup_outputs('l signature_id OUTPUTNEW CategoryString,action') == []
		assert check.recalculated([{'title': 'st', 'FIELDALIAS-a': 'Protocol AS transport src ASNEW x', 'EVAL-b': 'y',
			'REPORT-c': 'z'}], 'st', set()) == {'transport', 'b'}

	@pytest.mark.parametrize('pattern, source, matches', [
		('XmlWinEventLog:Security', 'XmlWinEventLog:Security', True),
		('stream:*', 'stream:dns', True),
		('...(WinEventLog|XmlWinEventLog):Security', 'XmlWinEventLog:Security', True),
		('/var/log/*', '/var/log/a/b', False),
		('/var/log/...', '/var/log/a/b', True),
		('XmlWinEventLog:Security', 'XmlWinEventLog:Securityx', False),
	])
	def test_a_source_stanza_matches_as_splunk_matches_it(self, pattern, source, matches):
		assert check.source_matches(pattern, source) == matches


def test_a_multivalue_field_passes():
	# fieldsummary counts the events with the field, count(<field>) counts its values.
	def fast(e):
		got = Splunk([]).fast(e)
		if e['sourcetype'] == 'XmlWinEventLog':
			got['answer'] = ['10.0.0.1', '10.0.0.2']
		return got
	assert problems(check.check(Splunk(events(), fast=fast), CODES)) == {}


def test_a_field_named_for_a_code_that_no_event_holds_passes():
	# A calculated field EVAL-<code> is listed by verbose mode's fieldsummary with count 0.
	splunk = Splunk(events())
	answer = splunk.__call__

	def run(search, level):
		rows = answer(search, level)
		return rows + [{'field': 'C3', 'count': '0'}] if 'fieldsummary' in search else rows
	assert problems(check.check(run, CODES)) == {}


def test_a_code_the_app_does_not_know_fails_and_is_named():
	known = events()
	first = next(e for e in known if e['sourcetype'] == 'XmlWinEventLog')
	first['_raw'] += ' Zy|1'
	fgt = next(e for e in known if e['sourcetype'] == 'fortigate_traffic')
	fgt['_raw'] += ' Zy+Zz|2'

	def fast(e):
		got = Splunk([]).fast(e)
		if e['sourcetype'] == 'fortigate_traffic':
			got['Zy+Zz'] = '2'
		return got
	found = problems(check.check(Splunk(known, fast=fast), CODES))
	assert found == {
		'XmlWinEventLog': ['(e) Zy: a code this app does not know, in 1 of 2 sampled events'],
		'fortigate_traffic': ['(e) Zy: a code this app does not know, in 1 of 1 sampled events',
			'(e) Zz: a code this app does not know, in 1 of 1 sampled events']}


def test_a_field_named_for_a_code_the_app_does_not_know_fails():
	known = events()
	fgt = next(e for e in known if e['sourcetype'] == 'fortigate_traffic')
	fgt['_raw'] += ' Zy|2'

	def fast(e):
		got = Splunk([]).fast(e)
		if e['sourcetype'] == 'fortigate_traffic':
			got['Zy'] = '2'
		return got
	assert problems(check.check(Splunk(known, fast=fast), CODES)) == {'fortigate_traffic': [
		'(b) Zy: a field named for a code', '(e) Zy: a code this app does not know, in 1 of 1 sampled events']}


def test_a_field_only_verbose_mode_gives_fails():
	def verbose(e):
		return dict(Splunk([]).fast(e), signature='x', date_hour='1', punct='~(', tenx_sourcetype='y')
	found = problems(check.check(Splunk(events(), verbose=verbose), CODES))
	assert sorted(found) == sorted(set(f['stanza'] for f in FIXTURES))
	assert all(len(p) == 1 and p[0].startswith('(b) signature: 0 at fast mode, ') for p in found.values())


def test_an_event_tx_refused_fails():
	refused = [{'sourcetype': 'tenx_encoded', 'tenx_expand_refused': 'no-template', 'count': '3'}]
	assert problems(check.check(Splunk(events(), refused=refused), CODES)) == {'tenx_encoded': ['(c) tx refused no-template: 3']}


def test_an_event_whose_id_has_no_labelled_template_fails():
	no_template = [{'sourcetype': 'tenx_encoded', 'count': '7', 'ids': '2', 'some': ['Zz98Zz98Zz', 'Ab12Cd34Ef']}]
	assert problems(check.check(Splunk(events(), no_template=no_template), CODES)) == {
		'tenx_encoded': ['(d) 7 events name 2 ids with no labelled template: Ab12Cd34Ef Zz98Zz98Zz']}


def test_the_missing_template_search_reads_the_id_and_wants_a_labelled_template():
	from support.spl_model import Model
	step = re.search(r'eval tenx_id=.*?(?= \| )', check.NO_TEMPLATE).group(0)
	event = {'_raw': FIXTURES[0]['event']}
	Model().run(step, [event])
	assert event['tenx_id'] == FIXTURES[0]['id']
	assert '| lookup tenx-dml-lookup _key AS tenx_id OUTPUT template_encoding AS tenx_held | where isnull(tenx_held) |' in check.NO_TEMPLATE


def test_a_refused_labelled_template_record_fails_a_row_of_its_own():
	refused_templates = [{'count': '2', 'ids': '2', 'some': ['Ab12Cd34Ef', 'Zz98Zz98Zz'], 'reasons': ['hash-conflict', 'template-id']}]
	rows = check.check(Splunk(events(), refused_templates=refused_templates), CODES)
	assert problems(rows) == {check.TEMPLATE_RECORDS: [
		'2 labelled template records refused (hash-conflict, template-id): Ab12Cd34Ef Zz98Zz98Zz']}
	assert check.REFUSED_TEMPLATES.startswith('| inputlookup tenx-dml-refused-lookup | where reason="template-id" OR (reason="hash-conflict" AND ')


def test_the_refused_template_search_tells_a_labelled_record_from_a_plain_one():
	import json
	import tenx_dml_to_kv
	labelled = tenx_dml_to_kv.refused_record('Ab12Cd34Ef', json.dumps({'templateHash': 'Ab12Cd34Ef', 'templateEncoding': 'labelled',
		'template': ['a'], 'timestampFormat': None}, ensure_ascii=False), 'hash-conflict')
	plain = tenx_dml_to_kv.refused_record('Ab12Cd34Ef', 'a $ templateEncoding labelled', 'hash-conflict')
	like = re.search(r'like\(pattern, "((?:[^"\\]|\\.)*)"\)', check.REFUSED_TEMPLATES).group(1).replace('\\"', '"')
	pattern = '^' + '.*'.join(re.escape(p) for p in like.split('%')) + '$'
	assert re.match(pattern, labelled['pattern'], re.S) and not re.match(pattern, plain['pattern'], re.S)


def test_no_labelled_event_gives_no_row():
	assert check.check(Splunk([]), CODES) == []


def test_the_searches_read_labelled_events_alone_at_the_levels_named():
	splunk = Splunk(events())
	check.check(splunk, CODES)
	for search, level in splunk.searches:
		assert level in ('fast', 'verbose')
		if search in (check.PROPS, check.REFUSED_TEMPLATES, check.REPLAY_SEEN, check.REPLAY_READ, check.REPLAY_BUILT):
			continue
		assert ('regex _raw="%s"' % check.LABELLED) in search
	assert re.match(check.LABELLED, FIXTURES[0]['event'])
	assert not re.match(check.LABELLED, '~h,1,2') and not re.match(check.LABELLED, 'a raw line')


@pytest.mark.parametrize('fixture', FIXTURES, ids=[f['name'] for f in FIXTURES])
def test_a_marked_event_is_read_as_its_unmarked_twin(fixture):
	text = labelled.marked(fixture['event'])
	assert re.match(check.LABELLED, text)
	assert check.pairs(text) == check.pairs(fixture['event']) and check.pairs(text) is not None


def test_marked_events_with_indexed_fields_pass_as_their_unmarked_twins():
	indexed = labelled.IndexedRules(listed=True)

	def fast(e):
		return dict((k, v if len(v) > 1 else v[0]) for k, v in indexed.fields(e['_raw']).items())
	marked = [dict(e, _raw=labelled.marked(e['_raw'])) for e in events()]
	rows, plain = check.check(Splunk(marked, fast=fast), CODES), check.check(Splunk(events()), CODES)
	assert problems(rows) == {} and rows == plain


def replay(seen, read, built):
	"""The answers of the (f) searches: compact events by original sourcetype in every index and in tenx-events, and the
	sourcetypes tenx_replay.conf holds."""
	rows = lambda counts: [{'tenx_sourcetype': st, 'count': str(n)} for st, n in counts.items()]
	return {check.REPLAY_SEEN: rows(seen), check.REPLAY_READ: rows(read),
			check.REPLAY_BUILT: [{'title': t} for t in ['default', 'tenx:plan'] + list(built)]}


class TestTheFieldReplay:
	def test_compact_events_outside_tenx_events_without_a_replay_fail_with_the_fix(self):
		splunk = Splunk(events(), replay=replay({'XmlWinEventLog': 900, 'fortigate_traffic': 40}, {}, ()))
		assert problems(check.check(splunk, CODES)) == {check.FIELD_REPLAY: [
			'(f) XmlWinEventLog: 900 of 900 compact events in indexes the tenx-events macro does not name and no field '
			'replay, so tx gives them only the fields in their text',
			'(f) fortigate_traffic: 40 of 40 compact events in indexes the tenx-events macro does not name and no field '
			'replay, so tx gives them only the fields in their text',
			'add those indexes to the tenx-events macro, then run | tenxreplay']}

	def test_a_missing_replay_alone_asks_for_the_rebuild(self):
		splunk = Splunk([], replay=replay({'a': 10}, {'a': 10}, ()))
		assert problems(check.check(splunk, CODES)) == {check.FIELD_REPLAY: [
			'(f) a: no field replay, so tx gives them only the fields in their text', 'run | tenxreplay']}

	def test_each_cause_is_named_alone(self):
		splunk = Splunk([], replay=replay({'a': 10, 'b': 5}, {'a': 10, 'b': 2}, ('b',)))
		assert problems(check.check(splunk, CODES)) == {check.FIELD_REPLAY: [
			'(f) a: no field replay, so tx gives them only the fields in their text',
			'(f) b: 3 of 5 compact events in indexes the tenx-events macro does not name, so tx gives them only the '
			'fields in their text',
			'add those indexes to the tenx-events macro, then run | tenxreplay']}

	def test_events_read_and_replayed_give_no_row(self):
		splunk = Splunk(events(), replay=replay({'XmlWinEventLog': 900}, {'XmlWinEventLog': 900}, ('XmlWinEventLog',)))
		rows = check.check(splunk, CODES)
		assert problems(rows) == {} and check.FIELD_REPLAY not in [r['sourcetype'] for r in rows]

	def test_the_searches_read_every_index_and_the_replay_record(self):
		assert check.REPLAY_SEEN.startswith('| tstats count where index=* tenx_sourcetype::* ')
		assert check.REPLAY_READ.startswith('| tstats count where index=* `tenx-events` ')
		assert check.REPLAY_SEEN.endswith(' by tenx_sourcetype') and check.REPLAY_READ.endswith(' by tenx_sourcetype')

	def test_every_event_search_reads_every_index_the_macro_allows(self):
		# With no index term a search reads only the default indexes of the user who runs it; index=* AND the macro's
		# own index terms reads the macro's indexes when it names any.
		for search in (check.BASE, check.REFUSED, check.NO_TEMPLATE, check.REPLAY_READ):
			assert 'index=* `tenx-events`' in search or 'index=* `tx`' in search, search
		assert '/configs/conf-tenx_replay ' in check.REPLAY_BUILT

	def test_health_names_the_sourcetypes_and_the_fix(self):
		view = open(os.path.join(labelled.APP, 'default', 'data', 'ui', 'views', 'tenx_health.xml'), encoding='utf-8').read()
		panel = view.split('<title>8. ', 1)[1].split('</panel>', 1)[0]
		for part in ('tstats count as seen where index=* tenx_sourcetype::* by tenx_sourcetype',
					 'tstats count as read where index=* `tenx-events` by tenx_sourcetype', '/configs/conf-tenx_replay ',
					 check.REPLAY_FIX):
			assert part in panel, part


def test_the_window_is_fixed_once_for_every_search():
	assert check.window(1700000159.9) == (str(1700000100 - 900), str(1700000100 - 600))
	assert check.window(1700000100) == check.window(1700000159)


def test_a_name_with_a_slash_is_quoted():
	assert check.sample_search('st', ['kubernetes.labels.app.kubernetes.io/name']).endswith(
		'| fields _raw, sourcetype, source, "kubernetes.labels.app.kubernetes.io/name"')


class TestRegistration:

	def conf(self, name):
		c = configparser.RawConfigParser(strict=False, interpolation=None)
		c.optionxform = str
		c.read(os.path.join(labelled.APP, name), encoding='utf-8')
		return c

	def test_the_command_is_admin_only(self):
		meta = open(os.path.join(labelled.APP, 'metadata', 'default.meta'), encoding='utf-8').read()
		block = meta.split('[commands/tenxlabelcheck]\n', 1)[1].split('\n[', 1)[0]
		assert 'access = read : [ admin, sc_admin ], write : [ admin, sc_admin ]' in block
		assert self.conf('default/commands.conf').get('tenxlabelcheck', 'filename') == 'tenxlabelcheck.py'

	def test_the_saved_search_runs_daily_and_alerts_on_a_failure(self):
		saved = self.conf('default/savedsearches.conf')
		assert saved.get('Labelled Field Check', 'search') == '| tenxlabelcheck | search status=fail'
		assert saved.get('Labelled Field Check', 'enableSched') == '1'
		assert len(saved.get('Labelled Field Check', 'cron_schedule').split()) == 5

	def test_health_shows_the_last_result(self):
		view = open(os.path.join(labelled.APP, 'default', 'data', 'ui', 'views', 'tenx_health.xml'), encoding='utf-8').read()
		assert 'where _key="label_check"' in view
