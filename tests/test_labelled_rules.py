"""
The generated rules give a labelled event the fields of its original text, one value each, by name: values that read
like pairs or hold quotes stay whole, an empty value and a `_` pair give no field, and an event that is not labelled
gets nothing from them. The search-time rules read an unmarked event and the index-time rules a marked one, each
the same fields, and neither reads the other's events.
"""
import json
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from support import labelled

FIXTURES = json.load(open(os.path.join(os.path.dirname(__file__), 'support', 'labelled', 'events.json'), encoding='utf-8'))
NAMES = labelled.codes()


def single(fields):
	assert all(len(v) == 1 for v in fields.values()), fields
	return dict((k, v[0]) for k, v in fields.items())


def expected(pairs):
	return dict((NAMES.get(c, c), v) for k, v in pairs if k != '_' and v != '' for c in k.split('+'))


def indexed(pairs):
	"""expected(pairs) without a value under a name written in full that is quoted or holds a backslash."""
	coded = re.compile(r'[A-Za-z][A-Za-z0-9](?:\+[A-Za-z][A-Za-z0-9])*$')
	safe = re.compile(r'[^ \t\n\v\f\r"|\\]+$')
	return expected([(k, v) for k, v in pairs if coded.match(k) or k == '_' or safe.match(v)])


@pytest.mark.parametrize('fixture', FIXTURES, ids=[f['name'] for f in FIXTURES])
def test_a_labelled_event_gets_the_fields_of_its_original_text(fixture):
	assert single(labelled.Rules(fixture['stanza']).fields(fixture['event'])) == fixture['fields']


@pytest.mark.parametrize('value', labelled.ADVERSARIAL)
def test_values_that_look_like_pairs_are_read_whole(value):
	tested = 0
	for f in FIXTURES:
		rules = labelled.Rules(f['stanza'])
		template_id, ts, pairs = labelled.parse(f['event'])
		named = [i for i, (k, _) in enumerate(pairs) if k != '_']
		for n in range(1, 7):
			if len(named) < n:
				break
			changed = [(k, value if i in named[:n] else v) for i, (k, v) in enumerate(pairs)]
			text = labelled.encode(template_id, changed, ts)
			if text is None:
				# the writer sends such an event whole
				assert labelled.pair('A0', value) is None
				continue
			assert single(rules.fields(text)) == expected(changed), (f['name'], n, text)
			tested += 1
	assert tested or labelled.pair('A0', value) is None


def test_an_empty_value_and_a_slot_give_no_field():
	rules = labelled.Rules('tenx_encoded')
	assert rules.fields('~(abcdEFGH12 C3|"" _|1 _|x AD|y') == {'Computer': ['y']}
	assert rules.fields('~(abcdEFGH12 _|"a b" _|1') == {}


def test_a_name_outside_the_codes_file_is_read_by_its_own_name():
	rules = labelled.Rules('tenx_encoded')
	text = '~(abcdEFGH12 1700000000 C3|1 _|2 app.tier/x|web other|"a b" AD|y'
	assert single(rules.fields(text)) == {'EventCode': '1', 'app.tier/x': 'web', 'other': 'a b', 'Computer': 'y'}


@pytest.mark.parametrize('text', [
	'~h,1,2,3',
	'~h,A0=1 BV=2',
	'date=2026-11-15 C3=1 srcip=10.0.0.1',
	'C3=4688 AD=x',
	'~(abc C3=1',
	'~(abcd C3=1',
	'~(abcdEFGH12" C3|1',
])
def test_an_event_that_is_not_labelled_gets_nothing(text):
	assert labelled.Rules('tenx_encoded').fields(text) == {}


def test_every_stanza_with_the_class_reads_the_same_way():
	text = FIXTURES[0]['event']
	stanzas = [s for s in labelled.conf('props.conf').sections()
		if labelled.conf('props.conf').has_option(s, 'REPORT-000tenxl')]
	assert len(stanzas) >= 8
	got = [labelled.Rules(s).fields(text) for s in stanzas]
	assert all(g == got[0] for g in got)


# Windows 4663 with joined keys, as the engine writes it.
JOINED_4663 = ('~(uhJm7Rq2Lw 1719607650094344000 C3+AE|4663 AD|WS01 AH|0x8020000000000000 AL|12800 '
	'AP|WS01 AT|S-1-5-21-1111111111-2222222222-3333333333-1009 AQ|0x3bbc1 AU+G1|0x910 '
	'AX+GS|C:\\Windows\\System32\\apds.dll B1|%%4416 B0|0x1 AB|4 AF|509328 AI|0 AK|0 AG|54849625-5478-4994-A5BA-3E3B0328C30D '
	'AM|1 AO|252 AW|0x57c B2|S:AI _|2004 _|08 AJ|Microsoft-Windows-Security-Auditing AR|user '
	'AV+GE|C:\\Windows\\System32\\mmc.exe AZ|File AN|2024-06-28T20:47:30.094344Z AY+AC|Security')


class TestJoinedKeys:
	def test_each_code_of_a_joined_key_gets_the_value(self):
		got = single(labelled.Rules('XmlWinEventLog').fields(JOINED_4663))
		assert got == expected(labelled.parse(JOINED_4663)[2])
		for a, b, value in (('EventCode', 'EventID', '4663'), ('ProcessId', 'process_id', '0x910'),
				('ObjectName', 'object_file_path', 'C:\\Windows\\System32\\apds.dll'),
				('ProcessName', 'process', 'C:\\Windows\\System32\\mmc.exe'), ('ObjectServer', 'Channel', 'Security')):
			assert got[a] == got[b] == value

	def test_the_catch_all_never_reads_a_joined_key(self):
		got = labelled.Rules('tenx_encoded').fields('~(abcdEFGH12 C3+AE|1 app.tier|web AY+AC|"a b" other|x')
		assert not [k for k in got if '+' in k or k in ('C3', 'AE', 'AY', 'AC')]
		assert single(got) == {'EventCode': '1', 'EventID': '1', 'ObjectServer': 'a b', 'Channel': 'a b',
			'app.tier': 'web', 'other': 'x'}

	def test_a_code_is_found_only_as_a_whole_element(self):
		got = single(labelled.Rules('tenx_encoded').fields('~(abcdEFGH12 AEx|1 C3+AD|2 xC3|3'))
		assert got == {'AEx': '1', 'EventCode': '2', 'Computer': '2', 'xC3': '3'}

	@pytest.mark.parametrize('value', ['a" C3+AE|1', 'x" AY+AC|', '"q" AX+GS|"y"'])
	def test_the_writer_refuses_a_quote_before_a_joined_key(self, value):
		assert labelled.pair('CB', value) is None

	def test_a_quoted_value_ends_before_a_joined_key(self):
		got = single(labelled.Rules('tenx_encoded').fields('~(abcdEFGH12 CB|"cmd "x" y" AY+AC|Security'))
		assert got == {'CommandLine': 'cmd "x" y', 'ObjectServer': 'Security', 'Channel': 'Security'}


class TestMarked:
	@pytest.mark.parametrize('fixture', FIXTURES, ids=[f['name'] for f in FIXTURES])
	def test_a_marked_event_gets_the_same_fields_at_index_time(self, fixture):
		assert single(labelled.IndexedRules().fields(labelled.marked(fixture['event']))) == fixture['fields']

	@pytest.mark.parametrize('fixture', FIXTURES, ids=[f['name'] for f in FIXTURES])
	def test_a_marked_event_of_an_unlisted_sourcetype_indexes_no_field(self, fixture):
		assert labelled.IndexedRules(listed=False).fields(labelled.marked(fixture['event'])) == {}

	@pytest.mark.parametrize('fixture', FIXTURES, ids=[f['name'] for f in FIXTURES])
	def test_each_event_is_read_by_one_set_of_rules(self, fixture):
		event = fixture['event']
		assert labelled.IndexedRules().fields(event) == {}
		assert labelled.Rules(fixture['stanza']).fields(labelled.marked(event)) == {}
		for stanza, cls in (('source::XmlWinEventLog:Security', 'REPORT-000tenxl_win'),
				('source::XmlWinEventLog:Microsoft-Windows-Sysmon/Operational', 'REPORT-000tenxl_sysmon')):
			assert labelled.Rules(stanza, cls=cls).fields(labelled.marked(event)) == {}

	@pytest.mark.parametrize('value', labelled.ADVERSARIAL + ['"C:\\a b.exe"', '"x" y', 'x "y"', '"', '"""', 'a\\b'])
	def test_values_with_quotes_and_backslashes_are_read_whole(self, value):
		tested = 0
		for f in FIXTURES:
			template_id, ts, pairs = labelled.parse(f['event'])
			named = [i for i, (k, _) in enumerate(pairs) if k != '_']
			changed = [(k, value if i in named[:3] else v) for i, (k, v) in enumerate(pairs)]
			text = labelled.encode(template_id, changed, ts)
			if text is None:
				continue
			assert single(labelled.IndexedRules().fields(labelled.marked(text))) == indexed(changed), text
			tested += 1
		assert tested or labelled.pair('A0', value) is None

	def test_a_value_that_starts_and_ends_with_a_quote_keeps_both(self):
		text = '~(abcdEFGH12! BM+CB|""C:\\a b.exe"" BI+GF|"C:\\a b.exe" AY+AC|""x" y" C3|""z""'
		got = single(labelled.IndexedRules().fields(text))
		assert got['CommandLine'] == '"C:\\a b.exe"' and got['NewProcessName'] == 'C:\\a b.exe'
		assert got['ObjectServer'] == '"x" y' and got['EventCode'] == '"z"'
		assert 'tenx_q' not in got

	def test_a_codes_transform_matches_only_an_event_with_a_nonempty_pair_of_one_of_its_codes(self):
		rules = labelled.IndexedRules()
		codes = [(names, regex) for kind, names, (regex, _) in [r for r in rules.rules if r[0] == 'codes']]
		pairs = rules.pairs('~(abcdEFGH12! DL|stdout DH+DM|accounting AA|"" _|x')
		matched = [names for names, regex in codes if regex.search(pairs)]
		assert len(codes) > 2 and len(matched) == 1
		assert {NAMES['DL'], NAMES['DH'], NAMES['DM']} <= {n for n, _ in matched[0]}
		assert not [names for names, regex in codes if regex.search(rules.pairs('~(abcdEFGH12! AA|"" _|x'))]

	def test_a_name_written_in_full_is_indexed_only_with_a_bare_value_without_a_backslash(self):
		text = '~(abcdEFGH12! app|web path|"a b" dir|C:\\x mode|"q" level|info'
		assert single(labelled.IndexedRules().fields(text)) == {'app': 'web', 'level': 'info'}
