"""
Pairs written NAME=VALUE beside CODE|VALUE pairs: the fields the Receiver's option lists, by the name of the codes file.
Every reader of the text takes both, and an event with no listed field reads as one written by codes alone.
"""
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'tenx-for-splunk', 'bin'))

from support import labelled
from test_labelled_inflate import one_template, run
import tenx_label_check as check
import tenx_prefilter_parser as prefilter

HEAD = '~(abcdEFGH12 1700000000 '
CODES = check.names(check.default_transforms())
XML = 'source::XmlWinEventLog:Security'
SYSMON = 'source::XmlWinEventLog:Microsoft-Windows-Sysmon/Operational'


def read(text):
	"""The fields the search-time rules, the index-time rules and the label check read, which must be the same."""
	at_search = labelled.Rules('tenx_encoded').fields(HEAD + text)
	assert labelled.IndexedRules().fields(labelled.marked(HEAD + text)) == at_search
	assert all(len(v) == 1 for v in at_search.values()), at_search
	out = dict((k, v[0]) for k, v in at_search.items())
	assert check.expected(HEAD + text, CODES) == out
	return out


def rebuilt(text, n):
	"""The values tx takes from the text, in order, through a template that writes each of its n pairs."""
	template = ['<']
	for i in range(n):
		template += [i, '><' if i < n - 1 else '>']
	lookups, template_id = one_template(template)
	event = run(['~(%s %s' % (template_id, text)], lookups)[0]
	assert not event.get('tenx_expand_refused'), event
	return event['_raw'][1:-1].split('><')


@pytest.mark.parametrize('text, want', [
	('EventCode=4658 AD|ws1 AF|9', [('EventCode', '4658'), ('Computer', 'ws1'), ('EventRecordID', '9')]),
	('AD|ws1 EventCode=4658', [('Computer', 'ws1'), ('EventCode', '4658')]),
	# not bare, so written by its code
	('C3|"46 58" AD|ws1', [('EventCode', '46 58'), ('Computer', 'ws1')]),
	# a quoted value before a name
	('CB|"cmd /c "x"" LogonType=3 AD|ws1', [('CommandLine', 'cmd /c "x"'), ('LogonType', '3'), ('Computer', 'ws1')]),
	('CB|"cmd /c "x" y" LogonType=3', [('CommandLine', 'cmd /c "x" y'), ('LogonType', '3')]),
	('CB|"" LogonType=3', [('CommandLine', ''), ('LogonType', '3')]),
	# names that have the shape of a code, and a name with a dot
	('vd=root ID=7 AD|ws1', [('vd', 'root'), ('ID', '7'), ('Computer', 'ws1')]),
	('Logon_Information.Logon_Type=3 AD|ws1', [('Logon_Information.Logon_Type', '3'), ('Computer', 'ws1')]),
	# : . - and \ in a bare value
	('Computer=fe80::1-a.b ProcessName=C:\\Windows\\x.exe C3|1',
		[('Computer', 'fe80::1-a.b'), ('ProcessName', 'C:\\Windows\\x.exe'), ('EventCode', '1')]),
	# a listed field beside the joined key it left
	('EventCode=4663 AE|4663 AY+AC|Security', [('EventCode', '4663'), ('EventID', '4663'), (('ObjectServer', 'Channel'), 'Security')]),
])
def test_names_and_codes_read_side_by_side(text, want):
	fields = {}
	for names, value in want:
		for name in names if isinstance(names, tuple) else (names,):
			if value:
				fields[name] = value
	assert read(text) == fields
	assert rebuilt(text, len(want)) == [v for _, v in want]
	assert labelled.parse(HEAD + text)[2] == [(k, v) for (k, _), (_, v) in zip(labelled.parse(HEAD + text)[2], want)]


@pytest.mark.parametrize('value', [
	'say" Account: x', 'a "b" Word:c', 'x" Name= y', 'run "a" --type=x', 'run "a" b="c d"', 'run "a" b="c"'])
def test_a_value_of_an_event_written_by_codes_is_read_whole(value):
	"""A " followed by a word that starts no pair does not end a value."""
	text = 'CB|"%s" AD|ws1' % value
	assert read(text) == {'CommandLine': value, 'Computer': 'ws1'}
	assert rebuilt(text, 2) == [value, 'ws1']


@pytest.mark.parametrize('value', ['a" EventCode=1', 'a" Other.name=1 b', 'a" x="1"', 'a" C3|1', 'a" x='])
def test_the_writer_sends_an_event_whole_when_a_value_holds_a_quote_before_a_pair(value):
	assert labelled.pair('CB', value) is None


@pytest.mark.parametrize('value, text', [('4658', ' EventCode=4658'), ('a:b.c-d', ' EventCode=a:b.c-d'), ('', ' C3|""'),
	('a b', ' C3|"a b"'), ('a=b', ' C3|"a=b"'), ('a|b', ' C3|"a|b"'), ('a"b', ' C3|"a"b"')])
def test_only_a_bare_value_is_written_after_a_name(value, text):
	assert labelled.pair('C3', value) == text
	assert labelled.pair('C3', value, ()) == (' C3|' + value if re.fullmatch('[a-z0-9:.-]+', value) else text)


def test_an_empty_list_writes_codes_alone():
	written_by_codes = [f for f in labelled.fixtures() if not f['name'].endswith(' list') and not f['name'].endswith(' listed')]
	assert written_by_codes
	for f in written_by_codes:
		again = labelled.with_names(f, ())
		assert (again['event'], again['labelledTemplate']) == (f['event'], f['labelledTemplate'])


def test_every_name_of_the_codes_file_with_the_shape_of_a_name_is_read():
	rules, ix = labelled.Rules('tenx_encoded'), labelled.IndexedRules()
	for name in labelled.LISTABLE:
		text = HEAD + 'CB|"a "b"" %s=v1 AD|ws1' % name
		want = {'CommandLine': ['a "b"'], 'Computer': ['ws1']}
		want.setdefault(name, []).insert(len(want.get(name, ())) if name == 'CommandLine' else 0, 'v1')
		got = rules.fields(text)
		assert dict((k, sorted(v)) for k, v in got.items()) == dict((k, sorted(v)) for k, v in want.items()), name
		if name not in ('CommandLine', 'Computer'):
			assert ix.fields(labelled.marked(text)) == want, name


def test_the_names_that_cannot_be_listed_hold_a_hyphen_or_a_slash():
	left = [n for n in labelled.NAME_CODES if n not in labelled.LISTABLE and n != 'tenx_sourcetype']
	assert left and all(n.startswith('kubernetes.') and re.search('[-/]', n) for n in left)


@pytest.mark.parametrize('stanza, cls, pairs', [
	(XML, 'REPORT-000tenxl_win', 'C3|5156 AD|ws1 DestAddress|10.0.0.8 SourceAddress|10.0.0.9 Application|\\device\\x.exe DestPort|53 FilterRTID|70000'),
	(XML, 'REPORT-000tenxl_win', 'C3|4798 TargetDomainName|WS1'),
	(XML, 'REPORT-000tenxl_win', 'C3|4624 IpAddress|10.0.0.7'),
	(XML, 'REPORT-000tenxl_win', 'C3|4624 IpAddress|127.0.0.1'),
])
def test_the_rules_that_derive_fields_read_names(stanza, cls, pairs):
	rules = labelled.Rules(stanza, cls=cls)
	split = [p.split('|') for p in pairs.split(' ')]
	coded = labelled.encode('abcdEFGH12', split, listed=())
	named = labelled.encode('abcdEFGH12', split, listed=labelled.LISTABLE)
	assert coded.count('=') == 0 and named.count('=') >= 2
	assert rules.fields(named) == rules.fields(coded)
	assert rules.fields(coded) or '127.0.0.1' in pairs


def test_a_registry_value_ends_before_a_name():
	code = labelled.NAME_CODES['Details']
	got = labelled.Rules(SYSMON, cls='REPORT-000tenxl_sysmon').fields(HEAD + '%s|"DWORD (0x00000001)" EventCode=13' % code)
	assert got == {'RegistryValueType': ['DWORD'], 'RegistryValueData': ['0x00000001']}


def terms(text):
	"""The terms Splunk indexes for a text: the runs between major breakers, and their pieces between minor ones."""
	major = [t for t in re.split(r'[\[\]<>(){}|!;,\'"\n\r\t &?+*]', text.lower()) if t]
	return set(major) | set(p for t in major for p in re.split(r'[/:=@.\-$#%\\_]', t) if p)


@pytest.mark.parametrize('listed', [(), labelled.LISTED])
def test_a_search_for_a_value_selects_the_event_in_either_form(listed):
	# The prefilter requires each piece of a word as a term of its own.
	text = labelled.encode('abcdEFGH12', [('C3', '14658'), ('AD', 'ws01.corp.example'), ('BG', '0xc000006d')], listed=listed)
	for word in ('14658', 'ws01.corp.example'):
		got = prefilter.prefilter(('text', word), {}, None, frozenset(['14658']))
		required = re.findall(r'TERM\(([^)]*)\)', got)
		assert required and set(required) <= terms(text), (word, got)
	assert ('eventcode=14658' in terms(text)) == bool(listed)
