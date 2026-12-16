"""
A labelled compact event read under its original sourcetype, when that sourcetype has the label rules, is read as
typed: `tx` rebuilds its text and leaves the fields Splunk gave it, and the field replay holds no rule of a
sourcetype whose compact events are all read so. tenx_replay_builder.read_as_typed(), as_read_step(),
text_rule_steps() and the macros tenx-label-read and tenx-label-clear.
"""
import configparser
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'tenx-for-splunk', 'bin'))
sys.path.insert(0, os.path.join(ROOT, 'tests'))

import tenx_replay_builder as b  # noqa: E402
from support.spl_model import Model, visible  # noqa: E402

LABEL = {'REPORT-000tenxl': 'tenxl, tenxl-2, tenxl-any'}
TRANSFORMS = {
	'system_xml_block': {'REGEX': r'(?ms)<System(?:\s+[^>]+)?>(.*?)<\/System>', 'FORMAT': 'System_Props_Xml::$1'},
	'userdata_xml_block': {'REGEX': r'(?ms)<UserData(?:\s+[^>]+)?>(.*?)<\/UserData>', 'FORMAT': 'UserData_Xml::$1'},
	'logfilecleared_xml_block': {'SOURCE_KEY': 'UserData_Xml', 'REGEX': r'(?ms)<LogFileCleared(?:\s+[^>]+)?>(.*?)<\/LogFileCleared>',
								 'FORMAT': 'LogFileCleared_Xml::$1'},
	'system_props_xml_kv': {'SOURCE_KEY': 'System_Props_Xml', 'REGEX': r'(?ms)<(\w*)>([^<]*)<\/\1>', 'FORMAT': '$1::$2'},
}
XML = ('<Event><System>\n  <EventID>4624</EventID><Computer>dc1</Computer></System>'
	   '<UserData><LogFileCleared><SubjectUserName>bob</SubjectUserName></LogFileCleared></UserData></Event>')


def stanza(name, **rules):
	return b.Stanza(name, dict(rules), {})


def stanzas():
	return [stanza('default'),
			stanza('XmlWinEventLog', **dict(LABEL, **{'REPORT-0xml_block_extract': 'system_xml_block, userdata_xml_block',
													  'REPORT-0xml_kv_extract': 'system_props_xml_kv',
													  'EVAL-k': '"win"'})),
			stanza('source::XmlWinEventLog:Security', **{'REPORT-logfilecleared_block_extract': 'logfilecleared_xml_block'}),
			stanza('fgt', **{'EVAL-k': '"fgt"'})]


def counts(**rows):
	"""{(original, indexed under): {'all', 'tilde', 'labelled'}} from name=(original, under, all, tilde, labelled)."""
	return dict(((o, u), {'all': a, 'tilde': t, 'labelled': lab}) for o, u, a, t, lab in rows.values())


def test_a_sourcetype_whose_events_are_labelled_or_sent_whole_under_it_is_read_as_typed():
	typed, whole = b.read_as_typed(counts(w=('XmlWinEventLog', 'XmlWinEventLog', 100, 90, 90)), ['XmlWinEventLog'])
	assert (typed, whole) == (['XmlWinEventLog'], False)


@pytest.mark.parametrize('rows', [
	{'plain': ('XmlWinEventLog', 'XmlWinEventLog', 100, 95, 90)},
	{'lab': ('XmlWinEventLog', 'XmlWinEventLog', 100, 100, 100), 'other': ('XmlWinEventLog', 'tenx_encoded', 5, 5, 5)},
	{'no_rules': ('fgt', 'fgt', 10, 10, 10)},
])
def test_a_sourcetype_with_plain_compact_events_or_labelled_events_read_otherwise_is_replayed(rows):
	assert b.read_as_typed(counts(**rows), ['XmlWinEventLog'])[0] == []


def test_events_sent_whole_under_the_compact_sourcetype_need_the_whole_clearing():
	assert b.read_as_typed(counts(w=('app', 'tenx_encoded', 10, 7, 0)), [])[1] is True
	assert b.read_as_typed(counts(w=('app', 'tenx_encoded', 10, 10, 0)), [])[1] is False


def test_the_replay_holds_no_rule_of_a_sourcetype_read_as_typed():
	both = b.build(stanzas(), [('XmlWinEventLog', 'XmlWinEventLog:Security', 'h'), ('fgt', 'f', 'h')], {}, transforms=TRANSFORMS,
				   typed=['XmlWinEventLog']).spl()
	assert '"fgt"' in both and '"win"' not in both
	alone = b.build(stanzas(), [('XmlWinEventLog', 'XmlWinEventLog:Security', 'h')], {}, transforms=TRANSFORMS,
					typed=['XmlWinEventLog']).spl()
	assert '"win"' not in alone and 'extract' in alone
	assert len(alone) < len(b.build(stanzas(), [('XmlWinEventLog', 'XmlWinEventLog:Security', 'h')], {},
										transforms=TRANSFORMS).spl())


def test_a_rule_that_reads_only_labelled_text_is_not_run_again():
	transforms = dict(TRANSFORMS, tenx_label_win={'REGEX': r'\A~\([A-Za-z0-9]{10}(?: (\S+))', 'FORMAT': 'dest::$1'})
	sts = stanzas()
	sts[2] = stanza('source::XmlWinEventLog:Security', **{'REPORT-logfilecleared_block_extract': 'logfilecleared_xml_block',
														  'REPORT-000tenxl_win': 'tenx_label_win'})
	alone = b.build(sts, [('XmlWinEventLog', 'XmlWinEventLog:Security', 'h')], {}, transforms=transforms,
					typed=['XmlWinEventLog']).spl()
	assert 'LogFileCleared_Xml=' in alone and 'dest=' not in alone


def test_a_unit_read_as_typed_runs_only_the_source_stanzas_recorded_for_it():
	seen = {'sources': {'f'}, 'hosts': {'h'}}
	unit = b.build_unit(stanzas(), 'fgt', seen, {}, transforms=TRANSFORMS, typed=['fgt']).spl()
	assert 'LogFileCleared_Xml' not in unit and 'System_Props_Xml' not in unit


def test_no_step_reads_a_matched_name_under_a_wildcard():
	replay = b.build(stanzas(), [('fgt', 'f', 'h')], {}, keep_fields=['user'], transforms=TRANSFORMS,
					 keep_by_sourcetype={'fgt': ['user', 'dvc']}, whole=False).spl()
	assert '<<MATCHSTR>>' not in replay.replace('tag::<<MATCHSTR>>', '')
	assert 'foreach * ' not in replay
	assert '<<MATCHSTR>>' not in b.tx_extract(['user', 'dvc', 'Computer'], computed=['Computer'])
	assert 'foreach * ' in b.build(stanzas(), [('fgt', 'f', 'h')], {}).spl()


def labelled_event(**more):
	event = {'_raw': XML, 'tenx_compact_raw': '~(abcdEFGH12 1700000000000 A0|4624', 'sourcetype': 'XmlWinEventLog',
			 'source': 'XmlWinEventLog:Security', 'host': 'h', 'tenx_sourcetype': 'XmlWinEventLog', 'EventID': '4624',
			 'Computer': 'dc1', 'tenx_hide_others': '1'}
	event.update(more)
	return event


def run_replay(event, typed=('XmlWinEventLog',)):
	replay = b.build(stanzas(), [('XmlWinEventLog', 'XmlWinEventLog:Security', 'h')], {}, transforms=TRANSFORMS,
					 typed=list(typed)).spl()
	read = b.label_read_definition(b.label_sourcetypes(stanzas()))
	Model(commands={'extract': extract, 'typer': lambda e, _: None, 'tags': lambda e, _: None}).run(read + ' | ' + replay, [event])
	return event


def extract(event, _):
	"""Splunk's extract marks the events it reads; it reads none hidden from it (no text, a placeholder sourcetype)."""
	if event.get('_raw') and event.get('sourcetype') not in (b.PLACEHOLDER, 'tenx_none', 'tenx_replayed'):
		event['__extracted'] = True


def test_a_labelled_event_read_under_its_sourcetype_keeps_its_fields_and_gets_the_text_fields():
	event = run_replay(labelled_event())
	assert event['tenx_asis'] == '1' or event['tenx_asis'] == 1
	assert event.get('tenx_rst') is None and not event.get('__extracted')
	assert (event['EventID'], event['Computer']) == ('4624', 'dc1')
	assert event['System_Props_Xml'] == '<EventID>4624</EventID><Computer>dc1</Computer>'
	assert event['UserData_Xml'] == '<LogFileCleared><SubjectUserName>bob</SubjectUserName></LogFileCleared>'
	assert event['LogFileCleared_Xml'] == '<SubjectUserName>bob</SubjectUserName>'
	assert 'tenx_xt' not in event


def test_an_empty_match_gives_no_text_field():
	empty = XML.replace('<LogFileCleared><SubjectUserName>bob</SubjectUserName></LogFileCleared>', '')
	event = run_replay(labelled_event(_raw=empty))
	assert event.get('UserData_Xml') is None and event.get('LogFileCleared_Xml') is None
	assert event['System_Props_Xml'] == '<EventID>4624</EventID><Computer>dc1</Computer>'


def test_a_text_field_the_event_has_keeps_its_value():
	assert run_replay(labelled_event(System_Props_Xml='kept'))['System_Props_Xml'] == 'kept'


def test_a_source_stanza_rule_applies_only_where_its_source_matches():
	event = run_replay(labelled_event(source='XmlWinEventLog:System'))
	assert 'UserData_Xml' in event and 'LogFileCleared_Xml' not in event


@pytest.mark.parametrize('more', [
	{'sourcetype': 'tenx_encoded'},
	{'tenx_compact_raw': '~abcdEFGH12,4624'},
])
def test_a_labelled_event_read_under_another_sourcetype_and_a_plain_one_are_not_read_as_typed(more):
	event = run_replay(labelled_event(**more), typed=())
	assert event.get('tenx_asis') is None and 'System_Props_Xml' not in event


def shipped_macro(name):
	conf = configparser.RawConfigParser(strict=False, interpolation=None)
	conf.read(os.path.join(ROOT, 'tenx-for-splunk', 'default', 'macros.conf'), encoding='utf-8')
	return conf.get(name, 'definition')


@pytest.mark.parametrize('more,cleared', [
	({}, False),
	({'sourcetype': 'tenx_encoded'}, True),
	({'tenx_sourcetype': 'XmlWinEventLog:Other'}, True),
])
def test_the_label_clear_leaves_exactly_the_events_the_replay_reads_as_typed(more, cleared):
	event = labelled_event(**more)
	Model().run(shipped_macro('tenx-label-read') + ' | ' + shipped_macro('tenx-label-clear'), [event])
	assert ('EventID' not in event) is cleared
	replay = labelled_event(**more)
	run_replay(replay, typed=())
	assert (replay.get('tenx_asis') is None) is cleared


def test_the_shipped_label_read_is_what_the_rebuild_writes_for_the_shipped_stanzas():
	props = configparser.RawConfigParser(strict=False, interpolation=None)
	props.optionxform = str
	props.read(os.path.join(ROOT, 'tenx-for-splunk', 'default', 'props.conf'), encoding='utf-8')
	sts = b.label_sourcetypes([stanza(s, **dict(props.items(s))) for s in props.sections()])
	assert 'XmlWinEventLog' in sts and b.label_read_definition(sts) == shipped_macro('tenx-label-read')


def test_the_shipped_label_clear_clears_and_the_rebuild_turns_it_off_when_every_labelled_event_is_marked():
	assert shipped_macro('tenx-label-clear') == b.label_clear_definition(True)
	assert 'tenx_lc=null()' in b.label_clear_definition(False) and '`' not in b.label_clear_definition(False)
	sts = ['XmlWinEventLog']
	assert not b.label_clear_needed(counts(w=('XmlWinEventLog', 'XmlWinEventLog', 100, 90, 90)), sts)
	assert not b.label_clear_needed(counts(p=('app', 'tenx_encoded', 10, 10, 0)), sts)
	assert b.label_clear_needed(counts(w=('XmlWinEventLog', 'tenx_encoded', 10, 10, 10)), sts)
	assert b.label_clear_needed(counts(f=('fgt', 'fgt', 10, 10, 10)), sts)


def test_with_the_clearing_off_a_marked_event_keeps_its_fields():
	event = labelled_event()
	Model(macros={'tenx-label-clear': b.label_clear_definition(False)}).run(
		shipped_macro('tenx-label-read') + ' | `tenx-label-clear`', [event])
	assert event['EventID'] == '4624'


def test_the_tx_shape_hides_an_event_read_as_typed_from_its_extract():
	from test_replay_indexed_per_sourcetype import macros_conf, tx_steps
	event = labelled_event()
	del event['tenx_hide_others']
	event['_raw'] = event['tenx_compact_raw']
	conf = macros_conf()
	macros = dict((n, conf.get(n, 'definition')) for n in ('tenx-whole-hide', 'tenx-whole-restore'))
	replay = b.build(stanzas(), [('XmlWinEventLog', 'XmlWinEventLog:Security', 'h')], {}, transforms=TRANSFORMS,
					 typed=['XmlWinEventLog']).spl()
	macros.update({'tenx-inflate': 'eval _raw=%s' % b.spl_string(XML), 'tenx-replay': replay, 'tenx-extract': 'extract',
				   'tenx-label-read': b.label_read_definition(['XmlWinEventLog'])})
	seen = []
	Model(commands={'extract': lambda e, _: seen.append(e.get('sourcetype')), 'typer': lambda e, _: None,
					'tags': lambda e, _: None}, macros=macros).run(tx_steps('`tenx-replay`'), [event])
	assert set(seen) <= {b.PLACEHOLDER, 'tenx_replayed', 'tenx_none'}
	assert (visible(event)['EventID'], visible(event)['_raw']) == ('4624', XML)
	assert visible(event)['System_Props_Xml'].startswith('<EventID>')
