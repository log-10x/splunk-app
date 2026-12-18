"""
What `tx` gives a labelled compact event besides the fields its pairs carry: a labelled event read as typed gets
the fields the text rules read from its rebuilt text, the keys of a JSON text its pairs do not give, and the event
types and tags of that text. Marked (`!`) and unmarked labelled
events are read the same way; an event sent as its own text under its original sourcetype is left as Splunk read it.
tenx_replay_builder.label_sourcetypes(), text_outputs(), text_rule_steps(), json_text_steps() and tags_block().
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
CLASSIC = ('11/23/2020 01:01:37 PM\nLogName=Security\nEventCode=5156\nComputerName=dc1\n'
		   'Message=The Windows Filtering Platform has permitted a connection.\n\nNetwork Information:\n'
		   '\tSource Address:\t\t10.0.1.14\n\tDestination Address:\t10.0.1.12\n\nChanged Attributes:\n'
		   '\tSAM Account Name:\tGuests\n\tSID History:\t\t-\n\nAdditional Information:\n\tPrivileges:\t\t-')
TRANSFORMS = {
	'creation_time_for_wineventlog': {
		'REGEX': r'^(?<event_time>\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}:\d{2}(?:\.\d{3})?\s+(?:AM|PM))'},
	'msad_attribute_changes_from_raw1': {
		'SOURCE_KEY': '_raw', 'REGEX': r'(?ms).*Changed Attributes:\s*\n(.*?)\s*\n\s*Additional Information:',
		'FORMAT': 'MSADChangedAttributes::"$1"'},
	'src_for_windows_security': {
		'REGEX': r'(?ms)EventCode=(5156|5157)(?:\n|\r).*Source Address:\s*(?<src>(?<src_ip>[^\n\r]+))'},
	'dest_for_windows_security': {
		'REGEX': r'(?ms)EventCode=(5156|5157)(?:\n|\r).*Destination Address:\s*(?<dest>(?<dest_ip>[^\n\r]+))'},
	'wel-message': {'REGEX': r'(?sm)^(?<_pre_msg>.+)\nMessage=(?<Message>.+)$', 'CLEAN_KEYS': 'false'},
	'wel-col-kv': {'SOURCE_KEY': 'Message', 'REGEX': r'\n([^:\n\r]+):[ \t]++([^\n]*)', 'FORMAT': '$1::$2', 'MV_ADD': 'true'},
	'object_name': {'SOURCE_KEY': 'Object_Name', 'REGEX': r'^((?:.*[\\/]+)*([^-].*))$',
					'FORMAT': 'object_file_path::$1 object_file_name::$2'},
}


def stanza(name, **rules):
	return b.Stanza(name, dict(rules), {})


def classic_stanzas():
	return [stanza('default'),
			stanza('WinEventLog', **LABEL),
			stanza('source::WinEventLog:Security', **{
				'REPORT-0dest_for_windows_security': 'dest_for_windows_security',
				'REPORT-0src_for_windows_security': 'src_for_windows_security',
				'REPORT-creation_time_for_wineventlog': 'creation_time_for_wineventlog',
				'REPORT-msad_attribute_changes_for_windows_security': 'msad_attribute_changes_from_raw1',
				'REPORT-object': 'object_name'}),
			stanza('source::(WMI:WinEventLog|WinEventLog)...', **{'REPORT-0MESSAGE': 'wel-message, wel-col-kv'})]


# --- which transforms the text rules read ---------------------------------------------------------------------

@pytest.mark.parametrize('transform,outputs', [
	({'REGEX': r'<Computer>([^<]+)</Computer>', 'FORMAT': 'dest::$1'}, [('dest', 1)]),
	({'REGEX': r'(?ms)Attributes:\s*\n(.*)', 'FORMAT': 'MSADChangedAttributes::"$1"'}, [('MSADChangedAttributes', 1)]),
	({'REGEX': r'^(?<event_time>\d+)'}, [('event_time', 1)]),
	({'REGEX': r'EventCode=(5156|5157).*Source Address:\s*(?<src>(?<src_ip>\S+))'}, [('src', 2), ('src_ip', 3)]),
	({'REGEX': r'(?sm)^(?<_pre_msg>.+)\nMessage=(?<Message>.+)$'}, [('Message', 2)]),
	({'REGEX': r'[(](a)\((?:b)(?=c)(?<!d)(?P<x>e)'}, [('x', 2)]),
	({'REGEX': r'^((?:.*[\\/]+)*([^-].*))$', 'FORMAT': 'object_file_path::$1 object_file_name::$2'},
	 [('object_file_path', 1), ('object_file_name', 2)]),
	({'REGEX': r'(?ms)<EventData(?:\s+[^>]+)?>(.*?)<\/EventData>', 'FORMAT': 'EventData_Xml::$1', 'MV_ADD': '1'},
	 [('EventData_Xml', 1)]),
])
def test_a_transform_with_literal_field_names_gives_each_its_group(transform, outputs):
	assert b.text_outputs(transform) == outputs


@pytest.mark.parametrize('transform', [
	{'REGEX': r'\n([^:\n\r]+):[ \t]++([^\n]*)', 'FORMAT': '$1::$2'},
	{'REGEX': r'(?<_KEY_1>\w+)=(?<_VAL_1>\w+)'},
	{'DELIMS': '"\\n","="'},
	{'REGEX': r'(a)', 'FORMAT': 'x::"fixed"'},
	{'REGEX': r'(a)', 'FORMAT': 'x::$2'},
	{'REGEX': r'\Q(\E(a)', 'FORMAT': 'x::$1'},
	{'REGEX': r'(?<_pre>.+)'},
])
def test_a_transform_whose_names_or_values_the_text_rules_cannot_follow_is_left_out(transform):
	assert b.text_outputs(transform) is None


# --- classic Windows: fields read from the rebuilt text ------------------------------------------------------

def classic_event(compact, **more):
	event = {'_raw': CLASSIC, 'tenx_compact_raw': compact, 'sourcetype': 'WinEventLog', 'source': 'WinEventLog:Security',
			 'host': 'h', 'tenx_sourcetype': 'WinEventLog', 'EventCode': '5156', 'ComputerName': 'dc1',
			 'Message': 'The Windows Filtering Platform has permitted a connection.', 'dest': 'dc1', 'src_ip': '10.0.1.14',
			 'tenx_hide_others': '1'}
	event.update(more)
	return event


def run(event, sts, typed, typer=None, tags=None):
	replay = b.build(sts, [(event['tenx_sourcetype'], event['source'], 'h')], {}, transforms=TRANSFORMS, typed=typed).spl()
	read = b.label_read_definition(b.label_sourcetypes(sts))
	commands = {'extract': extract, 'typer': typer or (lambda e, _: None), 'tags': tags or (lambda e, _: None)}
	Model(commands=commands).run('eval tenx_lr=null() | ' + read + ' | ' + replay, [event])
	return event


def extract(event, _):
	if event.get('_raw') and event.get('sourcetype') not in (b.PLACEHOLDER, 'tenx_none', 'tenx_replayed'):
		event['__extracted'] = True
		if event.get('sourcetype') == 'k8s' and event['_raw'].startswith('{'):
			import json
			for k, v in json.loads(event['_raw']).items():
				event[k] = v if k not in event else [event[k], v] if not isinstance(event[k], list) else event[k] + [v]


@pytest.mark.parametrize('compact', ['~(abcdEFGH12 1606136497000 C3|5156', '~(abcdEFGH12! 1606136497000 C3|5156'])
def test_a_labelled_classic_event_gets_the_fields_of_its_text_the_pairs_do_not_carry(compact):
	event = run(classic_event(compact), classic_stanzas(), ['WinEventLog'])
	assert event.get('tenx_rst') is None and not event.get('__extracted')
	assert event['event_time'] == '11/23/2020 01:01:37 PM'
	assert event['MSADChangedAttributes'] == 'SAM Account Name:\tGuests\n\tSID History:\t\t-'
	assert (event['src'], event['src_ip']) == ('10.0.1.14', '10.0.1.14')
	# Fields the event has keep their values: dest from the computer name, Message from the pair.
	assert event['dest'] == 'dc1'
	assert event['Message'] == 'The Windows Filtering Platform has permitted a connection.'
	assert 'object_file_path' not in event and '_pre_msg' not in event and 'tenx_xt' not in event


def test_a_text_rule_reads_with_the_flags_of_its_own_regex():
	text = 'x\nAttributes:\nA\n\tB\n\nAdditional Information:\n'
	t = {'REGEX': r'(?ms).*Attributes:\s*\n(.*?)\s*\n\s*Additional Information:', 'FORMAT': 'MSADChangedAttributes::"$1"'}
	sts = [stanza('default'), stanza('WinEventLog', **dict(LABEL, **{'REPORT-a': 'a', 'REPORT-b': 'b'}))]
	transforms = {'a': t, 'b': {'REGEX': r'^x(.+)$', 'FORMAT': 'one_line::$1'}}
	steps = ' | '.join(b.text_rule_steps(sts, transforms, ['WinEventLog']))
	event = {'_raw': text, 'tenx_lr': 1, 'tenx_gox': 1, 'sourcetype': 'WinEventLog'}
	Model().run(steps, [event])
	assert event['MSADChangedAttributes'] == 'A\n\tB'
	# Without the s flag, . stops at a line break, so the one-line regex does not match this text.
	assert 'one_line' not in event


def test_an_event_sent_as_its_own_text_is_left_as_splunk_read_it():
	event = run(classic_event(CLASSIC), classic_stanzas(), ['WinEventLog'])
	assert 'event_time' not in event and 'src' not in event and event.get('tenx_asis') in ('1', 1)


# --- event types and tags of the rebuilt text ----------------------------------------------------------------

def typer(event, _):
	if 'connection' in str(event.get('_raw')):
		event['eventtype'] = 'wfp'
	if 'failed' in str(event.get('_raw')):
		event['eventtype'] = [x for x in [event.get('eventtype'), 'err0r'] if x]


def tags(event, _):
	if 'err0r' in (event.get('eventtype') or []):
		event['tag::eventtype'] = ['error']


@pytest.mark.parametrize('compact', ['~(abcdEFGH12 1606136497000 C3|5156', '~(abcdEFGH12! 1606136497000 C3|5156'])
@pytest.mark.parametrize('typed', [['WinEventLog'], []])
def test_a_labelled_event_read_as_typed_gets_the_event_types_and_tags_of_its_text(compact, typed):
	event = classic_event(compact, _raw=CLASSIC + ' failed', eventtype='wineventlog_security')
	run(event, classic_stanzas(), typed, typer, tags)
	assert event['eventtype'] == ['wfp', 'err0r']
	assert event['tag'] == ['error'] and event['tag::eventtype'] == ['error']
	assert not any(k.startswith('tenx_rk') or k.startswith('tenx_go') for k in event)


def test_an_event_sent_as_its_own_text_keeps_the_event_types_splunk_gave_it():
	event = classic_event(CLASSIC + ' failed', _raw=CLASSIC + ' failed', eventtype='as_read', tag='kept')
	run(event, classic_stanzas(), ['WinEventLog'], typer, tags)
	assert (event['eventtype'], event['tag']) == ('as_read', 'kept')


def test_a_search_that_reads_no_event_type_skips_the_tags_step():
	event = classic_event('~(abcdEFGH12 1606136497000 C3|5156', _raw=CLASSIC + ' failed', eventtype='kept',
						  tenx_ndnotags='1')
	run(event, classic_stanzas(), ['WinEventLog'], typer, tags)
	assert event['eventtype'] == 'kept'


def test_the_shipped_tags_macro_recomputes_labelled_events_read_as_typed():
	event = classic_event('~(abcdEFGH12 1606136497000 C3|5156', _raw=CLASSIC + ' failed', tenx_lr='1', eventtype='old')
	other = classic_event('~(abcdEFGH12 1606136497000 C3|5156', _raw=CLASSIC + ' failed', eventtype='other')
	conf = configparser.RawConfigParser(strict=False, interpolation=None)
	conf.read(os.path.join(ROOT, 'tenx-for-splunk', 'default', 'macros.conf'), encoding='utf-8')
	Model(commands={'typer': typer, 'tags': tags}).run(conf.get('tenx-replay-tags', 'definition'), [event, other])
	assert event['eventtype'] == ['wfp', 'err0r'] and other['eventtype'] == 'other'


# --- JSON: the keys the pairs do not give, read from the rebuilt text -----------------------------------------

def json_stanzas():
	return [stanza('default'), stanza('k8s', **dict(LABEL, KV_MODE='json')), stanza('xml', **LABEL)]


def test_a_sourcetype_read_as_json_is_read_as_typed():
	sts = json_stanzas()
	assert b.label_sourcetypes(sts) == ['k8s', 'xml']
	counts = {('k8s', 'k8s'): {'all': 10, 'tilde': 10, 'labelled': 10}}
	assert b.read_as_typed(counts, b.label_sourcetypes(sts))[0] == ['k8s']


K8S = '{"stream":"stdout","log":"started","kubernetes":{"labels":{"app.kubernetes.io/part-of":"p"}},"ports":[1,2]}'


@pytest.mark.parametrize('compact', ['~(abcdEFGH12 1700000000000 DL|stdout', '~(abcdEFGH12! 1700000000000 DL|stdout'])
@pytest.mark.parametrize('typed', [['k8s'], []])
def test_a_labelled_json_event_gets_the_keys_its_pairs_do_not_give(compact, typed):
	event = {'_raw': K8S, 'tenx_compact_raw': compact, 'sourcetype': 'k8s', 'source': 's', 'host': 'h',
			 'tenx_sourcetype': 'k8s', 'stream': 'stdout', 'tenx_hide_others': '1'}
	sts = json_stanzas()
	replay = b.build(sts, [('k8s', 's', 'h')], {}, transforms={}, typed=typed).spl()
	read = 'eval tenx_lr=null() | ' + b.label_read_definition(b.label_sourcetypes(sts))
	Model(commands={'extract': extract, 'spath': spath, 'typer': lambda e, _: None, 'tags': lambda e, _: None}).run(
		read + ' | ' + replay, [event])
	assert event.get('tenx_rst') is None and not event.get('__extracted')
	assert (event['stream'], event['log'], event['kubernetes.labels.app.kubernetes.io/part-of']) == ('stdout', 'started', 'p')
	assert event['ports{}'] == ['1', '2']
	assert not any(k.startswith(('tenx_j', 'tenx_go', 'tenx_wj')) for k in event)


def test_a_key_the_pairs_give_keeps_their_value():
	steps = ' | '.join(b.json_text_steps(json_stanzas(), ['k8s', 'xml']))
	event = {'_raw': K8S, 'tenx_lr': 1, 'tenx_gox': 1, 'sourcetype': 'k8s', 'stream': 'paired'}
	other = {'_raw': K8S, 'tenx_gox': 1, 'sourcetype': 'k8s', 'stream': 'other'}
	Model(commands={'spath': spath}).run(steps, [event, other])
	assert (event['stream'], event['log']) == ('paired', 'started')
	assert other['stream'] == 'other' and 'log' not in other


def test_no_key_step_for_a_sourcetype_not_read_as_json():
	assert b.json_text_steps(json_stanzas(), ['xml']) == []


# --- an event sent as its own text under a sourcetype that indexes JSON at its input --------------------------

def indexed_json_stanzas():
	return [stanza('default'), stanza('_json', INDEXED_EXTRACTIONS='json', KV_MODE='none')]


def spath(event, command):
	"""
	spath input=<field>: the keys of the JSON in that field, nested keys joined with "." and arrays named with {},
	each value added to the event after any value the field has already, as Splunk 10.4.3 does; nothing when the
	field is empty.
	"""
	import json

	def walk(value, path):
		if isinstance(value, dict):
			for k, v in value.items():
				yield from walk(v, path + '.' + k if path else k)
		elif isinstance(value, list):
			for v in value:
				yield from walk(v, path + '{}')
		else:
			yield path, str(value)

	text = event.get(command.split('input=')[1].strip())
	if text:
		for k, v in walk(json.loads(text), ''):
			if k in event:
				event[k] = (event[k] if isinstance(event[k], list) else [event[k]]) + [v]
			else:
				event[k] = v


@pytest.mark.parametrize('typed', [['_json'], []])
def test_an_event_sent_as_its_own_text_under_an_indexed_json_sourcetype_gets_its_keys(typed):
	whole = {'_raw': '{"stream":"stdout","log":"x"}', 'tenx_compact_raw': '{"stream":"stdout","log":"x"}',
			 'sourcetype': '_json', 'source': 's', 'host': 'h', 'tenx_sourcetype': '_json', 'tenx_hide_others': '1'}
	compact = {'_raw': '{"stream":"stderr","log":"y"}', 'tenx_compact_raw': '~(abcdEFGH12! 1700000000000 DL|stderr',
			   'sourcetype': '_json', 'source': 's', 'host': 'h', 'tenx_sourcetype': '_json', 'stream': 'stderr',
			   'tenx_hide_others': '1'}
	replay = b.build(indexed_json_stanzas(), [('_json', 's', 'h')], {}, transforms={}, typed=typed).spl()
	read = 'eval tenx_lr=null() | ' + b.label_read_definition(b.label_sourcetypes(indexed_json_stanzas()))
	Model(commands={'extract': extract, 'spath': spath, 'typer': lambda e, _: None, 'tags': lambda e, _: None}).run(
		read + ' | ' + replay, [whole, compact])
	assert (whole['stream'], whole['log']) == ('stdout', 'x')
	# The marked event keeps its indexed pair and gets the key its pairs do not give.
	assert (compact['stream'], compact['log']) == ('stderr', 'y')
	assert not any(k.startswith('tenx_go') or k.startswith('tenx_j') or k == 'tenx_wj' for k in list(whole) + list(compact))


def test_no_json_step_without_an_indexed_json_sourcetype():
	assert 'spath' not in b.build(classic_stanzas(), [('WinEventLog', 'WinEventLog:Security', 'h')], {},
								  transforms=TRANSFORMS).spl()


# --- marked and unmarked twins of one JSON event through `tx` -------------------------------------------------

TWIN = ('{"stream":"stderr","log":"payment failed: error","kubernetes":{"namespace_name":"shop","pod_name":"pay-1",'
		'"labels":{"app":"pay"}},"ports":[1,2]}')
# The fields Splunk gives the raw event: every key of its JSON, indexed under _json or read under KV_MODE = json.
RAW_FIELDS = {'stream': 'stderr', 'log': 'payment failed: error', 'kubernetes.namespace_name': 'shop',
			  'kubernetes.pod_name': 'pay-1', 'kubernetes.labels.app': 'pay', 'ports{}': ['1', '2']}


def twin_stanzas():
	return [stanza('default'), stanza('k8s', **dict(LABEL, KV_MODE='json')),
			stanza('_json', INDEXED_EXTRACTIONS='json', KV_MODE='none')]


def twin(sourcetype, compact):
	"""
	A labelled compact event as Splunk reads it: its pairs stream and kubernetes.namespace_name are search-time fields
	of an unmarked event and indexed fields of a marked one, the same names and values.
	"""
	return {'_raw': compact, 'tenx_compact_raw': compact, 'sourcetype': sourcetype, 'source': 's', 'host': 'h',
			'tenx_sourcetype': sourcetype, 'stream': 'stderr', 'kubernetes.namespace_name': 'shop'}


def json_typer(event, _):
	if 'error' in str(event.get('_raw')):
		event['eventtype'] = 'app_error'


def json_tags(event, _):
	if event.get('eventtype') == 'app_error':
		event['tag::eventtype'] = ['error']


@pytest.mark.parametrize('typed', [['k8s'], []])
def test_marked_and_unmarked_twins_of_a_json_event_get_the_fields_of_the_raw_event_through_tx(typed):
	from test_replay_indexed_per_sourcetype import macros_conf, tx_steps
	sts = twin_stanzas()
	unmarked = twin('k8s', '~(abcdEFGH12 1700000000000 DL|stderr DM|shop')
	marked = twin('_json', '~(abcdEFGH12! 1700000000000 DL|stderr DM|shop')
	conf = macros_conf()
	macros = dict((n, conf.get(n, 'definition')) for n in ('tenx-whole-hide', 'tenx-whole-restore'))
	macros.update({'tenx-inflate': 'eval _raw=%s' % b.spl_string(TWIN), 'tenx-extract': 'extract',
				   'tenx-label-read': b.label_read_definition(b.label_sourcetypes(sts)),
				   'tenx-replay': b.build(sts, [('k8s', 's', 'h'), ('_json', 's', 'h')], {}, transforms={},
										  typed=typed).spl()})
	Model(commands={'extract': extract, 'spath': spath, 'typer': json_typer, 'tags': json_tags}, macros=macros).run(
		tx_steps('`tenx-replay`'), [unmarked, marked])
	for event in (unmarked, marked):
		got = visible(event)
		assert got['_raw'] == TWIN
		assert dict((k, got.get(k)) for k in RAW_FIELDS) == RAW_FIELDS
		assert (got['eventtype'], got['tag']) == ('app_error', ['error'])
		assert not any(k.startswith(('tenx_j', 'tenx_go', 'tenx_wj', 'tenx_lr', 'tenx_lc')) for k in got)
	same = lambda e: dict((k, v) for k, v in visible(e).items() if k not in ('sourcetype', 'tenx_sourcetype',
																			 'tenx_compact_raw'))
	assert same(unmarked) == same(marked)


@pytest.mark.parametrize('typed', [['_json'], []])
def test_an_event_sent_as_its_own_text_has_each_key_of_its_json_once_through_tx_with_or_without_indexed_keys(typed):
	from test_replay_indexed_per_sourcetype import macros_conf, tx_steps
	sts = indexed_json_stanzas()

	def whole(**indexed):
		return dict({'_raw': TWIN, 'sourcetype': '_json', 'source': 's', 'host': 'h', 'tenx_sourcetype': '_json'}, **indexed)

	indexed, unindexed = whole(**RAW_FIELDS), whole()
	conf = macros_conf()
	macros = dict((n, conf.get(n, 'definition')) for n in ('tenx-whole-hide', 'tenx-whole-restore'))
	macros.update({'tenx-inflate': 'eval tenx_vars=null()', 'tenx-extract': 'extract',
				   'tenx-label-read': b.label_read_definition(b.label_sourcetypes(sts)),
				   'tenx-replay': b.build(sts, [('_json', 's', 'h')], {}, transforms={}, typed=typed).spl()})
	Model(commands={'extract': extract, 'spath': spath, 'typer': lambda e, _: None, 'tags': lambda e, _: None},
		  macros=macros).run(tx_steps('`tenx-replay`'), [indexed, unindexed])
	for event in (indexed, unindexed):
		got = visible(event)
		assert got['_raw'] == TWIN
		assert dict((k, got.get(k)) for k in RAW_FIELDS) == RAW_FIELDS
		assert not any(k.startswith(('tenx_j', 'tenx_go', 'tenx_wj')) for k in got)
	assert visible(indexed) == visible(unindexed)


@pytest.mark.parametrize('compact', ['~(abcdEFGH12! 1700000000000 DL|stderr DM|shop', '~(abcdEFGH12 1700000000000 DL|stderr DM|shop'])
def test_a_compact_index_event_of_an_indexed_json_sourcetype_gets_the_fields_of_the_raw_event_through_tx(compact):
	from test_replay_indexed_per_sourcetype import macros_conf, tx_steps
	sts = twin_stanzas() + [stanza('tenx_compact_index', **LABEL)]
	# The label rules of the compact index sourcetype give its pairs as search-time fields; nothing is indexed.
	event = twin('_json', compact)
	event['sourcetype'] = 'tenx_compact_index'
	other = {'_raw': 'plain', 'sourcetype': 'other', 'source': 's', 'host': 'h', 'k': 'kept'}
	conf = macros_conf()
	macros = dict((n, conf.get(n, 'definition')) for n in ('tenx-whole-hide', 'tenx-whole-restore'))
	macros.update({'tenx-inflate': 'eval _raw=if(isnotnull(tenx_sourcetype), %s, _raw)' % b.spl_string(TWIN),
				   'tenx-extract': 'extract', 'tenx-label-read': b.label_read_definition(b.label_sourcetypes(sts)),
				   'tenx-replay': b.build(sts, [('_json', 's', 'h')], {}, transforms={}).spl()})
	Model(commands={'extract': extract, 'spath': spath, 'typer': json_typer, 'tags': json_tags}, macros=macros).run(
		tx_steps('`tenx-replay`'), [event, other])
	got = visible(event)
	assert (got['_raw'], got['sourcetype']) == (TWIN, '_json')
	assert dict((k, got.get(k)) for k in RAW_FIELDS) == RAW_FIELDS
	assert not any(k.startswith(('tenx_j', 'tenx_go', 'tenx_wj', 'tenx_lr', 'tenx_lc')) for k in got)
	assert visible(other) == {'_raw': 'plain', 'sourcetype': 'other', 'source': 's', 'host': 'h', 'k': 'kept'}


@pytest.mark.parametrize('compact,read', [('~(abcdEFGH12! 1700000000000 DL|stderr DM|shop', True),
										  ('~(abcdEFGH12 1700000000000 DL|stderr DM|shop', False)])
def test_a_marked_compact_index_event_is_read_as_typed_and_gets_the_fields_of_the_raw_event_through_tx(compact, read):
	from test_replay_indexed_per_sourcetype import macros_conf, tx_steps
	sts = twin_stanzas() + [stanza('tenx_compact_index', **LABEL)]
	label_sts = b.label_sourcetypes(sts)
	assert b.compact_index_read_as_typed(sts, [('_json', 's', 'h'), ('k8s', 's', 'h')], label_sts, {}) == ['_json']
	event = twin('_json', compact)
	event['sourcetype'] = 'tenx_compact_index'
	other = twin('_json', compact)
	conf = macros_conf()
	macros = dict((n, conf.get(n, 'definition')) for n in ('tenx-whole-hide', 'tenx-whole-restore'))
	macros.update({'tenx-inflate': 'eval _raw=%s' % b.spl_string(TWIN), 'tenx-extract': 'extract',
				   'tenx-label-read': b.label_read_definition(label_sts, ['_json']),
				   'tenx-replay': b.build(sts, [('_json', 's', 'h')], {}, transforms={}).spl()})
	Model(commands={'extract': extract, 'spath': spath, 'typer': json_typer, 'tags': json_tags}, macros=macros).run(
		tx_steps('`tenx-replay`'), [event, other])
	got = visible(event)
	assert (got['_raw'], got['sourcetype']) == (TWIN, '_json')
	assert dict((k, got.get(k)) for k in RAW_FIELDS) == RAW_FIELDS
	assert (got['eventtype'], got['tag']) == ('app_error', ['error'])
	assert not any(k.startswith(('tenx_j', 'tenx_go', 'tenx_wj', 'tenx_lr', 'tenx_lc', 'tenx_fk')) for k in got)
	# Read as typed, the event keeps the fields its label rules gave it and is not cleared and replayed.
	assert bool(event.get('__extracted')) is not read
	# An event read under its original sourcetype ends the same.
	assert dict((k, v) for k, v in got.items() if k != 'sourcetype') == dict(
		(k, v) for k, v in visible(other).items() if k != 'sourcetype')


@pytest.mark.parametrize('settings', [{'KV_MODE': 'auto'}, {'KV_MODE': 'none', 'EVAL-x': '1'}, {}])
def test_a_compact_index_event_of_a_sourcetype_with_search_time_rules_is_replayed(settings):
	sts = [stanza('default'), stanza('tenx_compact_index', **LABEL), b.Stanza('app', settings, {})]
	assert b.compact_index_read_as_typed(sts, [('app', 's', 'h')], b.label_sourcetypes(sts), {}) == []
	assert 'sourcetype=if(' not in b.label_read_definition(b.label_sourcetypes(sts), [])


def test_only_a_source_stanza_matching_a_recorded_source_sends_a_compact_index_event_to_the_replay():
	rule = {'EVAL-x': 'y'}
	sts = [stanza('default'), stanza('tenx_compact_index', **LABEL), stanza('_json', INDEXED_EXTRACTIONS='json', KV_MODE='none'),
		   stanza('source::WinEventLog:*', **rule)]
	label_sts = b.label_sourcetypes(sts)
	assert b.compact_index_read_as_typed(sts, [('_json', 'kafka', 'h')], label_sts, {}) == ['_json']
	assert b.compact_index_read_as_typed(sts, [('_json', 'WinEventLog:Security', 'h')], label_sts, {}) == []


def test_a_marked_event_of_a_listed_sourcetype_not_read_as_json_keeps_its_indexed_fields_through_tx():
	from test_replay_indexed_per_sourcetype import macros_conf, tx_steps
	sts = [stanza('default'), stanza('csv', INDEXED_EXTRACTIONS='csv', KV_MODE='none')]
	event = {'_raw': '~(abcdEFGH12! 1700000000000 action|allow srcip|10.0.0.5', 'sourcetype': 'csv', 'source': 's',
			 'host': 'h', 'tenx_sourcetype': 'csv', 'action': 'allow', 'srcip': '10.0.0.5'}
	conf = macros_conf()
	macros = dict((n, conf.get(n, 'definition')) for n in ('tenx-whole-hide', 'tenx-whole-restore'))
	macros.update({'tenx-inflate': 'eval _raw="allow,10.0.0.5"', 'tenx-extract': 'extract',
				   'tenx-label-read': b.label_read_definition(b.label_sourcetypes(sts)),
				   'tenx-replay': b.build(sts, [('csv', 's', 'h')], {}, transforms={}).spl()})
	Model(commands={'extract': extract, 'spath': spath, 'typer': lambda e, _: None, 'tags': lambda e, _: None},
		  macros=macros).run(tx_steps('`tenx-replay`'), [event])
	got = visible(event)
	assert (got['_raw'], got['action'], got['srcip']) == ('allow,10.0.0.5', 'allow', '10.0.0.5')
	assert not event.get('__extracted')
	assert not any(k.startswith(('tenx_j', 'tenx_go', 'tenx_lr')) for k in got)


def test_an_unmarked_event_under_a_sourcetype_without_the_label_rules_is_not_read_as_typed():
	event = twin('_json', '~(abcdEFGH12 1700000000000 DL|stderr DM|shop')
	event['_raw'] = TWIN
	Model().run('eval tenx_lr=null() | ' + b.label_read_definition(b.label_sourcetypes(twin_stanzas())), [event])
	assert event.get('tenx_lr') is None
	marked = dict(event, tenx_compact_raw='~(abcdEFGH12! 1700000000000 DL|stderr DM|shop')
	Model().run(b.label_read_definition([]), [marked])
	assert marked.get('tenx_lr') in (1, '1')
