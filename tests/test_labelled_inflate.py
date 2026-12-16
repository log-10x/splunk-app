"""
`tx` rebuilds a labelled compact event from the labelled template its id names: the hand-made events of
support/labelled/events.json come back as their original text, and an event whose template, values or timestamp
format are missing keeps its compact text with a reason.
"""
import configparser
import datetime
import json
import os
import re
import sys
import zoneinfo

import pytest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'tenx-for-splunk', 'bin'))

from support import labelled
from support.spl_model import Model, split_top, visible
import tenx_dml_builder

FIXTURES = json.load(open(os.path.join(os.path.dirname(__file__), 'support', 'labelled', 'events.json'), encoding='utf-8'))
LABEL_NAMES = set(labelled.codes().values())


def macro(name):
	c = configparser.RawConfigParser(strict=False, interpolation=None)
	c.read(os.path.join(labelled.APP, 'default', 'macros.conf'), encoding='utf-8')
	return c.get(name, 'definition')


def inflate(name='tenx-inflate'):
	"""The macro without the steps that render a timestamp format: the model's strftime returns '__strftime'."""
	steps = split_top(macro(name), '|')
	return ' | '.join(s for s in steps if not (s.startswith('eval tenx_ts_') or s.startswith('eval tenx_tz')))


def tables(fixtures=FIXTURES, templates=()):
	"""The template store: the labelled templates of fixtures, and plain templates of (hash, template)."""
	builder = tenx_dml_builder.TenxDMLBuilder('__TENX_TS__', '$')
	dml = [dict(builder.build_kv_record_data(h, t), _key=h) for h, t in templates]
	dml += [tenx_dml_builder.labelled_record(f['id'], f['labelledTemplate'], f.get('timestampFormat')) for f in fixtures]
	return {'tenx-dml-lookup': dml}


def plain_event(f):
	"""The plain compact event of a fixture with no timestamp: ~HASH,value,value,... in template order."""
	pattern = '^' + '(.*?)'.join(re.escape(p) for p in f['template'].replace('//', '/').split('$')) + '$'
	return '~%s,%s' % (f['templateHash'], ','.join(re.match(pattern, f['raw'], re.S).groups()))


def one_template(template, fmt=None, zone=None):
	"""(lookups, id) of a single labelled template."""
	template_id = tenx_dml_builder.labelled_template_id(template, fmt, zone)
	return {'tenx-dml-lookup': [tenx_dml_builder.labelled_record(template_id, template, fmt, zone)]}, template_id


def run(texts, lookups=None, strftime=None, pipeline=None):
	events = [{'_raw': t, '__strftime': strftime} for t in texts]
	Model(lookups=lookups or tables()).run(pipeline or inflate(), events)
	return events


@pytest.mark.parametrize('fixture', FIXTURES, ids=[f['name'] for f in FIXTURES])
def test_a_labelled_event_comes_back_as_its_original_text(fixture):
	event = run([fixture['event']], strftime=fixture['timestamp'])[0]
	assert event['_raw'] == fixture['raw']
	assert not event.get('tenx_expand_refused')
	assert not [k for k in event if k.startswith('tenx_') and k != 'tenx_expand_refused']


def test_the_timestamp_is_read_from_after_the_id():
	f = next(f for f in FIXTURES if f['timestamp'])
	steps = split_top(macro('tenx-inflate'), '|')
	upto = steps.index(next(s for s in steps if s.startswith('eval tenx_ts_sec=')))
	event = run([f['event']], pipeline=' | '.join(steps[:upto]))[0]
	assert event['tenx_var_0'] == labelled.parse(f['event'])[1]
	assert event['tenx_ts_f'] == "%Y-%m-%dT%H:%M:%S.%3QZ"


def test_events_of_every_form_rebuild_in_one_stream():
	texts = [f['event'] for f in FIXTURES if not f['timestamp']] + ['a raw line A0=1']
	got = [e['_raw'] for e in run(texts)]
	assert got == [f['raw'] for f in FIXTURES if not f['timestamp']] + ['a raw line A0=1']


def test_an_event_whose_template_is_not_stored_keeps_its_text():
	f = FIXTURES[0]
	event = run([f['event']], tables(fixtures=()))[0]
	assert event['_raw'] == f['event']
	assert event['tenx_expand_refused'] == 'no-template'


def test_an_event_with_another_id_is_not_rebuilt_from_a_stored_template():
	f = FIXTURES[0]
	text = f['event'].replace('(' + f['id'], '(ZZZZZZZZZZ', 1)
	event = run([text])[0]
	assert event['_raw'] == text
	assert event['tenx_expand_refused'] == 'no-template'


def test_a_plain_template_stored_under_the_id_is_not_read_for_a_labelled_event():
	f = FIXTURES[0]
	event = run([f['event']], tables(fixtures=(), templates=[(f['id'], 'other $ text')]))[0]
	assert event['_raw'] == f['event']
	assert event['tenx_expand_refused'] == 'no-template'


def test_a_template_holding_the_timestamp_without_a_format_is_refused():
	f = next(f for f in FIXTURES if f['timestamp'])
	lookups = tables([dict(f, timestampFormat=None)])
	event = run([f['event']], lookups, strftime=f['timestamp'])[0]
	assert event['_raw'] == f['event']
	assert event['tenx_expand_refused'] == 'no-timestamp-format'


def test_an_event_without_the_timestamp_its_template_holds_keeps_its_text():
	f = next(f for f in FIXTURES if f['timestamp'])
	template_id, ts, pairs = labelled.parse(f['event'])
	text = labelled.encode(template_id, pairs)
	event = run([text], strftime=f['timestamp'])[0]
	assert event['_raw'] == text and event['tenx_expand_refused'] == 'label-values'


def test_a_template_may_place_one_value_twice():
	lookups, template_id = one_template(['a=', 0, ' b=', 1, ' again=', 0, ''])
	event = run(['~(%s A0|x Zq|"y z"' % template_id], lookups)[0]
	assert event['_raw'] == 'a=x b=y z again=x' and not event.get('tenx_expand_refused')


def test_an_epoch_timestamp_is_written_as_the_event_holds_it():
	lookups, template_id = one_template(['t=', -1, ' v=', 0, ''], 'epoch')
	event = run(['~(%s 1794744431123 A0|1' % template_id], lookups)[0]
	assert event['_raw'] == 't=1794744431123 v=1'


# The FortiGate timestamp format of the engine's tests, and New York, where its local time is four hours behind UTC
# in August.
LOCAL_FORMAT = 'MMM dd HH:mm:ss'
LOCAL_TEMPLATE = ['', -1, ' devname=', 0, '']
NEW_YORK = 'America/New_York'


def viewer(zone):
	"""strftime as Splunk runs it for a viewer whose time zone is zone."""
	tz = zoneinfo.ZoneInfo(zone)
	return lambda seconds, fmt: datetime.datetime.fromtimestamp(seconds, tz).strftime(fmt)


def rebuilt(text, lookups, zone='UTC'):
	"""The whole tenx-inflate macro on one event, for a viewer in zone."""
	return run([text], lookups, strftime=viewer(zone), pipeline=macro('tenx-inflate'))[0]


@pytest.mark.parametrize('viewer_zone', ['UTC', 'Asia/Tokyo', 'America/Los_Angeles'])
def test_a_timestamp_is_written_in_the_templates_zone(viewer_zone):
	lookups, template_id = one_template(LOCAL_TEMPLATE, LOCAL_FORMAT, NEW_YORK)
	event = rebuilt('~(%s 1786390605000 A0|fw1' % template_id, lookups, viewer_zone)
	assert event['_raw'] == 'Aug 10 15:36:45 devname=fw1' and not event.get('tenx_expand_refused')


@pytest.mark.parametrize('viewer_zone', ['UTC', 'Asia/Tokyo'])
def test_a_timestamp_of_a_template_without_a_zone_is_written_in_utc(viewer_zone):
	lookups, template_id = one_template(LOCAL_TEMPLATE, LOCAL_FORMAT)
	event = rebuilt('~(%s 1786390605000 A0|fw1' % template_id, lookups, viewer_zone)
	assert event['_raw'] == 'Aug 10 19:36:45 devname=fw1'
	assert 'timestamp_zone' not in lookups['tenx-dml-lookup'][0]


@pytest.mark.parametrize('epoch,text', [
	# 01:30 on the day New York's clocks go back, read by the engine as its first occurrence
	('1793511000000', '2026-11-01 01:30:00'),
	('1793512799000', '2026-11-01 01:59:59'),
	('1793512800000', '2026-11-01 01:00:00'),
	('1772953199000', '2026-03-08 01:59:59'),
	('1772953200000', '2026-03-08 03:00:00'),
	('1767225600123', '2025-12-31 19:00:00'),
])
def test_a_zoned_timestamp_follows_daylight_saving_time(epoch, text):
	lookups, template_id = one_template(['', -1, ' INFO user=', 0, ''], 'yyyy-MM-dd HH:mm:ss', NEW_YORK)
	event = rebuilt('~(%s %s user|amy' % (template_id, epoch), lookups, 'Europe/Berlin')
	assert event['_raw'] == text + ' INFO user=amy'


def test_a_zone_the_search_head_could_not_read_is_refused():
	lookups, template_id = one_template(LOCAL_TEMPLATE, LOCAL_FORMAT, 'Nowhere/Zone')
	assert lookups['tenx-dml-lookup'][0]['timestamp_zone'] == 'Nowhere/Zone'
	text = '~(%s 1786390605000 A0|fw1' % template_id
	event = rebuilt(text, lookups)
	assert event['_raw'] == text and event['tenx_expand_refused'] == 'no-timestamp-format'


def test_a_zoned_timestamp_past_the_stored_offsets_is_refused():
	lookups, template_id = one_template(LOCAL_TEMPLATE, LOCAL_FORMAT, NEW_YORK)
	text = '~(%s 4200000000000 A0|fw1' % template_id
	event = rebuilt(text, lookups)
	assert event['_raw'] == text and event['tenx_expand_refused'] == 'no-timestamp-format'


def test_a_zoned_template_event_without_its_timestamp_lacks_a_value():
	lookups, template_id = one_template(LOCAL_TEMPLATE, LOCAL_FORMAT, NEW_YORK)
	text = '~(%s A0|fw1' % template_id
	event = rebuilt(text, lookups)
	assert event['_raw'] == text and event['tenx_expand_refused'] == 'label-values'


def test_a_zoned_template_stored_twice_in_the_bundle_rebuilds_once():
	lookups, template_id = one_template(LOCAL_TEMPLATE, LOCAL_FORMAT, NEW_YORK)
	record = lookups['tenx-dml-lookup'][0]
	event = rebuilt('~(%s 1786390605000 A0|fw1' % template_id, {'tenx-dml-lookup': [record, dict(record)]}, 'Asia/Tokyo')
	assert event['_raw'] == 'Aug 10 15:36:45 devname=fw1'


def test_plain_and_labelled_events_rebuild_in_one_stream():
	f = FIXTURES[0]
	lookups = tables(templates=[(f['templateHash'], f['template'])])
	got = run([plain_event(f), f['event'], 'a raw line'], lookups)
	assert [e['_raw'] for e in got] == [f['raw'], f['raw'], 'a raw line']
	assert not any(e.get('tenx_expand_refused') for e in got)


def test_an_event_missing_a_value_the_template_needs_keeps_its_text():
	f = FIXTURES[0]
	text = f['event'].rsplit(' ', 6)[0]
	event = run([text])[0]
	assert event['_raw'] == text
	assert event['tenx_expand_refused'] == 'label-values'


@pytest.mark.parametrize('value', labelled.ADVERSARIAL)
def test_values_that_look_like_pairs_rebuild_as_written(value):
	for f in FIXTURES:
		template_id, ts, pairs = labelled.parse(f['event'])
		for n in range(1, 7):
			named = [i for i, (k, _) in enumerate(pairs) if k != '_'][:n]
			if len(named) < n:
				break
			changed = [(k, value if i in named else v) for i, (k, v) in enumerate(pairs)]
			text = labelled.encode(template_id, changed, ts)
			if text is None:
				assert labelled.pair('A0', value) is None
				continue
			want = labelled.rebuild(f['labelledTemplate'], [v for _, v in changed], f['timestamp'])
			assert run([text], strftime=f['timestamp'])[0]['_raw'] == want, (f['name'], n)


def extract(event, step):
	"""A stand-in for the add-on's extraction from the event text: name=value and name="value" pairs."""
	for name, quoted, bare in re.findall(r'(\w+)=(?:"([^"]*)"|(\S+))', event['_raw']):
		event.setdefault(name, []).append(quoted or bare)


def test_tx_on_a_labelled_event_equals_tx_on_its_raw_twin():
	f = next(f for f in FIXTURES if f['stanza'] == 'fortigate_traffic')
	rules = labelled.Rules(f['stanza'])
	event = dict((k, v[0]) for k, v in rules.fields(f['event']).items())
	assert event == f['fields']
	event.update({'_raw': f['event'], '__strftime': None})
	twin = {'_raw': f['raw'], '__strftime': None}
	pipeline = 'eval tenx_compact_raw=_raw | ' + inflate() + ' | `tenx-label-clear` | fields - tenx_compact_raw, tenx_expand_refused'
	Model(lookups=tables()).run(pipeline, [event, twin])
	assert event['_raw'] == f['raw']
	assert not set(event) & LABEL_NAMES
	Model(commands={'extract': extract}).run('extract', [event, twin])
	assert visible(event) == visible(twin)
	assert all(len(v) == 1 for k, v in visible(event).items() if k != '_raw')


def read_text(event, _):
	"""Splunk's extract: the name=value pairs of the text, nothing on an event hidden from it, and each value
	added to a field that exists already."""
	if not event.get('_raw') or event.get('sourcetype') in ('tenx_hidden', 'tenx_none', 'tenx_replayed'):
		return
	for name, quoted, bare in re.findall(r'(\w+)=(?:"([^"]*)"|(\S+))', event['_raw']):
		have = event.get(name)
		event[name] = quoted or bare if have is None else (have if isinstance(have, list) else [have]) + [quoted or bare]


def add_on(event):
	"""What the stand-in add-on's alias, calculated field and event type give an event Splunk read."""
	event['dest_ip'] = event['dstip']
	event['action'] = 'allowed' if event['action'] == 'close' else event['action']
	event['eventtype'] = 'et_fortigate_traffic'
	return event


def test_tx_with_the_field_replay_gives_a_labelled_event_the_fields_of_its_raw_twin():
	import tenx_replay_builder as b
	from test_replay_indexed_per_sourcetype import macros_conf, stanza, tx_steps, typer
	f = next(f for f in FIXTURES if f['stanza'] == 'fortigate_traffic')
	where = {'sourcetype': 'fortigate_traffic', 'source': 'fgt.log', 'host': 'fw1'}
	twin = dict(where, _raw=f['raw'])
	read_text(twin, None)
	add_on(twin)
	event = dict((k, v[0]) for k, v in labelled.Rules(f['stanza']).fields(f['event']).items())
	add_on(event).update(where, _raw=f['event'], tenx_sourcetype='fortigate_traffic', __strftime=None)
	props = [stanza('default'), stanza('fortigate_traffic', **{
		'FIELDALIAS-dest': 'dstip AS dest_ip', 'EVAL-action': 'if(action=="close", "allowed", action)'})]
	replay = b.build(props, [('fortigate_traffic', 'fgt.log', 'fw1')], {}).spl()
	conf = macros_conf()
	macros = dict((n, conf.get(n, 'definition')) for n in ('tenx-whole-hide', 'tenx-whole-restore'))
	macros.update({'tenx-inflate': inflate(), 'tenx-replay': replay, 'tenx-extract': 'extract'})
	Model(commands={'extract': read_text, 'typer': typer, 'tags': lambda e, _: None}, lookups=tables(),
		  macros=macros).run(tx_steps('`tenx-replay`'), [event])
	assert dict(visible(event), tenx_sourcetype=None) == dict(twin, tenx_sourcetype=None)


def test_tx_keeps_the_fields_of_an_event_it_did_not_rebuild():
	f = FIXTURES[0]
	rules = labelled.Rules(f['stanza'])
	event = dict((k, v[0]) for k, v in rules.fields(f['event']).items())
	event.update({'_raw': f['event'], '__strftime': None, 'tenx_compact_raw': f['event']})
	Model(lookups=tables(fixtures=())).run(inflate() + ' | `tenx-label-clear`', [event])
	assert event['_raw'] == f['event']
	assert dict((k, event[k]) for k in f['fields']) == f['fields']


def test_both_inflate_macros_read_labelled_events_the_same_way():
	plain = split_top(macro('tenx-inflate'), '|')
	debug = split_top(macro('tenx-inflate-debug'), '|')
	steps = [s for s in plain if 'tenx_lab' in s or 'tenx_l' in s.split('=', 1)[0] or 'tenx_lkey OUTPUT' in s]
	assert len(steps) >= 6
	for s in steps:
		if not s.startswith('fields'):
			assert s in debug, s


@pytest.mark.parametrize('name', ['tenx-inflate', 'tenx-inflate-debug'])
@pytest.mark.parametrize('fixture', FIXTURES, ids=[f['name'] for f in FIXTURES])
def test_a_marked_event_rebuilds_as_its_unmarked_twin(fixture, name):
	plain, mark = run([fixture['event'], labelled.marked(fixture['event'])], strftime=fixture['timestamp'], pipeline=inflate(name))
	assert plain['_raw'] == fixture['raw']
	assert mark == plain


def test_a_marked_event_with_a_zoned_timestamp_rebuilds_as_its_unmarked_twin():
	lookups, template_id = one_template(LOCAL_TEMPLATE, LOCAL_FORMAT, NEW_YORK)
	text = '~(%s 1786390605000 A0|fw1' % template_id
	plain, mark = run([text, labelled.marked(text)], lookups, strftime=viewer('Asia/Tokyo'), pipeline=macro('tenx-inflate'))
	assert plain['_raw'] == 'Aug 10 15:36:45 devname=fw1' and mark == plain


def test_a_marked_event_whose_template_is_not_stored_keeps_its_text():
	text = labelled.marked(FIXTURES[0]['event'])
	event = run([text], tables(fixtures=()))[0]
	assert event['_raw'] == text and event['tenx_expand_refused'] == 'no-template'


def test_tx_on_a_marked_event_with_indexed_fields_equals_tx_on_its_raw_twin():
	f = next(f for f in FIXTURES if f['stanza'] == 'fortigate_traffic')
	text = labelled.marked(f['event'])
	event = dict((k, v[0]) for k, v in labelled.IndexedRules(listed=True).fields(text).items())
	assert event == f['fields']
	event.update({'_raw': text, '__strftime': None})
	twin = {'_raw': f['raw'], '__strftime': None}
	pipeline = 'eval tenx_compact_raw=_raw | ' + inflate() + ' | `tenx-label-clear` | fields - tenx_compact_raw, tenx_expand_refused'
	Model(lookups=tables()).run(pipeline, [event, twin])
	assert event['_raw'] == f['raw']
	assert not set(event) & LABEL_NAMES
	Model(commands={'extract': extract}).run('extract', [event, twin])
	assert visible(event) == visible(twin)
