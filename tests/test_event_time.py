"""
Event time and timestamp rendering for compact events.

- tenx-event-time (transforms.conf) sets _time from the epoch a compact event carries in
  its first variable, 13 digits for milliseconds or 19 for nanoseconds, or its seconds with a
  fraction, and leaves every other event at the time it arrived with; an event with the indexed
  field tenx_time=sender keeps its sender's time. A labelled event (~(ID TS ...) carries the same epoch
  after its id, and gets the same time with the mark ! after the id. The rule is read from the conf
  file and run through the SPL model (tests/support/spl_model.py), so the test runs the expression
  Splunk runs.
- tenx-inflate renders every timestamp in UTC for every viewer, a DST transition
  included. strftime renders in the viewer's zone, so everything that depends on the hour
  is computed from the epoch and spliced in as literal text before strftime runs.

The live check behind both is tests/live_event_time/.
"""
import configparser
import os
import re
import time

import pytest

from support.spl_model import Expr, evaluate, number, split_top

APP = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'tenx-for-splunk'))


def conf(name):
	parser = configparser.RawConfigParser(strict=False, interpolation=None)
	parser.optionxform = str
	parser.read(os.path.join(APP, 'default', name))
	return parser


def ingest_eval():
	return conf('transforms.conf').get('tenx-event-time', 'INGEST_EVAL')


# Labelled events with an id of 10 characters, with and without the epoch after it.
LABELLED_EVENTS = [
	'~(Q7f2Ab9Zx0 1759386934498 DK|web-1 _|8f2a',
	'~(Q7f2Ab9Zx0 1759386934498123456 msg|"a b"',
	'~(Q7f2Ab9Zx0 1759386934498',
	'~(Q7f2Ab9Zx0 1723042099.699 _|13369',
	'~(Q7f2Ab9Zx0 1705313472.022663733',
	'~(Q7f2Ab9Zx0',
	'~(Q7f2Ab9Zx0 DK|1759386934498',
	'~(Q7f2Ab9Zx0 _|1759386934498',
	'~(Q7f2Ab9Zx0 17593869344981',
	'~(Q7f2Ab9Zx0 1723042099.',
]
# The time an event arrived with, which no epoch the rule reads can give.
ARRIVED = 1234.5
DAY = 86400
NOW = 1797600000


E = NOW - DAY
# Texts that carry an epoch the rule reads, classic and labelled.
TIMED = ['~-3gTMRPTTYm,1759386934498,cart,7', '~h,1759386934498123456,x', '~Q<C9E6L.6o,1723042099.699,13369,c000003e,59',
	'~h,1705313472.022663733', '~(Q7f2Ab9Zx0 1759386934498 DK|web-1 _|8f2a', '~(Q7f2Ab9Zx0 1723042099.699 _|13369']
# Texts under the compact sourcetype that carry no epoch the rule reads: none, short, long, signed, fractional
# without digits or with too many, an epoch past the separator the shape requires, and text that is not compact.
ADVERSARIAL = [
	'~h,', '~(Q7f2Ab9Zx0 ', '~h,%d' % E, '~h,%d12' % E, '~h,%d1234' % E, '~h,%d12345678' % E, '~h,%d1234567890' % E,
	'~(Q7f2Ab9Zx0 %d' % E, '~(Q7f2Ab9Zx0 %d12' % E, '~(Q7f2Ab9Zx0! %d1234567890 DK|x' % E,
	'~h,-%d123' % E, '~h,+%d123' % E, '~(Q7f2Ab9Zx0 -%d123' % E, '~h,%d.' % E, '~h,%d.1234567890' % E, '~h,%d.12a' % E,
	'~h,%de3' % E, '~h,0%d123' % E, '~h,%d123.5' % E, '~(Q7f2Ab9Zx0 %d.' % E, '~(Q7f2Ab9Zx0 %d.1234567890' % E,
	'~(Q7f2Ab9Zx0 %d123,x' % E, '~(Q7f2Ab9Zx0  %d123' % E, '~(Q7f2Ab9Zx0\t%d123' % E, '~h, %d123' % E,
	'~h,%d123 ,x' % E, '~h,%d123 x' % E, '~h,%d123\nnext line' % E, '~(Q7f2Ab9Zx01 %d123' % E, '~(Q7f2Ab9Zx %d123' % E, '~(Q7f2Ab9Z-0 %d123' % E,
	'~(Q7f2Ab9Zx0!! %d123' % E, '~((Q7f2Ab9Zx0 %d123' % E, '~,%d123' % E, '~h(,%d123' % E, '~h,x,%d123' % E,
	'%d123' % E, '%d.5' % E, '%d' % E, 'plain %d123' % E, '{"time": %d, "msg": "json"}' % E,
	'<Event><System><TimeCreated SystemTime="2026-12-17T00:00:00Z"/></System></Event>',
	'~h,%d123' % (NOW - 3000 * DAY), '~h,9999999999999', '~h,0000000000123',
]


def marked(text):
	"""A labelled event's text with the mark after its id."""
	return text[:12] + '!' + text[12:]


def run(expr, event):
	"""The event after INGEST_EVAL `expr`: each assignment in turn, a null value removing the field."""
	for part in split_top(expr, ','):
		name, value = re.match(r'\s*(\$pd:\w+\$|\w+)\s*:?=(?!=)\s*([\s\S]*)$', part).groups()
		result = evaluate(Expr(value).tree, event)
		if result is None:
			event.pop(name, None)
		else:
			event[name] = result
	return event


def ingest(raw, tenx_time=None, now=None):
	event = {'_raw': raw, '_time': ARRIVED, '__now': time.time() if now is None else now}
	if tenx_time is not None:
		event['tenx_time'] = tenx_time
	return run(ingest_eval(), event)


def event_seconds(raw, tenx_time=None, now=None):
	"""The _time the rule gives the event, or None where it keeps the time the event arrived with (an HTTP Event
	Collector sender's time, else the index time). tenx_time: the event's indexed field of that name."""
	seconds = number(ingest(raw, tenx_time, now)['_time'])
	return None if seconds == ARRIVED else seconds


class TestEventTime:
	def test_the_sourcetype_runs_the_transform(self):
		assert conf('props.conf').get('tenx_encoded', 'TRANSFORMS-tenx_time') == 'tenx-event-time'

	def test_index_time_stays_the_fallback(self):
		assert conf('props.conf').get('tenx_encoded', 'DATETIME_CONFIG') == 'CURRENT'

	@pytest.mark.parametrize('raw,seconds', [
		('~-3gTMRPTTYm,1759386934498,cart,7', 1759386934.498),
		('~a b,1759386934498,c', 1759386934.498),
		('~h,1759386934498123456,x', 1759386934.498123),
		('~h,1759386934498', 1759386934.498),
	])
	def test_a_millisecond_or_nanosecond_first_variable_is_the_event_time(self, raw, seconds):
		assert event_seconds(raw) == pytest.approx(seconds, abs=1e-6)

	@pytest.mark.parametrize('raw', [
		'~h',
		'~h,80d793bf70a5dbe9408a516aa34542972497a8fdc0909b59c3c4957000c211a7,6f7cb8cd4d',
		'~h,1759349505,info',
		'~h,17593495051234,x',
		'~h,CORECLR,1',
		'~h,,1759386934498',
	])
	def test_any_other_first_variable_keeps_the_index_time(self, raw):
		assert event_seconds(raw) is None

	@pytest.mark.parametrize('raw', [
		# events the Receiver sent as their own text (templateCreateAfter): no leading "~"
		'h,1759386934498,cart,7',
		'web01,1759386934498123456,x',
		'auditd,1723042099.699,13369',
		'2025-11-10T10:00:00.000Z host app: user alice logged in',
	])
	def test_a_line_sent_as_text_keeps_the_time_it_arrived_with(self, raw):
		assert event_seconds(raw) is None

	@pytest.mark.parametrize('raw', TIMED)
	def test_an_event_that_does_not_start_with_the_tilde_keeps_the_time_it_arrived_with(self, raw):
		assert event_seconds(' ' + raw) is None
		assert event_seconds('x' + raw[1:]) is None
		assert event_seconds('\n' + raw) is None

	@pytest.mark.parametrize('raw,seconds', [
		# $(+%s.%f), engine 1.1.181: seconds, a dot, 1 to 9 fraction digits, as the line wrote them
		('~Q<C9E6L.6o,1723042099.699,13369,c000003e,59', 1723042099.699),
		('~IE{DdzvP[H,1705313472.123', 1705313472.123),
		('~h,1723042099.6,x', 1723042099.6),
		('~h,1705313472.022663733', 1705313472.022663733),
	])
	def test_seconds_with_a_fraction_are_the_event_time(self, raw, seconds):
		assert event_seconds(raw) == pytest.approx(seconds, abs=1e-6)

	@pytest.mark.parametrize('raw,seconds', [
		('~(Q7f2Ab9Zx0 1759386934498 DK|web-1 _|8f2a', 1759386934.498),
		('~(Q7f2Ab9Zx0 1759386934498123456 msg|"a b"', 1759386934.498123),
		('~(Q7f2Ab9Zx0 1759386934498', 1759386934.498),
		('~(Q7f2Ab9Zx0 1723042099.699 _|13369', 1723042099.699),
		('~(Q7f2Ab9Zx0 1705313472.022663733', 1705313472.022663733),
	])
	def test_the_epoch_after_a_labelled_events_id_is_the_event_time(self, raw, seconds):
		assert event_seconds(raw) == pytest.approx(seconds, abs=1e-6)

	@pytest.mark.parametrize('raw', [
		'~(Q7f2Ab9Zx0',
		'~(Q7f2Ab9Zx0 DK|1759386934498',
		'~(Q7f2Ab9Zx0 _|1759386934498',
		'~(Q7f 1759386934498',
		'~(Q7f2Ab9Zx0 17593869344981',
		'~(Q7f2Ab9Zx0 1723042099.',
		'~h,x(Q7f2Ab9Zx0 1759386934498',
	])
	def test_a_labelled_event_without_that_epoch_keeps_the_index_time(self, raw):
		assert event_seconds(raw) is None

	@pytest.mark.parametrize('raw', ['~h,1723042099.,x', '~h,1723042099.1234567890', '~h,172304209.699', '~h,x1723042099.699'])
	def test_other_dotted_first_variables_keep_the_index_time(self, raw):
		assert event_seconds(raw) is None

	@pytest.mark.parametrize('shape', ['~h,%d123', '~h,%d123456789,x', '~h,%d.5', '~(Q7f2Ab9Zx0 %d123', '~(Q7f2Ab9Zx0! %d.123456789 DK|x'])
	def test_the_window_is_splunks_default_for_a_timestamp(self, shape):
		# 2,000 days back and 2 ahead (props.conf MAX_DAYS_AGO and MAX_DAYS_HENCE), on whole seconds
		inside = [NOW - 2000 * DAY, NOW - 2000 * DAY + 60, NOW - DAY, NOW + 2 * DAY - 60, NOW + 2 * DAY]
		outside = [NOW - 2000 * DAY - 1, NOW - 3000 * DAY, NOW + 2 * DAY + 1, NOW + 3 * DAY, 1000000000, 0]
		for seconds in inside:
			assert int(event_seconds(shape % seconds, now=NOW)) == seconds
		for seconds in outside:
			assert event_seconds((shape % seconds).replace('~h,0', '~h,0000000000'), now=NOW) is None

	@pytest.mark.parametrize('raw', [
		'~-3gTMRPTTYm,1759386934498,cart,7',
		'~h,1759386934498123456,x',
		'~Q<C9E6L.6o,1723042099.699,13369,c000003e,59',
		'~h,probe',
		'whole text 2024-01-01T00:00:00Z',
	])
	def test_an_event_its_sender_marks_keeps_the_senders_time(self, raw):
		assert event_seconds(raw, 'sender') is None

	@pytest.mark.parametrize('value', [None, '', 'Sender', 'index', '1'])
	def test_any_other_value_leaves_the_first_variable_in_charge(self, value):
		assert event_seconds('~h,1759386934498,x', value) == pytest.approx(1759386934.498, abs=1e-6)

	@pytest.mark.parametrize('raw', TIMED + LABELLED_EVENTS + ADVERSARIAL)
	def test_the_sender_mark_wins_over_every_epoch(self, raw):
		assert event_seconds(raw, 'sender') is None
		assert event_seconds(marked(raw) if raw.startswith('~(') else raw, 'sender') is None

	@pytest.mark.parametrize('raw', TIMED + LABELLED_EVENTS + ADVERSARIAL + ['', 'plain text'])
	def test_only_time_is_assigned(self, raw):
		# A field assigned in INGEST_EVAL is licence-metered even when removed; a pipeline key ($pd:...$) is not.
		event = ingest(raw, 'Sender')
		assert {k for k in event if not k.startswith('$pd:')} == {'_raw', '_time', '__now', 'tenx_time'}
		assert event['_raw'] == raw and event['tenx_time'] == 'Sender'

	@pytest.mark.parametrize('raw,seconds', [
		('~h,%d123' % (NOW - DAY), NOW - DAY + 0.123),
		('~(Q7f2Ab9Zx0! %d123456789 DK|x' % (NOW - DAY), NOW - DAY + 0.123456),
		('~h,%d.000001' % (NOW - DAY), NOW - DAY + 0.000001),
		('~h,%d999' % (NOW - DAY), NOW - DAY + 0.999),
		('~' + 'h' * 5000 + ',%d123,x' % (NOW - DAY), NOW - DAY + 0.123),
		('~h,%d123,' % (NOW - DAY) + 'x' * 9000, NOW - DAY + 0.123),
		('~(Q7f2Ab9Zx0 %d123 DK|' % (NOW - DAY) + 'y' * 9000, NOW - DAY + 0.123),
		('~h,%d123,%d999' % (NOW - DAY, NOW - 2 * DAY), NOW - DAY + 0.123),
		('~\u00e9\u00e8,%d123' % (NOW - DAY), NOW - DAY + 0.123),
	])
	def test_an_epoch_anywhere_in_the_window_and_any_length_of_event_is_read(self, raw, seconds):
		assert event_seconds(raw, now=NOW) == pytest.approx(seconds, abs=1e-6)

	@pytest.mark.parametrize('raw', ADVERSARIAL)
	def test_a_first_variable_that_is_not_such_an_epoch_keeps_the_time_it_arrived_with(self, raw):
		assert event_seconds(raw, now=NOW) is None

	@pytest.mark.parametrize('raw', LABELLED_EVENTS)
	def test_a_marked_labelled_event_gets_the_time_of_its_unmarked_twin(self, raw):
		assert event_seconds(marked(raw)) == event_seconds(raw)

	def test_every_rule_before_the_mark_is_removed_reads_a_marked_id(self):
		# The rules that run before tenxi-contract see the mark on every labelled event the engine marks.
		names = compact_event_transforms()
		transforms = conf('transforms.conf')
		readers = []
		for name in names[:names.index('tenxi-contract')]:
			text = ' '.join(transforms.get(name, k) for k in ('INGEST_EVAL', 'REGEX') if transforms.has_option(name, k))
			after_id = re.findall(r'(?:\\\(|\[\(\])\[A-Za-z0-9\]\{10\}(..)', text)
			if after_id:
				readers.append(name)
			assert all(a == '!?' for a in after_id), name
		assert readers == ['tenx-event-time']


def compact_event_transforms():
	"""The index-time transforms Splunk runs on a compact event, in order: the TRANSFORMS classes of the compact
	sourcetype and of the source stanza of the files the Receiver writes, sorted by class name."""
	props = conf('props.conf')
	classes = {}
	for stanza in ('tenx_encoded', 'source::/opt/tenx/compact/events/...'):
		for key, value in props.items(stanza):
			if key.startswith('TRANSFORMS-'):
				classes[key[len('TRANSFORMS-'):]] = [n.strip() for n in value.split(',')]
	return [n for c in sorted(classes) for n in classes[c]]

MACROS = ('tenx-inflate', 'tenx-inflate-debug')
HOUR_DIRECTIVES = ('%H', '%I', '%M', '%S', '%p', '%-H', '%-I', '%-M', '%-S')
ZONE_DIRECTIVES = {'%:::z': '+00', '%:z': '+00:00', '%z': '+0000', '%Z': 'UTC'}


def macro(name):
	return conf('macros.conf').get(name, 'definition')


class TestUtcRendering:
	@pytest.mark.parametrize('name', MACROS)
	def test_no_offset_is_sampled_at_the_event_instant(self, name):
		assert 'strftime(tenx_ts_sec' not in macro(name)

	@pytest.mark.parametrize('name', MACROS)
	def test_every_hour_directive_is_literal_before_strftime(self, name):
		definition = macro(name)
		render = definition.index('strftime(tenx_ts_utc')
		for directive in HOUR_DIRECTIVES:
			assert definition.index('"%s"' % directive) < render

	@pytest.mark.parametrize('name', MACROS)
	def test_zone_directives_print_utc(self, name):
		definition = macro(name)
		for directive, text in ZONE_DIRECTIVES.items():
			assert '"%s","%s"' % (directive, text) in definition

	@pytest.mark.parametrize('name', MACROS)
	def test_the_date_renders_from_noon(self, name):
		definition = macro(name)
		assert 'tenx_ts_noon=tenx_ts_sec-tenx_ts_sod+43200' in definition
		assert 'tenx_tz=strftime(tenx_ts_noon,"%z")' in definition

	@pytest.mark.parametrize('name', MACROS)
	def test_an_epoch_timestamp_is_written_back_as_it_is(self, name):
		assert 'if(tenx_ts_f=="__TENX_EPOCH__", tenx_var_0, strftime(tenx_ts_utc, tenx_ts_fmt))' in macro(name)

	def test_the_debug_macro_is_the_same_chain(self):
		inflate = macro('tenx-inflate')
		assert inflate[:inflate.index('| fields')].strip() == macro('tenx-inflate-debug').strip()

	def test_every_directive_the_converter_emits_is_covered(self):
		from tenx_dml_builder import convert_timestamp_segment
		emitted = {convert_timestamp_segment(c, n) for c in 'yMwDdEaHkKhmsSzZX' for n in (1, 2, 3, 4)}
		emitted.discard(None)
		date = {'%Y', '%y', '%B', '%b', '%m', '%V', '%j', '%d', '%A', '%a', '%-m', '%-j', '%-d'}
		fraction = {d for d in emitted if re.fullmatch(r'%\d+Q', d)}
		assert emitted - date - fraction <= set(HOUR_DIRECTIVES) | set(ZONE_DIRECTIVES)
