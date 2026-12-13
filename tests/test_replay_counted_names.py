"""
The indexed field names the field replay keeps are counted once and recorded ([tenx:sampled] counted). A run counts
the recorded names over the compact events indexed since the last count, and a name new to the record over those
indexed in the last 7 days; counts over consecutive index-time ranges add up to one count over all of them, so the
replay a run writes is the one a count over every compact event writes. `| tenxreplay full=true`, and a run with no
record for the current `tenx-events`, read the lexicons of every bucket and count over every compact event; a
scheduled run reads those of the buckets that hold events of the last 7 days.
"""
import json

import tenx_replay_builder as b
from test_replay_coverage_record import child_run


def record(names, any_=None, sts=None, through=100):
	return {'through': through, 'names': dict((n, set(s)) for n, s in names.items()),
			'any': set(any_ if any_ is not None else [n for n, s in names.items() if s]),
			'sts': set(sts if sts is not None else [st for s in names.values() for st in s])}


class TestTheRecord:
	def test_it_reads_back_what_was_written(self):
		r = record({'a': ['win'], 'b': [], 'c': ['fgt', 'win']}, any_=['a', 'c', 'x'], sts=['win', 'fgt', 'lin'])
		value = b.counted_value(r, 1795305600.7, 'E')
		got = b.parse_counted(value, 'E')
		assert got == {'through': 1795305600, 'names': {'a': {'win'}, 'b': set(), 'c': {'fgt', 'win'}},
					   'any': {'a', 'c'}, 'sts': {'fgt', 'lin', 'win'}}

	def test_another_tenx_events_or_no_record_is_none(self):
		value = b.counted_value(record({'a': ['win']}), 1, 'E')
		assert b.parse_counted(value, 'F') is None
		for bad in (None, '', 'x', '[]', '{"events": "E"}', '{"events": "E", "through": 1, "names": [], "any": [], "sts": []}'):
			assert b.parse_counted(bad, 'E') is None, bad

	def test_counts_add_up(self):
		# counts over two index-time ranges give what one count over both gives
		first = b.merge_counted(None, ['a', 'b', 'c'], {'a', 'c'}, {'win': {'a'}, 'fgt': {'c'}})
		both = b.merge_counted(first, ['a', 'b', 'c', 'd'], {'a', 'd'}, {'fgt': {'a'}, 'lin': {'d'}})
		once = b.merge_counted(None, ['a', 'b', 'c', 'd'], {'a', 'c', 'd'}, {'win': {'a'}, 'fgt': {'a', 'c'}, 'lin': {'d'}})
		assert both['names'] == once['names'] and both['any'] == once['any'] and both['sts'] == once['sts']
		assert both['names']['b'] == set()
		carried, by_st = b.counted_fields(both)
		assert carried == {'a', 'c', 'd'} and by_st == {'win': {'a'}, 'fgt': {'a', 'c'}, 'lin': {'d'}}

	def test_a_sourcetype_counted_with_no_name_has_an_empty_list(self):
		_, by_st = b.counted_fields(b.merge_counted(None, ['a'], set(), {'win': set()}))
		assert by_st == {'win': set()}

	def test_the_record_changes_at_most_daily_while_nothing_new_is_counted(self):
		r = record({'a': ['win']})
		day = 1795305600
		have = b.counted_value(r, day + 60, 'E')
		assert not b.counted_changed(have, b.counted_value(r, day + 3600, 'E'))
		assert b.counted_changed(have, b.counted_value(r, day + 86400, 'E'))
		assert b.counted_changed(have, b.counted_value(record({'a': ['win', 'fgt']}), day + 3600, 'E'))
		assert b.counted_changed(None, b.counted_value(r, day, 'E'))


# A fake splunkd whose compact events carry indexed field names and an index time, here also their event time:
# (index time, original sourcetype, names). tstats dc() answers from the events indexed from _index_earliest;
# walklex from the events of its search's time range; the samples from the events indexed in the last 7 days,
# without the names that start with lex_, which walklex alone finds.
SCENARIO = r'''
import copy, re, time

# a fixed clock: the ranges the runs read are computed from it
T0 = int(time.time())
shift = [0]
time.time = lambda: T0 + shift[0]
H, DAY = 3600, 86400


class Events(FakeSplunk):
	def __init__(self, events):
		FakeSplunk.__init__(self, [])
		self.events = events

	def sync(self):
		sts = sorted(set(e[1] for e in self.events))
		self.rows = [(st, '/var/%s.log' % st, 'h1', sum(1 for e in self.events if e[1] == st), 'ix', True) for st in sts]

	def rest(self, path, data=None, method=None):
		s = (data or {}).get('search', '')
		if path.endswith('/search/jobs') and s and data.get('earliest_time') != '-1s':
			m = re.search(r'_index_earliest=(\d+)', s)
			lo = int(m.group(1)) if m else None
			if s.startswith('| tstats dc('):
				self.searches.append((s, data.get('earliest_time')))
				funcs = re.findall(r'dc\("([^"]+)"\) as (f\d+)', s)
				evs = [e for e in self.events if lo is None or e[0] >= lo]
				row = lambda es: dict((f, '1' if any(n in e[2] for e in es) else '0') for n, f in funcs)
				if s.endswith('by tenx_sourcetype'):
					return {'results': [dict(row([e for e in evs if e[1] == st]), tenx_sourcetype=st)
										for st in sorted(set(e[1] for e in evs))]}
				return {'results': [row(evs)]}
			if s.startswith('| walklex'):
				self.searches.append((s, data.get('earliest_time')))
				since = int(data.get('earliest_time') or 0)
				return {'results': [{'field': ' ' + n} for n in sorted(set(n for e in self.events if e[0] >= since
																		   for n in e[2]))]}
			if 'fieldsummary' in s:
				self.searches.append((s, data.get('earliest_time')))
				week = time.time() - 7 * DAY
				return {'results': [{'field': n} for n in sorted(set(n for e in self.events if e[0] >= week for n in e[2]
																	 if not n.startswith('lex_')))]}
		return FakeSplunk.rest(self, path, data, method)


def go(fake, full=False):
	fake.sync()
	cmd = tenxreplay.TenxReplayCommand()
	cmd._metadata = types.SimpleNamespace(searchinfo=types.SimpleNamespace(
		username='splunk-system-user', splunkd_uri='https://127.0.0.1:8089', session_key='key',
		earliest_time='-7d', latest_time='now'))
	cmd._apply, cmd._only_new, cmd._lookback, cmd._by_index_time, cmd._full = True, False, '-7d', True, full
	cmd._rest = fake.rest
	fake.searches, fake.writes = [], []
	list(cmd.generate())
	counts = [s for s, _ in fake.searches if s.startswith('| tstats dc(')]
	return {'walklex': [int(e) for s, e in fake.searches if s.startswith('| walklex')],
			'since': sorted(set(int(x) for s in counts for x in re.findall(r'_index_earliest=(\d+)', s))),
			'all_time_counts': len([s for s in counts if '_index_earliest' not in s]),
			'counted': json.loads(fake.conf['tenx:sampled']['counted']),
			'sampled_writes': [w for w in fake.writes if w[1] == 'tenx:sampled']}


def written(fake):
	"""What `tx` reads: the replay macros and tenx_replay.conf, less the run's own record."""
	return {'macros': dict((k, v) for k, v in fake.macros.items() if k.startswith('tenx-replay') or k == 'tenx-extract'),
			'conf': dict((k, v) for k, v in fake.conf.items() if k != 'tenx:sampled')}


fake = Events([(T0 - 30 * DAY, 'win', {'a', 'k'}), (T0 - H, 'win', {'b', 'k'}), (T0 - H, 'fgt', {'c'})])
out = {'T0': T0, 'first': go(fake)}
# after the first run: an event indexed before it that it did not see, a recorded name on a new sourcetype, a name
# and a sourcetype new to the record, and a new name in the lexicon alone
fake.events += [(T0 - 1800, 'fgt', {'b'}), (T0 + H, 'fgt', {'a'}), (T0 + H + 1800, 'lin', {'d'}),
				(T0 + H, 'fgt', {'lex_e'})]
shift[0] = 2 * H
full = copy.deepcopy(fake)
out['next'] = go(fake)
out['full'] = go(full, full=True)
out['same'] = written(fake) == written(full)
out['extract'] = fake.macros['tenx-extract']
# nothing new: the record is not written again the same day
out['quiet'] = go(fake)
# the old event leaves (retention): the scheduled run keeps its name, full=true drops it
fake.events = fake.events[1:]
full = copy.deepcopy(fake)
out['kept'] = go(fake)
out['dropped'] = go(full, full=True)
# another tenx-events: every name is counted over every compact event again
fake.macros['tenx-events'] = '(index=ix OR index=iy) (sourcetype::tenx_encoded OR tenx_sourcetype::*)'
out['events_changed'] = go(fake)
print(json.dumps(out))
'''

RAN = {}


def run():
	if not RAN:
		RAN.update(child_run(SCENARIO))
	return RAN


class TestTheRebuild:
	def test_the_first_run_reads_the_lexicons_and_counts_over_every_compact_event(self):
		first = run()['first']
		assert first['walklex'] == [0] and first['since'] == [] and first['all_time_counts'] == 2
		# h and s: names props rules set, which no compact event carries
		assert first['counted']['names'] == {'a': ['win'], 'b': ['win'], 'c': ['fgt'], 'h': [], 'k': ['win'], 's': []}

	def test_a_later_run_counts_only_what_was_indexed_since_and_writes_what_a_full_count_writes(self):
		out = run()
		nxt, t0 = out['next'], out['T0']
		# the lexicons of the buckets holding events of the last 7 days; no count over all time
		week = t0 + 2 * 3600 - 7 * 86400
		assert nxt['walklex'] == [week] and nxt['all_time_counts'] == 0
		# the recorded names from an hour before the last count, the new names over the last 7 days
		assert nxt['since'] == [week, t0 - 3600]
		# the event indexed before the last count and seen after it, the recorded name on a new sourcetype, and the
		# new name are all counted
		assert nxt['counted']['names'] == {'a': ['fgt', 'win'], 'b': ['fgt', 'win'], 'c': ['fgt'], 'd': ['lin'],
										   'h': [], 'k': ['win'], 'lex_e': ['fgt'], 's': []}
		assert nxt['counted']['names'] == out['full']['counted']['names']
		assert out['same']
		assert 'foreach a b c d k lex_e [' in out['extract']

	def test_a_run_that_counts_nothing_new_writes_no_record(self):
		quiet = run()['quiet']
		assert quiet['sampled_writes'] == [] and len(quiet['walklex']) == 1 and quiet['walklex'][0] > 0 and quiet['all_time_counts'] == 0

	def test_a_name_stays_until_a_full_rebuild(self):
		out = run()
		assert out['kept']['counted']['names']['k'] == ['win'] and out['kept']['counted']['names']['a'] == ['fgt', 'win']
		dropped = out['dropped']
		assert dropped['walklex'] == [0] and dropped['since'] == []
		assert dropped['counted']['names']['a'] == ['fgt'] and dropped['counted']['names']['k'] == ['win']

	def test_another_tenx_events_counts_over_every_compact_event(self):
		changed = run()['events_changed']
		assert changed['walklex'] == [0] and changed['since'] == [] and changed['all_time_counts'] == 2


def test_the_hourly_saved_search_runs_without_full():
	import configparser
	import os
	conf = configparser.RawConfigParser(strict=False)
	conf.read(os.path.join(os.path.dirname(__file__), '..', 'tenx-for-splunk', 'default', 'savedsearches.conf'))
	for name in ('Rebuild Field Replay', 'Rebuild Field Replay When New'):
		assert 'full=' not in conf.get(name, 'search'), name
