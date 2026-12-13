"""
The replay macros are a function of what a rebuild reads: the compact events, the lexicons, the count record and the
configuration. With none of them changed, the hourly saved search writes nothing, and `| tenxreplay by_index_time=true`
run by hand over the same range writes the same text, also while a sourcetype's compact events are deleted and its
field names remain in the lexicons. A fields.conf INDEXED = true declaration seen from the app is kept on the events of
every sourcetype, so declaring and undeclaring a name rewrites the units, and undeclaring it restores the text.
"""
from test_replay_coverage_record import child_run

SCENARIO = r'''
import copy, re, time

H, DAY = 3600, 86400
# the start of an hour on a fixed UTC day, so the runs below stay within that day
T0 = int(time.time()) // DAY * DAY + 2 * H
MERGED = '| tstats fillnull_value='
SENDERS = '| tstats max(_time) as t where'
INDEX = {'win': 'wx', 'fgt': 'fx', 'xml': 'xx'}


class Box(FakeSplunk):
	"""
	Compact events (index time, original sourcetype, indexed field names); tstats and the samples read the events,
	walklex reads their names and those left in the lexicons by deleted events; fields.conf as `declared` says.
	"""

	def __init__(self, events):
		FakeSplunk.__init__(self, [])
		self.events, self.deleted, self.declared = events, set(), {}

	def sync(self):
		sts = sorted(set(e[1] for e in self.events))
		self.rows = [(st, '/var/%s.log' % st, 'h1', sum(1 for e in self.events if e[1] == st), INDEX[st], True)
					 for st in sts]

	def rest(self, path, data=None, method=None):
		s = (data or {}).get('search', '')
		route = urllib.parse.urlparse(path).path
		if route == NS + 'configs/conf-fields':
			return {'entry': [{'name': n, 'content': {'INDEXED': v}, 'acl': GLOBAL} for n, v in sorted(self.declared.items())]}
		if route == NS + 'configs/conf-props':
			return {'entry': [{'name': st, 'content': {'EVAL-%s_kind' % st: '"%s"' % st}, 'acl': GLOBAL} for st in INDEX]}
		if path.endswith('/search/jobs') and s and data.get('earliest_time') != '-1s':
			m = re.search(r'_index_earliest=(\d+)', s)
			lo = int(m.group(1)) if m else None
			if s.startswith(MERGED) or s.startswith(SENDERS):
				out = [{'index': r[4], 'host': r[2], 'source': r[1], 'sourcetype': r[0], 'tenx_sourcetype': r[0],
						'count': str(r[3]), 't': str(T0 - H)} for r in self.rows]
				return {'results': out}
			if s.startswith('| tstats dc('):
				funcs = re.findall(r'dc\("([^"]+)"\) as (f\d+)', s)
				evs = [e for e in self.events if lo is None or e[0] >= lo]
				row = lambda es: dict((f, '1' if any(n in e[2] for e in es) else '0') for n, f in funcs)
				if s.endswith('by tenx_sourcetype'):
					return {'results': [dict(row([e for e in evs if e[1] == st]), tenx_sourcetype=st)
										for st in sorted(set(e[1] for e in evs))]}
				return {'results': [row(evs)]}
			if s.startswith('| walklex'):
				since = int(data.get('earliest_time') or 0)
				names = set(n for e in self.events if e[0] >= since for n in e[2]) | self.deleted
				return {'results': [{'field': ' ' + n} for n in sorted(names)]}
			if 'fieldsummary' in s:
				return {'results': [{'field': n} for n in sorted(set(n for e in self.events for n in e[2]))]}
		return FakeSplunk.rest(self, path, data, method)


def go(fake, scheduled, hour):
	"""One run at T0 + `hour` hours: the hourly saved search (skip_unchanged) or the same command typed by hand."""
	fake.sync()
	cmd = tenxreplay.TenxReplayCommand()
	cmd._metadata = types.SimpleNamespace(searchinfo=types.SimpleNamespace(
		username='splunk-system-user' if scheduled else 'admin', splunkd_uri='https://127.0.0.1:8089',
		session_key='key', earliest_time='-7d', latest_time='now'))
	cmd._apply, cmd._only_new, cmd._lookback, cmd._by_index_time, cmd._full = True, False, '-7d', True, False
	cmd._skip_unchanged = scheduled
	cmd._rest = fake.rest
	fake.searches, fake.writes, fake.dispatches = [], [], []
	time.time = lambda: T0 + hour * H
	list(cmd.generate())
	return {'writes': [list(w) for w in fake.writes if w[1] != 'tenx:sampled'], 'dispatches': len(fake.dispatches),
			'text': text(fake)}


def text(fake):
	"""What `tx` reads: the replay macros and tenx_replay.conf, less the run's own record."""
	return {'macros': dict((k, v) for k, v in fake.macros.items() if k.startswith('tenx-replay') or k == 'tenx-extract'),
			'conf': dict((k, v) for k, v in fake.conf.items() if k != 'tenx:sampled')}


def unit(fake, st):
	return fake.macros[tenxreplay.builder.unit_macro(st)]


fake = Box([(T0 - 3 * DAY, 'win', {'Account_Name', 'EventCode'}), (T0 - 3 * DAY, 'fgt', {'srcip', 'app'}),
			(T0 - 2 * H, 'xml', {'Computer', 'EventID'})])
out = {'settle': [go(fake, True, 0) for _ in range(3)]}
# the XmlWinEventLog set is deleted: tstats counts none of its events, its names stay in the lexicons
fake.events = [e for e in fake.events if e[1] != 'xml']
fake.deleted = {'Computer', 'EventID'}
out['after_delete'] = [go(fake, True, 1) for _ in range(2)]
out['quiet'] = [go(fake, True, 2), go(fake, True, 3)]
hand = copy.deepcopy(fake)
out['by_hand'] = [go(hand, False, 4), go(hand, False, 4)]
out['scheduled_same_hour'] = go(fake, True, 4)
out['same_text'] = out['by_hand'][0]['text'] == out['scheduled_same_hour']['text']
out['scheduled_after_hand'] = go(hand, True, 5)
before = text(hand)
out['fgt_unit_before'] = unit(hand, 'fgt')
# a name declared INDEXED = true in another app, shared with every app, then set back to false
hand.declared = {'Account_Name': 'true'}
out['declared'] = go(hand, True, 6)
out['fgt_unit_declared'] = unit(hand, 'fgt')
hand.declared = {'Account_Name': 'false'}
out['undeclared_by_hand'] = go(hand, False, 7)
out['restored'] = text(hand) == before
out['after_restore'] = go(hand, True, 8)
print(json.dumps(out))
'''

RAN = {}


def run():
	if not RAN:
		RAN.update(child_run(SCENARIO))
	return RAN


def macro_writes(r):
	return [w for w in r['writes'] if w[0].startswith('macro')]


class TestNothingChanged:
	def test_the_hourly_search_writes_nothing(self):
		for r in run()['quiet'] + [run()['scheduled_same_hour'], run()['after_delete'][1]]:
			assert r['writes'] == [] and r['dispatches'] == 0

	def test_a_run_by_hand_writes_the_text_the_hourly_search_left(self):
		out = run()
		for r in out['by_hand']:
			assert r['writes'] == [] and r['dispatches'] == 0
		assert out['same_text']
		assert out['scheduled_after_hand']['writes'] == []

	def test_deleted_events_change_no_macro(self):
		first = run()['after_delete'][0]
		assert macro_writes(first) == [] and first['dispatches'] == 0


class TestADeclaredIndexedField:
	def test_it_is_kept_on_the_events_of_every_sourcetype(self):
		out = run()
		assert 'Account_Name' not in out['fgt_unit_before']
		assert 'Account_Name' in out['fgt_unit_declared']
		assert macro_writes(out['declared'])

	def test_undeclaring_it_restores_the_text(self):
		out = run()
		assert macro_writes(out['undeclared_by_hand']) and out['restored']
		assert out['after_restore']['writes'] == []
