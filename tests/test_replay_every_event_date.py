"""
The field replay rebuilds read the compact events by the time they were indexed, over every event
date, so an original sourcetype whose events are dated a year ago, or ahead of now, gets its replay
and unit when they are indexed (Splunk Enterprise 10.4.3, before this change: 60 events of each
indexed, neither rebuild wrote fr:old or fr:future, and the field replay gave fr_mark on 0 of 60).
A sourcetype expires only when no compact event of any date carries it.
"""
import json
import os
import re
import subprocess
import sys
import tempfile

import tenx_replay_builder as b
from test_replay_units import CHILD as UNITS_CHILD, TYPED

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))


class TestIndexTime:
	def test_terms(self):
		assert b.index_time_terms('-7d', 'now') == '_index_earliest=-7d'
		assert b.index_time_terms('-10m', None) == '_index_earliest=-10m'
		# the search's own range, as epochs: whole seconds, widened
		assert b.index_time_terms('1794700800.250000', '1795305600.500000') == (
			'_index_earliest=1794700800 _index_latest=1795305601')
		for bad in ('-7d ]', 'x"y', '-1d | delete'):
			try:
				b.index_time_terms(bad, None)
			except ValueError:
				continue
			raise AssertionError(bad)

	def test_an_expired_sourcetype_with_events_left_is_kept(self):
		recorded = {'fr:old': {'sources': 'a', 'last_seen': '1'}, 'gone': {'sources': 'b', 'last_seen': '1'},
					'app:kv': {'sources': 'c', 'last_seen': str(300 * 86400)}}
		covered, expired = b.expire_covered(recorded, 400 * 86400 + 2 * 86400, 400)
		assert expired == ['fr:old', 'gone']
		covered, expired = b.keep_present(recorded, covered, expired, {'fr:old': 60}, 400 * 86400 + 2 * 86400)
		assert expired == ['gone']
		assert covered['fr:old'] == {'sources': 'a', 'last_seen': str(402 * 86400)}
		assert sorted(covered) == ['app:kv', 'fr:old']


# The command against a fake splunkd that also knows when each event was indexed: a row is
# (sourcetype, source, host, count, index, dated within the last 7 days, indexed within the window).
SCENARIO = UNITS_CHILD[:UNITS_CHILD.index('# (sourcetype, source, host, count, index, in the 7-day lookback)')] + r'''
import tenx_replay_builder as b

class IndexTimeSplunk(FakeSplunk):
	def rest(self, path, data=None, method=None):
		if path.endswith('/search/jobs') and data is not None:
			if data.get('earliest_time') != '-1s':  # not the dry runs of the rules
				self.jobs.append((data['search'], data.get('earliest_time'), data.get('latest_time', 'none')))
			if '_index_earliest=' in data['search']:
				saved, self.rows = self.rows, [r for r in self.rows if r[6]]
				try:
					return FakeSplunk.rest(self, path, data, method)
				finally:
					self.rows = saved
		return FakeSplunk.rest(self, path, data, method)

def go(fake, by_index_time, only_new=False, earliest='-7d'):
	cmd = tenxreplay.TenxReplayCommand()
	cmd._metadata = types.SimpleNamespace(searchinfo=types.SimpleNamespace(
		username='splunk-system-user', splunkd_uri='https://127.0.0.1:8089', session_key='key',
		earliest_time=earliest, latest_time='now'))
	cmd._apply, cmd._only_new, cmd._lookback, cmd._by_index_time = True, only_new, '-7d', by_index_time
	cmd._rest = fake.rest
	fake.searches, fake.writes, fake.jobs = [], [], []
	return list(cmd.generate())

ROWS = [('app:kv', '/var/app/a.log', 'web-1', 5, 'app', True, True),
		('fr:old', '/var/app/old.log', 'web-2', 60, 'fr_j', False, True),
		('fr:future', '/var/app/new.log', 'web-3', 60, 'fr_j', False, True)]
out = {}
before = IndexTimeSplunk(ROWS)
go(before, False)
# the sourcetype stanzas (not tenx:narrowing, tenx:plan: written whenever a sourcetype is covered)
out['event_time'] = sorted(n for n in before.conf if not n.startswith('tenx:'))
fake = IndexTimeSplunk(ROWS)
rows = go(fake, True)
out['index_time'] = sorted(n for n in fake.conf if not n.startswith('tenx:'))
out['jobs'] = fake.jobs
out['units'] = sorted(n for n in fake.macros if n.startswith(b.UNIT_PREFIX))
# fr:old: not indexed lately, last seen more than replay_expire_days ago, events still there
fake.rows = [ROWS[0], ROWS[1][:6] + (False,), ROWS[2]]
fake.conf['fr:old']['last_seen'] = '1'
go(fake, True)
out['kept_writes'] = fake.writes
out['kept_jobs'] = fake.jobs
out['kept_last_seen'] = fake.conf['fr:old']['last_seen']
out['kept_unit'] = fake.macros[b.unit_macro('fr:old')]
# now its events are gone
fake.rows = [ROWS[0], ROWS[2]]
fake.conf['fr:old']['last_seen'] = '1'
go(fake, True)
out['gone_writes'] = fake.writes
out['gone_unit'] = fake.macros[b.unit_macro('fr:old')]
out['no_op'] = b.no_op_unit().spl()
# the five-minute check: nothing new
go(fake, True, only_new=True, earliest='-10m')
out['check_writes'] = fake.writes
out['check_jobs'] = fake.jobs
# a new sourcetype in the check: the rebuild reads the lookback by index time
fake.rows = fake.rows + [('fr:new', '/var/app/n.log', 'web-4', 1, 'fr_j', False, True)]
go(fake, True, only_new=True, earliest='-10m')
out['new_jobs'] = fake.jobs
out['new_conf'] = sorted(fake.conf)
# a new install over compact events none of which was indexed in the last ten minutes or seven days
fresh = IndexTimeSplunk([r[:5] + (False, False) for r in ROWS])
go(fresh, True, only_new=True, earliest='-10m')
out['fresh_conf'] = sorted(n for n in fresh.conf if not n.startswith('tenx:'))
# compact events of which none carries tenx_sourcetype: one rebuild over every index time, then the check alone
bare = IndexTimeSplunk([])
go(bare, True, only_new=True, earliest='-10m')
out['bare_first_jobs'] = bare.jobs
go(bare, True, only_new=True, earliest='-10m')
out['bare_next_jobs'] = bare.jobs
out['bare_next_writes'] = bare.writes
print(json.dumps(out))
'''


def test_the_rebuilds_find_every_event_date_and_keep_what_still_has_events():
	with tempfile.TemporaryDirectory() as home:
		proc = subprocess.run([sys.executable, '-c', SCENARIO, ROOT, home], capture_output=True, text=True, timeout=120)
	assert proc.returncode == 0, proc.stderr[-3000:]
	out = json.loads(proc.stdout.strip().splitlines()[-1])
	old, future, kv = b.unit_macro('fr:old'), b.unit_macro('fr:future'), b.unit_macro('app:kv')
	# by event time (the shipped saved searches) only app:kv; by index time all three
	assert out['event_time'] == ['app:kv']
	assert out['index_time'] == ['app:kv', 'fr:future', 'fr:old']
	assert out['units'] == sorted([old, future, kv])
	# with no replay recorded yet, every read is over every compact event, whenever it was indexed
	for search, earliest, latest in out['jobs']:
		assert (earliest, latest) == ('0', 'none') and '_index_earliest' not in search, search
	# once one is recorded, every read is over every event date, held to the index-time range, except
	# the all-time read of a sourcetype whose stanza expired, the counts of the indexed field names, held
	# to the index time of their own counts, the lexicons of the buckets of the last 7 days, and the counts
	# that find the sourcetypes read as typed
	for search, earliest, latest in out['kept_jobs']:
		if search.startswith('| walklex type=field '):
			assert latest == 'none' and int(earliest) > 0, search
			continue
		assert (earliest, latest) == ('0', 'none'), search
		if search in TYPED:
			continue
		assert ('_index_earliest=-7d' in search or 'tenx_sourcetype="fr:old")' in search
				or search.startswith('| tstats dc(') and '_index_earliest=' in search), search
	# fr:old expired by last_seen but still has events: kept, last_seen today, its unit unchanged
	assert ['conf-', 'fr:old'] not in out['kept_writes'] and ['macro~', old] not in out['kept_writes']
	probe = [j for j in out['kept_jobs'] if '_index_earliest' not in j[0] and not j[0].startswith(('| walklex', '| tstats dc('))
			 and j[0] not in TYPED]
	assert len(probe) == 1 and 'tenx_sourcetype="fr:old")' in probe[0][0], probe
	assert int(out['kept_last_seen']) > 1 and out['kept_unit'] != out['no_op']
	# with no event left it expires: its stanza goes, its unit becomes the no-op unit
	assert ['conf-', 'fr:old'] in out['gone_writes'] and out['gone_unit'] == out['no_op']
	# the five-minute check writes nothing, and reads by index time
	assert out['check_writes'] == []
	assert all('_index_earliest=-10m' in j[0] for j in out['check_jobs'] if 'tstats' in j[0])
	# a new sourcetype: the rebuild reads the lookback (-7d) by index time
	assert 'fr:new' in out['new_conf']
	assert any('_index_earliest=-7d' in j[0] for j in out['new_jobs'])
	assert all(j[1:] == ['0', 'none'] for j in out['new_jobs'] if not j[0].startswith('| walklex'))
	# with no replay recorded, the five-minute check rebuilds over every compact event
	assert out['fresh_conf'] == ['app:kv', 'fr:future', 'fr:old']


def test_with_no_original_sourcetype_the_check_rebuilds_over_every_index_time_once():
	with tempfile.TemporaryDirectory() as home:
		proc = subprocess.run([sys.executable, '-c', SCENARIO, ROOT, home], capture_output=True, text=True, timeout=120)
	assert proc.returncode == 0, proc.stderr[-3000:]
	out = json.loads(proc.stdout.strip().splitlines()[-1])
	assert any(search.startswith('| tstats dc(') for search, _, _ in out['bare_first_jobs'])
	# the next five-minute run: one tstats over the last ten minutes, and nothing written
	[(search, earliest, latest)] = out['bare_next_jobs']
	assert '_index_earliest=-10m' in search and out['bare_next_writes'] == []
