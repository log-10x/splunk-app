"""
The read of the newest event of each sender (tenxreplay _sender_names). One search reads the senders whose newest
events fall within SENDER_SPAN_SECONDS, at most SENDERS_PER_SEARCH of them, and its job reads those seconds alone,
since a search bounds the events it scans by its job's time range. The names found are those one search per
SENDERS_PER_SEARCH senders over every event date finds.
"""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CHILD = r'''
import json, os, re, sys, types

root, home = sys.argv[1], sys.argv[2]
os.makedirs(os.path.join(home, 'var', 'log', 'splunk'), exist_ok=True)
os.environ['SPLUNK_HOME'] = home
splunk = types.ModuleType('splunk')
clilib = types.ModuleType('splunk.clilib')
bundle_paths = types.ModuleType('splunk.clilib.bundle_paths')
bundle_paths.get_base_path = lambda: root
clilib.bundle_paths = bundle_paths
splunk.clilib = clilib
sys.modules.update({'splunk': splunk, 'splunk.clilib': clilib, 'splunk.clilib.bundle_paths': bundle_paths})
sys.path.insert(0, os.path.join(root, 'tenx-for-splunk', 'lib'))
sys.path.insert(0, os.path.join(root, 'tenx-for-splunk', 'bin'))

import tenxreplay

# (index, host, source, sourcetype, event time, field names)
EVENTS = []
def sender(host, t, name):
	EVENTS.append(('ix', host, 'a.log', 'tenx_encoded', t + 0.5, ['host', name]))
	EVENTS.append(('ix', host, 'a.log', 'tenx_encoded', t - 30, ['host', 'old_' + name]))
	EVENTS.append(('ix', host, 'a.log', 'tenx_encoded', t - 3600, ['host', 'older_' + name]))

for n, t in enumerate((1000, 1010, 1059, 1061, 1200, 5000)):
	sender('h%d' % n, t, 'f%d' % n)
for n in range(250):
	sender('many%d' % n, 9000 + n % 3, 'm%d' % n)

CLAUSE = re.compile(r'\(index="([^"]*)" host="([^"]*)" source="([^"]*)" sourcetype="([^"]*)" earliest=(\d+) latest=(\d+)\)')
searches = []

def oneshot(search, earliest, latest):
	searches.append((search, earliest, latest))
	lo, hi = float(earliest), float('inf') if latest is None else float(latest)
	newest = {}
	for c in CLAUSE.findall(search):
		key, a, z = c[:4], int(c[4]), int(c[5])
		for e in EVENTS:
			if e[:4] == key and a <= e[4] < z and lo <= e[4] < hi and (key not in newest or e[4] > newest[key][4]):
				newest[key] = e
	names = set(f for e in newest.values() for f in e[5])
	return [{'field': f} for f in sorted(names)]

def old(cmd, rows, earliest, latest):
	found = set()
	clauses = []
	for r in rows:
		values = [r.get(k) for k in ('index', 'host', 'source', 'sourcetype')]
		try:
			t = int(float(r.get('t')))
		except (TypeError, ValueError):
			continue
		if all(v and tenxreplay.builder.safe_text(v) for v in values):
			clauses.append('(index=%s host=%s source=%s sourcetype=%s earliest=%d latest=%d)' % (
				tuple(tenxreplay.builder.spl_string(v) for v in values) + (t, t + 1)))
	for n in range(0, len(clauses), tenxreplay.SENDERS_PER_SEARCH):
		found.update(r.get('field') for r in cmd._oneshot(
			'search %s (%s) | dedup index host source sourcetype | fieldsummary | fields field' % (
				cmd._events(), ' OR '.join(clauses[n:n + tenxreplay.SENDERS_PER_SEARCH])), earliest, latest))
	found.discard(None)
	return found

newest = {}
for e in EVENTS:
	newest[e[:4]] = max(newest.get(e[:4], 0), e[4])
rows = [dict(zip(('index', 'host', 'source', 'sourcetype'), k), t=str(t)) for k, t in sorted(newest.items())]
rows.append({'index': 'ix', 'host': 'bad', 'source': 'a.log', 'sourcetype': 'tenx_encoded', 't': ''})

cmd = tenxreplay.TenxReplayCommand()
cmd.index_range = None
cmd._oneshot = oneshot
got = cmd._sender_names(rows)
batches = [([int(x) for x in re.findall(r'earliest=(\d+)', s)], e, l) for s, e, l in searches]
del searches[:]
before = old(cmd, rows, '0', None)
print(json.dumps({'got': sorted(got), 'before': sorted(before), 'batches': batches}))
'''


def run():
	with tempfile.TemporaryDirectory() as home:
		proc = subprocess.run([sys.executable, '-c', CHILD, ROOT, home], capture_output=True, text=True, timeout=60)
	assert proc.returncode == 0, proc.stderr[-3000:]
	return json.loads(proc.stdout.strip().splitlines()[-1])


def test_senders_within_a_minute_share_one_search_over_their_seconds():
	batches = run()['batches']
	# 1000, 1010 and 1059 are within 60 s; 1061 starts the next; 1200 and 5000 are each alone
	assert [(sorted(set(ts)), e, l) for ts, e, l in batches[:4]] == [
		([1000, 1010, 1059], '1000', '1060'), ([1061], '1061', '1062'), ([1200], '1200', '1201'), ([5000], '5000', '5001')]


def test_a_search_reads_at_most_senders_per_search():
	batches = run()['batches'][4:]
	assert [len(ts) for ts, _, _ in batches] == [200, 50]
	for ts, e, l in batches:
		assert (e, l) == (str(min(ts)), str(max(ts) + 1))


def test_the_names_found_are_those_one_read_over_every_date_finds():
	out = run()
	assert out['got'] == out['before']
	assert 'f3' in out['got'] and not [n for n in out['got'] if n.startswith('old')]
