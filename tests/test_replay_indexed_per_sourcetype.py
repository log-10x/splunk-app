"""
Which indexed fields the clearing step of the field replay keeps, run through the SPL model
(tests/support/spl_model.py). Indexed fields are set per event by whoever sent it, so the list is
kept per original sourcetype (build() keep_by_sourcetype): a sender that writes `app` as an
indexed field on FortiGate events is no reason to keep the `app` that Splunk set on a Windows
compact event when it read the compact text.

The stand-in for Splunk's extract adds each value it finds to a field that already exists, as
measured on Splunk Enterprise 10.4.3 for an extraction with MV_ADD.
"""
import configparser
import json
import os
import re
import subprocess
import sys
import tempfile

import tenx_replay_builder as b
from support.spl_model import Model, visible

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))


def stanza(name, **rules):
	return b.Stanza(name, dict(rules), {})


def macros_conf():
	conf = configparser.RawConfigParser(strict=False)
	conf.read(os.path.join(ROOT, 'tenx-for-splunk', 'default', 'macros.conf'))
	return conf


def tx_steps(replay_call):
	"""The shipped `tx` definition between its prefilter and its final search, with `replay_call` in
	place of `tenx-replay`."""
	text = macros_conf().get('tx', 'definition')
	text = text[text.index('eval tenx_compact_raw=_raw'):text.rindex(' | search *')]
	return text.replace('`tenx-replay`', replay_call)


def extract(event, _):
	"""Splunk's extract on this event: nothing on a hidden one (no text, a sourcetype no stanza
	names), else the fields its text holds under its current sourcetype (the test's __by_st), each
	value added to a field that exists already."""
	if event.get('sourcetype') in (b.PLACEHOLDER, 'tenx_none', 'tenx_replayed') or not event.get('_raw'):
		return
	for k, v in event.get('__by_st', {}).get(event.get('sourcetype'), {}).items():
		if k in event:
			have = event[k] if isinstance(event[k], list) else [event[k]]
			event[k] = have + (v if isinstance(v, list) else [v])
		else:
			event[k] = v


def typer(event, _):
	event['eventtype'] = 'et_%s' % event.get('sourcetype')


TABLES = {'win_apps': [{'LogonType': '3', 'app': 'win:remote'}, {'LogonType': '2', 'app': 'win:local'}]}
LOOKUP_FIELDS = {'win_apps': ['LogonType', 'app']}
STANZAS = [
	stanza('default'),
	stanza('tenx_encoded', **{'REPORT-tenx': 'tenx-hash-vars-extraction'}),
	# As in the Windows add-on: app comes from a lookup that does not overwrite (OUTPUTNEW), so a
	# value Splunk set on the compact text and the replay did not clear stays.
	stanza('source::XmlWinEventLog:Security', **{'LOOKUP-app': 'win_apps LogonType OUTPUTNEW app'}),
	stanza('win', **{'EVAL-k': '"win"'}),
	stanza('fgt', **{'EVAL-k': '"fgt"'}),
	stanza('ct', **{'FIELDALIAS-region': 'awsRegion AS region', 'EVAL-k': '"ct"'}),
]
PRESENT = [('win', 'XmlWinEventLog:Security', 'dc01'), ('fgt', 'fgt.log', 'fw1'), ('ct', 'ct.log', 'aws')]


def model(full, units=None):
	conf = macros_conf()
	macros = dict((n, conf.get(n, 'definition')) for n in ('tenx-whole-hide', 'tenx-whole-restore'))
	macros.update({'tenx-inflate': 'inflatemodel', 'tenx-replay': full, 'tenx-replay-tags': ' | '.join(b.TAGS_STEPS),
				   'tenx-extract': 'extract'})
	macros.update(units or {})
	return Model(commands={'extract': extract, 'typer': typer, 'tags': lambda e, _: None,
						   'inflatemodel': lambda e, _: e.__setitem__('_raw', e['__exp']) if '__exp' in e else None},
				 lookups=TABLES, macros=macros)


def win_compact():
	"""A Windows compact event as Splunk reads it: app set from the compact text by the source stanza."""
	return {'_raw': '~w,4624', '__exp': '<Event>4624 3</Event>', 'sourcetype': 'tenx_encoded',
			'source': 'XmlWinEventLog:Security', 'host': 'dc01', '_kv': 1, 'tenx_sourcetype': 'win',
			'app': 'win:unknown', '__by_st': {'win': {'EventID': '4624', 'LogonType': '3'}}}


def fgt_compact():
	"""A FortiGate compact event whose sender wrote app as an indexed field."""
	return {'_raw': '~f,1', '__exp': 'devid=FG1 app=HTTP', 'sourcetype': 'tenx_encoded', 'source': 'fgt.log',
			'host': 'fw1', '_kv': 1, 'tenx_sourcetype': 'fgt', 'app': 'HTTP', '__by_st': {'fgt': {'devid': 'FG1'}}}


def run(keep=(), by_st=None, evs=None, replay='`tenx-replay`'):
	full = b.build(STANZAS, PRESENT, LOOKUP_FIELDS, keep, keep_by_sourcetype=by_st).spl()
	units = dict((b.unit_macro(st), b.build_unit(STANZAS, st, {'sources': {src}, 'hosts': {host}, 'indexes': set()},
												 LOOKUP_FIELDS, keep, keep_by_sourcetype=by_st).spl())
				 for st, src, host in PRESENT)
	return [visible(e) for e in model(full, units).run(tx_steps(replay), evs)]


def unit_call(st):
	return '`%s` | `tenx-replay-tags`' % b.unit_macro(st)


class TestIndexedFieldsPerSourcetype:
	BY_ST = {'fgt': ['app'], 'win': [], 'ct': []}

	def test_a_field_one_sourcetype_indexes_is_cleared_on_another(self):
		for replay in ('`tenx-replay`', None):
			out = run(by_st=self.BY_ST, evs=[win_compact(), fgt_compact()],
					  replay=replay or unit_call('win'))
			assert out[0]['app'] == 'win:remote' and out[0]['k'] == 'win', replay
			if replay:
				assert out[1]['app'] == 'HTTP' and out[1]['k'] == 'fgt'
		out = run(by_st=self.BY_ST, evs=[fgt_compact()], replay=unit_call('fgt'))
		assert out[0]['app'] == 'HTTP'

	def test_one_list_for_every_sourcetype_kept_the_value_read_from_the_compact_text(self):
		# the behaviour this replaces: app indexed anywhere kept it on every replayed event
		out = run(keep=('app',), evs=[win_compact(), fgt_compact()])
		assert out[0]['app'] == 'win:unknown' and out[1]['app'] == 'HTTP'

	def test_the_clearing_step_names_the_sourcetypes_it_clears_on(self):
		steps = b.build(STANZAS, PRESENT, LOOKUP_FIELDS, (), keep_by_sourcetype=self.BY_ST).spl()
		assert ('app=if(isnotnull(tenx_rst) AND (mvindex(tenx_sourcetype,0)=="ct" OR '
				'mvindex(tenx_sourcetype,0)=="win"), null(), \'app\')') in steps
		# a field kept for every sourcetype present is not cleared at all
		every = b.build(STANZAS, PRESENT, LOOKUP_FIELDS, (), keep_by_sourcetype={'fgt': ['app'], 'win': ['app'], 'ct': ['app']})
		assert "app=if(isnotnull(tenx_rst)" not in every.spl()

	def test_a_field_is_held_on_the_events_of_the_sourcetypes_that_carry_it(self):
		spl = b.build(STANZAS, PRESENT, LOOKUP_FIELDS, (), keep_by_sourcetype={'fgt': ['app', 'devid'], 'win': ['k'], 'ct': []}).spl()
		holds = re.findall(r'foreach (tenx_go[1-9]\d*z)\* fieldstr="@@TENXF@@" matchstr="@@TENXM@@" \[eval (tenx_ih_[^\]]*)\]', spl)
		held = dict((flag, sorted(re.findall(r'tenx_ih_(\w+)=', body))) for flag, body in holds)
		flag = lambda st: re.search(r'tenx_fk\d+=if\(tenx_rst=="%s", "(tenx_go\d+z)", null\(\)\)' % st, spl).group(1)
		assert held == {flag('fgt'): ['app', 'devid'], flag('win'): ['k']}
		# and comes back once
		out = run(by_st={'fgt': ['app'], 'win': [], 'ct': []}, evs=[fgt_compact()])
		assert out[0]['app'] == 'HTTP'

	def test_attached_fields_come_back_beside_the_declared_indexed_ones(self):
		# declared: a fields.conf INDEXED = true name, held on every replayed event
		by_st = {'fgt': ['app', 'devid', 'k8s_pod_id'], 'win': ['seq'], 'ct': []}
		f, w = fgt_compact(), win_compact()
		f.update(k8s_pod_id='abc-1', devid='FG1', declared='d1')
		w.update(seq='w1')
		for replay, evs in (('`tenx-replay`', [f, w]), (unit_call('fgt'), [f])):
			out = run(keep=('declared',), by_st=by_st, evs=[dict(e) for e in evs], replay=replay)
			# only attached; attached and in the text, held once; declared
			assert (out[0]['k8s_pod_id'], out[0]['app']) == ('abc-1', 'HTTP'), replay
			assert (out[0]['devid'], out[0]['declared']) == ('FG1', 'd1'), replay
			assert not any(k.startswith('tenx_ih') for e in out for k in e), replay
		out = run(keep=('declared',), by_st=by_st, evs=[f, w])
		assert out[1]['seq'] == 'w1' and 'k8s_pod_id' not in out[1]

	def test_every_field_held_aside_is_put_back(self):
		for keep in ((), ('declared', 'evtlog_a')):
			steps = b.extract_steps(as_read=True, indexed=keep, attached={'tenx_go1z': ['k8s_pod_id', 'app'], 'tenx_go2z': ['seq', 'app']})
			at = steps.index('extract')
			held = set(re.findall(r'tenx_ih_(\w+)=', ' '.join(steps[:at])))
			assert held == set(keep) | {'k8s_pod_id', 'app', 'seq'}
			assert set(re.findall(r"split\(mvjoin\('?tenx_ih_(\w+)", steps[at + 1])) == held

	def test_a_field_two_sourcetypes_carry_keeps_each_events_value(self):
		# the second sourcetype's step runs on every event of the chunk; the first one's copy is kept
		w, f = win_compact(), fgt_compact()
		w['seq'], f['seq'] = 'w1', 'f1'
		out = run(by_st={'fgt': ['app', 'seq'], 'win': ['seq'], 'ct': []}, evs=[f, w])
		assert (out[0]['seq'], out[1]['seq']) == ('f1', 'w1')

	def test_a_sourcetype_that_was_not_counted_keeps_what_any_keeps(self):
		# win has no entry: no compact event of it in the time range that was counted
		out = run(by_st={'fgt': ['app'], 'ct': []}, evs=[win_compact()])
		assert out[0]['app'] == 'win:unknown'

	def test_an_unknown_sourcetype_keeps_it(self):
		e = win_compact()
		e['tenx_sourcetype'] = 'new:st'
		out = run(by_st=self.BY_ST, evs=[e])
		assert out[0]['app'] == 'win:unknown' and out[0]['sourcetype'] == 'new:st'


CHILD = r'''
import json, os, sys, types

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

cmd = tenxreplay.TenxReplayCommand()
searches = []
ranges = []

def rest(path, data=None, method=None):
	if 'conf-fields' in path:
		return {'entry': [{'name': 'declared', 'content': {'INDEXED': 'true'}}, {'name': 'other', 'content': {}}]}
	if path.endswith('/configs/conf-macros/tenx-extract'):
		# a field an earlier run held, which no event of this sample carries
		return {'entry': [{'content': {'definition': tenxreplay.builder.tx_extract(['before', 'srcip'])}}]}
	s = data['search']
	searches.append(s)
	ranges.append((data.get('earliest_time'), data.get('latest_time')))
	if 'dedup index host source sourcetype | fieldsummary' in s:
		# the most recent event of each sender: one sender writes the indexed field rare
		return {'results': [{'field': f} for f in ('host', 'rare', 'env')]}
	if 'fieldsummary' in s:
		return {'results': [{'field': f} for f in ('app', 'env', 'host', 'tenx_sourcetype', 'srcip', 'date_hour',
												   'eventtype', 'tag')]}
	if s.startswith('| tstats max(_time)'):
		return {'results': [{'index': 'ix', 'host': 'fw1', 'source': 'a.log', 'sourcetype': 'tenx_encoded', 't': '1590998439.250'},
							{'index': 'ix', 'host': 'fw`2', 'source': 'b.log', 'sourcetype': 'tenx_encoded', 't': '1590998400'},
							{'index': 'ix', 'host': 'fw"3', 'source': 'c.log', 'sourcetype': 'tenx_encoded', 't': '1590998401'}]}
	if s.endswith('by tenx_sourcetype'):
		return {'results': [{'tenx_sourcetype': 'fgt', 'f0': '0', 'f1': '1', 'f2': '1', 'f3': '1', 'f4': '1'},
							{'tenx_sourcetype': 'win', 'f0': '0', 'f1': '0', 'f2': '1', 'f3': '0', 'f4': '0'}]}
	return {'results': [{'f0': '3', 'f1': '1', 'f2': '2', 'f3': '1', 'f4': '1'}]}

cmd._rest = rest
cmd._metadata = types.SimpleNamespace(searchinfo=types.SimpleNamespace(
	username='splunk-system-user', splunkd_uri='https://127.0.0.1:8089', session_key='key'))
got = cmd._indexed_fields('-7d', 'now')
print(json.dumps({'got': got, 'searches': searches, 'ranges': ranges}))
'''


def test_the_command_counts_indexed_fields_per_original_sourcetype():
	with tempfile.TemporaryDirectory() as home:
		proc = subprocess.run([sys.executable, '-c', CHILD, ROOT, home], capture_output=True, text=True, timeout=60)
	assert proc.returncode == 0, proc.stderr
	out = json.loads(proc.stdout.strip().splitlines()[-1])
	every, declared, by_st = out['got']
	# app, before, env, rare and srcip are indexed somewhere (the prefilter's list); declared is fields.conf
	# INDEXED = true; Splunk's eventtype and tag are never counted
	assert every == ['app', 'before', 'declared', 'env', 'rare', 'srcip'] and declared == ['declared']
	# per sourcetype, over the events the replay works on
	assert by_st == {'fgt': ['before', 'env', 'rare', 'srcip'], 'win': ['env']}
	# one event of each template and sender among the most recent
	assert out['searches'][0] == ('search index=* `tenx-events` | head 100000 | eval tenx_th=if(match(_raw, "^~[^,(]"), '
		'replace(_raw, "^~([^,(]+)[\\s\\S]*$", "\\1"), "-") | dedup tenx_th index host source sourcetype '
		'| fieldsummary | fields field')
	assert out['searches'][1] == '| tstats max(_time) as t where index=* `tenx-events` by index host source sourcetype'
	# the most recent event of each sender, one second of it, oldest first; a value with a backtick is left out
	# (a macro), a double quote is escaped
	assert out['searches'][2] == ('search index=* `tenx-events` ((index="ix" host="fw\\"3" source="c.log" sourcetype="tenx_encoded" '
		'earliest=1590998401 latest=1590998402) OR (index="ix" host="fw1" source="a.log" sourcetype="tenx_encoded" '
		'earliest=1590998439 latest=1590998440)) | dedup index host source sourcetype | fieldsummary | fields field')
	# the job reads the seconds of those senders alone
	assert out['ranges'][2] == ['1590998401', '1590998440']
	funcs = 'dc("app") as f0, dc("before") as f1, dc("env") as f2, dc("rare") as f3, dc("srcip") as f4'
	assert out['searches'][3] == '| tstats %s where index=* `tenx-events`' % funcs
	assert out['searches'][4] == '| tstats %s where index=* `tenx-events` by tenx_sourcetype' % funcs



# The hourly rebuild reads by index time, the last 7 days. A covered sourcetype is kept after that, so its
# indexed fields are counted over every compact event: counted over the 7 days alone, a sourcetype whose
# compact events are older loses them, and `extract` gives each of those fields a second value.
INDEX_RANGE = CHILD.replace("got = cmd._indexed_fields('-7d', 'now')",
	"cmd.index_range = ('-7d', None)\nseen = []\ninner = cmd._rest\n"
	"cmd._rest = lambda path, data=None, method=None: (seen.append((data or {}).get('earliest_time')), inner(path, data, method))[1]\n"
	"got = cmd._indexed_fields('0', None)\nsearches = [(s, e) for s, e in zip(searches, [e for e in seen if e is not None])]")


def test_indexed_fields_are_counted_over_every_compact_event():
	with tempfile.TemporaryDirectory() as home:
		proc = subprocess.run([sys.executable, '-c', INDEX_RANGE, ROOT, home], capture_output=True, text=True, timeout=60)
	assert proc.returncode == 0, proc.stderr
	out = json.loads(proc.stdout.strip().splitlines()[-1])
	counts = [(s, e) for s, e in out['searches'] if s.startswith('| tstats dc(')]
	assert len(counts) == 2 and all(e == '0' and '_index_earliest' not in s for s, e in counts), counts
	# the sample of recent events stays in the range
	assert any('_index_earliest=-7d' in s for s, _ in out['searches'] if 'fieldsummary' in s)

# The names of every original sourcetype in every index, whichever sends most: the newest compact events are all
# of one source, the others' templates are older, and some of their names are only in the index's lexicon.
EVERY_SOURCE = CHILD.split('cmd = tenxreplay.TenxReplayCommand()')[0] + r'''
import urllib.error

EVERY_OTHER = ('NOT ((index=sy tenx_sourcetype::XmlWinEventLog) OR (index=wx tenx_sourcetype::XmlWinEventLog) '
			   'OR (index=au tenx_sourcetype::linux:audit))')
SAMPLED = {'index=sy tenx_sourcetype::XmlWinEventLog': ['Image'], 'index=wx tenx_sourcetype::XmlWinEventLog': ['TargetLogonId'],
		   'index=au tenx_sourcetype::linux:audit': ['exit'], EVERY_OTHER: ['k8s_ns']}
CARRIED = {'XmlWinEventLog': {'SidHistory', 'NewSd', 'TargetLogonId', 'Image'}, 'linux:audit': {'exit'}, '': {'k8s_ns'}}

def answer(walklex):
	searches = []
	def rest(path, data=None, method=None):
		if 'conf-fields' in path:
			return {'entry': []}
		if path.endswith('/configs/conf-macros/tenx-extract'):
			return {'entry': [{'content': {'definition': 'extract'}}]}
		s = data['search']
		searches.append(s)
		if s.startswith('| walklex'):
			if not walklex:
				raise urllib.error.HTTPError(path, 400, 'Unknown search command', {}, None)
			if walklex == 'unnamed':
				return {'results': [{'field': 'tenx_no_name', 'count': '3'}]}
			# each name with a space before it, as Splunk 10.4.3 writes them
			return {'results': [{'field': ' ' + t} for t in ('SidHistory', 'NewSd', 'host', 'raw_only')]}
		if 'dedup tenx_th' in s:
			part = s.split('index=* `tenx-events` ', 1)[1].split(' | head', 1)[0]
			return {'results': [{'field': f} for f in SAMPLED[part]]}
		if 'fieldsummary' in s or s.startswith('| tstats max(_time)'):
			return {'results': []}
		names = dict(re.findall(r'dc\("([^"]+)"\) as (f\d+)', s))
		inverse = dict((f, n) for n, f in names.items())
		def row(sts):
			return dict((f, '1' if any(inverse[f] in CARRIED[st] for st in sts) else '0') for f in inverse)
		if s.endswith('by tenx_sourcetype'):
			return {'results': [dict(row([st]), tenx_sourcetype=st) for st in CARRIED if st]}
		return {'results': [row(list(CARRIED))]}
	return rest, searches

import re
out = {}
for walklex in (True, False, 'unnamed'):
	cmd = tenxreplay.TenxReplayCommand()
	cmd._rest, searches = answer(walklex)
	warnings = []
	cmd.logger.warning = lambda *a: warnings.append(a[0] % a[1:] if len(a) > 1 else a[0])
	cmd._metadata = types.SimpleNamespace(searchinfo=types.SimpleNamespace(
		username='splunk-system-user', splunkd_uri='https://127.0.0.1:8089', session_key='key'))
	got = cmd._indexed_fields('0', None, (), groups=[('XmlWinEventLog', 'wx'), ('XmlWinEventLog', 'sy'),
													 ('linux:audit', 'au'), ('odd name', 'wx')],
							  indexes={'wx': 10, 'sy': 20, 'au': 5, 'bad index': 1})
	out[str(walklex)] = {'got': got, 'searches': searches, 'warnings': warnings}
print(json.dumps(out))
'''


def every_source():
	with tempfile.TemporaryDirectory() as home:
		proc = subprocess.run([sys.executable, '-c', EVERY_SOURCE, ROOT, home], capture_output=True, text=True,
							  timeout=60)
	assert proc.returncode == 0, proc.stderr[-3000:]
	return json.loads(proc.stdout.strip().splitlines()[-1])


class TestTheNamesOfEveryOriginalSourcetype:
	def test_each_sourcetype_is_sampled_and_the_lexicon_read(self):
		out = every_source()['True']
		every, _, by_st = out['got']
		# SidHistory and NewSd are only in the lexicon; raw_only is there and no compact event carries it
		assert every == ['Image', 'NewSd', 'SidHistory', 'TargetLogonId', 'exit', 'k8s_ns']
		assert by_st == {'XmlWinEventLog': ['Image', 'NewSd', 'SidHistory', 'TargetLogonId'], 'linux:audit': ['exit']}
		assert out['searches'][0] == ('| walklex type=field index=au index=sy index=wx | fillnull value=tenx_no_name field '
									  '| stats count by field | fields field')
		assert out['warnings'] == []
		# one sample per original sourcetype and index, and one for every other compact event
		sample = ('search index=* `tenx-events` %s | head 100000 | eval tenx_th=if(match(_raw, "^~[^,(]"), '
				  'replace(_raw, "^~([^,(]+)[\\s\\S]*$", "\\1"), "-") | dedup tenx_th index host source sourcetype '
				  '| fieldsummary | fields field')
		assert out['searches'][1:5] == [sample % p for p in (
			'index=sy tenx_sourcetype::XmlWinEventLog', 'index=wx tenx_sourcetype::XmlWinEventLog',
			'index=au tenx_sourcetype::linux:audit', 'NOT ((index=sy tenx_sourcetype::XmlWinEventLog) OR '
			'(index=wx tenx_sourcetype::XmlWinEventLog) OR (index=au tenx_sourcetype::linux:audit))')]

	def test_rows_without_a_name_are_reported(self):
		out = every_source()['unnamed']
		assert out['got'][0] == ['Image', 'TargetLogonId', 'exit', 'k8s_ns']
		assert [w for w in out['warnings'] if 'walklex returned rows without a field name' in w]

	def test_without_walklex_the_samples_still_count(self):
		every, _, by_st = every_source()['False']['got']
		assert every == ['Image', 'TargetLogonId', 'exit', 'k8s_ns']
		assert by_st == {'XmlWinEventLog': ['Image', 'TargetLogonId'], 'linux:audit': ['exit']}


FROM_THE_REBUILD = r'''
fake = FakeSplunk([('XmlWinEventLog', 'XmlWinEventLog:Security', 'dc1', 5, 'wx', True),
				   ('linux:audit', '/var/log/audit/audit.log', 'h1', 3, 'au', True)])
run(fake)
print(json.dumps([s for s, _ in fake.searches if s.startswith('| walklex') or 'dedup tenx_th' in s]))
'''


def test_the_rebuild_reads_the_names_of_each_sourcetype_and_index():
	from test_replay_coverage_record import child_run
	searches = child_run(FROM_THE_REBUILD)
	assert searches[0] == ('| walklex type=field index=au index=wx | fillnull value=tenx_no_name field | stats count by field '
						   '| fields field')
	assert [s.split(' | head')[0] for s in searches[1:]] == [
		'search index=* `tenx-events` index=wx tenx_sourcetype::XmlWinEventLog',
		'search index=* `tenx-events` index=au tenx_sourcetype::linux:audit',
		'search index=* `tenx-events` NOT ((index=wx tenx_sourcetype::XmlWinEventLog) OR (index=au tenx_sourcetype::linux:audit))']


# Each rebuild samples only what it has not sampled: a new pair, and the templates stored since the last sample.
REBUILDS = r'''
import time
fake = FakeSplunk([('XmlWinEventLog', 'XmlWinEventLog:Security', 'dc1', 5, 'wx', True),
				   ('linux:audit', '/var/log/audit/audit.log', 'h1', 3, 'au', True)])
out = []
def rebuild():
	run(fake)
	out.append({'samples': [s.split(' | head')[0][len('search index=* `tenx-events` '):] for s, _ in fake.searches if 'dedup tenx_th' in s],
				'searches': len(fake.searches), 'recorded': [w for w in fake.writes if w[1] == 'tenx:sampled']})
rebuild()
rebuild()
fake.stored = [{'pattern_hash': 'h new', 'stored_hour': str(int(time.time()) // 3600)}]
rebuild()
fake.stored = []
fake.rows.append(('XmlWinEventLog', 'XmlWinEventLog:Microsoft-Windows-Sysmon/Operational', 'dc1', 9, 'sy', True))
rebuild()
fake.conf['tenx:sampled']['began'] = str(int(time.time()) - 8 * 86400)
rebuild()
print(json.dumps(out))
'''


def test_a_rebuild_samples_only_what_is_new():
	from test_replay_coverage_record import child_run
	first, quiet, template, pair, week = child_run(REBUILDS)
	every = ['index=wx tenx_sourcetype::XmlWinEventLog', 'index=au tenx_sourcetype::linux:audit',
			 'NOT ((index=wx tenx_sourcetype::XmlWinEventLog) OR (index=au tenx_sourcetype::linux:audit))']
	assert sorted(first['samples']) == sorted(every) and first['recorded']
	# nothing new: no sample, nothing recorded
	assert quiet['samples'] == [] and quiet['recorded'] == []
	# one new template: one read of its events
	assert template['samples'] == ['("~h new")'] and template['recorded']
	# a new pair: its sample alone
	assert pair['samples'] == ['index=sy tenx_sourcetype::XmlWinEventLog']
	# a sample older than the rebuild's window is taken again
	assert len(week['samples']) == 4


# The rebuild through its own requests: every URL it builds is answered as splunkd answers it, refused when it
# names a query key twice (splunkd 10.4.3: "Must provide one value for output mode (got 2).").
THROUGH_REQUESTS = r'''
import io, time, urllib.error, urllib.request

repeated = []

class Response(io.BytesIO):
	def __enter__(self):
		return self

	def __exit__(self, *a):
		return False

def urlopen(request, context=None, timeout=None):
	url = urllib.parse.urlsplit(request.full_url)
	keys = [k for k, _ in urllib.parse.parse_qsl(url.query, keep_blank_values=True)]
	if len(keys) != len(set(keys)):
		repeated.append(url.path)
		raise urllib.error.HTTPError(request.full_url, 400, 'Must provide one value for output mode (got 2).', {}, None)
	data = dict(urllib.parse.parse_qsl(request.data.decode())) if request.data else None
	method = 'DELETE' if request.get_method() == 'DELETE' else None
	return Response(json.dumps(fake.rest(url.path + ('?' + url.query if url.query else ''), data, method)).encode())

urllib.request.urlopen = urlopen

def rebuild():
	cmd = tenxreplay.TenxReplayCommand()
	cmd._metadata = types.SimpleNamespace(searchinfo=types.SimpleNamespace(
		username='splunk-system-user', splunkd_uri='https://127.0.0.1:8089', session_key='key',
		earliest_time='-7d', latest_time='now'))
	cmd._apply, cmd._only_new, cmd._lookback = True, False, '-7d'
	warnings = []
	cmd.logger.warning = lambda *a: warnings.append(a[0] % a[1:] if len(a) > 1 else a[0])
	fake.searches, fake.writes = [], []
	list(cmd.generate())
	return {'samples': len([s for s, _ in fake.searches if 'dedup tenx_th' in s]), 'warnings': warnings}

fake = FakeSplunk([('XmlWinEventLog', 'XmlWinEventLog:Security', 'dc1', 5, 'wx', True),
				   ('linux:audit', '/var/log/audit/audit.log', 'h1', 3, 'au', True)])
out = {'first': rebuild(), 'quiet': rebuild()}
fake.stored = [{'pattern_hash': 'h new', 'stored_hour': str(int(time.time()) // 3600)}]
out['template'] = rebuild()
out['repeated'] = sorted(set(repeated))
print(json.dumps(out))
'''


class TestTheRebuildsOwnRequests:
	ran = {}

	def out(self):
		from test_replay_coverage_record import child_run
		if not self.ran:
			self.ran.update(child_run(THROUGH_REQUESTS))
		return self.ran

	def test_no_request_names_a_query_key_twice(self):
		assert self.out()['repeated'] == []

	def test_a_run_with_nothing_new_reads_the_store_and_samples_nothing(self):
		out = self.out()
		assert out['first']['samples'] == 3
		assert out['quiet'] == {'samples': 0, 'warnings': []}
		assert out['template']['samples'] == 1
