"""
`| tx <search>` takes its search as its arguments, written the way the search is written on
the original data, and hands it to the same rewrite as `| tenxsearch searchstring="..."`.

These tests load the real vendored splunklib, so they run in a child interpreter: the rest of
the suite replaces splunklib with an offline stub (see conftest.py).
"""

import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))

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

import tx
import tenx_util

def command(raw_args):
	cmd = tx.TxCommand()
	cmd._metadata = types.SimpleNamespace(searchinfo=types.SimpleNamespace(
		raw_args=raw_args, args=[a.strip('"') for a in raw_args],
		splunkd_uri='https://127.0.0.1:8089', session_key='key'))
	return cmd

out = {}

out['parsed'] = [tx.TxCommand()._protocol_v2_option_parser(a)
	for a in ['index=app_logs', 'searchstring=x', 'error']]

out['search'] = command(['index=app_logs', 'sourcetype="tenx_encoded"', '"connection refused"',
	'NOT', 'bootstrap', '(error', 'OR', 'warn)']).search_text()

def no_config(*args, **kwargs):
	raise AssertionError('the configuration was read for an empty search')

tenx_util.get_tenx_config = no_config

for name, raw_args in (('empty', []), ('blank', ['  '])):
	cmd = command(raw_args)
	errors = []
	cmd.write_error = lambda message, *args: errors.append(message)
	rows = list(cmd.generate())
	out[name] = {'rows': len(rows), 'errors': errors}

# A search whose first event lacks a field of a later one, written by the vendored SDK's record writer.
import csv, io
from splunklib.searchcommands.internals import RecordWriterV2
import tenx_search_builder, tenx_search_manager

EVENTS = [{'_raw': 'a', 'source': 'A'}, {'_raw': 'b', 'source': 'B', 'zz': ['1', '2']},
		  {'_raw': 'c', 'source': 'C', 'kubernetes.pod_name': 'pod-1'}]

class Manager:
	def __init__(self, **kw): pass
	def get_search_job_details(self, sid): return {'eventCount': len(EVENTS)}
	def create_search_job(self, data): return 'nested'
	def poll_for_job_end(self, *a, **kw): return tenx_search_manager.JobState.SUCCESS
	def get_search_results(self, sid, params, transformed=False):
		return {'results': [dict(e) for e in EVENTS[params['offset']:params['offset'] + params['count']]]}

tenx_util.get_tenx_config = lambda **kw: {}
tenx_util.ServerConnection = lambda **kw: None
tenx_search_manager.TenxSearchManager = Manager
tenx_search_builder.TenxSearchBuilder = lambda **kw: types.SimpleNamespace(build=lambda s: types.SimpleNamespace(
	resolved=s, state=tenx_search_builder.ResolvedState.SUCCESS, engaged=True))
tenx_search_builder.compact_probe = lambda *a: (None, None)

import tenxsearch

def written(command_class, events):
	"""The CSV the command writes for a search with these events."""
	global EVENTS
	EVENTS = events
	cmd = command_class()
	cmd.search_text = lambda: 'index=x'
	cmd._metadata = types.SimpleNamespace(searchinfo=types.SimpleNamespace(
		splunkd_uri='https://127.0.0.1:8089', session_key='key', username='u', app='a', sid='outer'))
	stream = io.BytesIO()
	cmd._record_writer = RecordWriterV2(stream)
	cmd._execute_chunk_v2(cmd.generate(), None)
	cmd._record_writer.write_chunk(finished=True)
	head, _, rest = stream.getvalue().partition(b'\n')
	return rest[int(head.split(b',')[1]):].decode()

def rows(body):
	return list(csv.DictReader(io.StringIO(body, newline='')))

out['mixed'] = rows(written(tx.TxCommand, EVENTS))
padded = [{'_raw': v, 'n': '1', 'none': None, 'mv': [v, 'two']} for v in json.loads(sys.argv[3])]
out['padded'] = []
for command_class in (tx.TxCommand, tenxsearch.TenxSearchCommand):
	body = written(command_class, padded)
	out['padded'].append({'body': body, 'rows': rows(body)})

print(json.dumps(out))
'''


# Texts with white space at an end, and one without
PADDED = ['  indented line', 'line  ', '\tline', 'line\t', '   ', ' \t ', '  say "a, b"', '  one\n  two', 'plain']


def run_child():
	with tempfile.TemporaryDirectory() as home:
		result = subprocess.run([sys.executable, '-c', CHILD, ROOT, home, json.dumps(PADDED)],
			capture_output=True, text=True, timeout=120)

	assert result.returncode == 0, result.stderr
	return json.loads(result.stdout.strip().splitlines()[-1])


RESULT = None


def child():
	global RESULT

	if RESULT is None:
		RESULT = run_child()

	return RESULT


class TestTxCommand:

	def test_name_value_arguments_are_part_of_the_search(self):
		assert child()['parsed'] == [['index=app_logs'], ['searchstring=x'], ['error']]

	def test_the_search_keeps_its_quotes_and_operators(self):
		assert child()['search'] == \
			'index=app_logs sourcetype="tenx_encoded" "connection refused" NOT bootstrap (error OR warn)'

	def test_no_search_is_refused_before_any_lookup(self):
		for name in ('empty', 'blank'):
			assert child()[name]['rows'] == 0
			assert len(child()[name]['errors']) == 1
			assert 'no search was given' in child()[name]['errors'][0]


	def test_a_field_the_first_event_lacks_is_returned(self):
		a, b, c = child()['mixed']
		assert (c['source'], c['kubernetes.pod_name']) == ('C', 'pod-1')
		assert b['__mv_zz'] == '$1$;$2$'
		assert a['kubernetes.pod_name'] == a['zz'] == b['kubernetes.pod_name'] == ''


	def test_white_space_at_the_ends_of_a_value_is_written_in_quotes(self):
		# Splunk drops the white space around a cell without quotes; Python's csv reader keeps it, so the text is read too
		for command in child()['padded']:
			assert [r['_raw'] for r in command['rows']] == PADDED
			for value in PADDED[:-1]:
				assert '\r\n"%s",' % value.replace('"', '""') in command['body'], value
			assert '\r\nplain,,1,' in command['body']
			assert [r['__mv_mv'] for r in command['rows']] == ['$%s$;$two$' % v for v in PADDED]
			# no value stays an empty cell without quotes
			assert ',"",' not in command['body'] and all(r['none'] == '' for r in command['rows'])


class TestTxRegistration:

	def conf(self, name):
		import configparser

		parser = configparser.RawConfigParser(strict=False)
		parser.read(os.path.join(ROOT, 'tenx-for-splunk', 'default', name))
		return parser

	def test_tx_runs_like_tenxsearch(self):
		commands = self.conf('commands.conf')

		assert commands.get('tx', 'filename') == 'tx.py'

		for key in ('chunked', 'python.version', 'python.required'):
			assert commands.get('tx', key) == commands.get('tenxsearch', key)

	def test_tx_has_search_help(self):
		assert self.conf('searchbnf.conf').get('tx-command', 'syntax').startswith('tx ')
