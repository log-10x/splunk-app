"""
tenxjobfield: the subsearches of the tx macros read what tenxprefilter stored on the running job through
this command, so no expansion of `tx`, `txf` or `txf(<sourcetype>)` holds `map` or `rest`.
"""
import configparser
import http.server
import json
import os
import re
import subprocess
import sys
import threading

import pytest

import tenx_chunked
import tenx_job_field as jf

APP = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'tenx-for-splunk'))
MARKS = '0:Se%5Cw%2APrivilege,1:%5Cbroot%5Cb'
WORDS = 'tenx_w=0 NOT tenx_w=1'
PLAN = 'tenx_ndm0a1b2c3d tenx_nd0a1b2c3d_1_'
STORED = {'tenx_wild_marks': MARKS, 'tenx_wild_search': WORDS, 'tenx_replay_plan': PLAN}


def macros():
	conf = configparser.RawConfigParser(strict=False, interpolation=None)
	conf.optionxform = str
	conf.read(os.path.join(APP, 'default', 'macros.conf'))
	return conf


def expand(text, conf, depth=0):
	"""The text with every macro call replaced by its definition, as Splunk expands it (an eval macro's text kept as written)."""
	assert depth < 10, text

	def one(m):
		name, args = m.group(1), m.group(2)
		key = name + ('(%d)' % len(args.split(',')) if args else '')
		return expand(conf.get(key, 'definition'), conf, depth + 1) if conf.has_section(key) else m.group(0)
	return re.sub(r'`([A-Za-z0-9_-]+)(?:\(([^`]*)\))?`', one, text)


class TestTheParentJob:
	def test_named_in_the_subsearch_name(self):
		assert jf.parent_sid('subsearch_1794937815.59_1794937816.1') == '1794937815.59'
		assert jf.parent_sid('subsearch_scheduler__admin__search__RMD5ab_at_1794937800_12_1794937816.3') == (
			'scheduler__admin__search__RMD5ab_at_1794937800_12')

	def test_none_outside_a_subsearch_or_in_a_nested_job(self):
		for sid in ('1794937815.59', '', None, 'subsearch_nested_1794937815.59_1794937816.1', 'subsearch_x'):
			assert jf.parent_sid(sid) is None, sid


class TestTheRow:
	def test_marks_stored(self):
		assert jf.row('marks', STORED) == {'search': 'value="%s"' % MARKS}
		assert jf.row('words', STORED) == {'search': WORDS}
		assert jf.row('plan', STORED) == {'search': 'value="%s" %s' % (MARKS, PLAN)}

	def test_nothing_stored(self):
		assert jf.row('marks', {}) == {'search': 'value="-"'}
		assert jf.row('words', {}) == {'search': '*'}
		assert jf.row('plan', {}) == {'search': 'value="-" tenx_ndnoplan'}

	def test_a_plan_that_is_not_field_names_runs_the_whole_replay(self):
		assert jf.row('plan', {'tenx_replay_plan': 'tenx_ndm1 | delete'}) == {'search': 'value="-" tenx_ndnoplan'}

	def test_custom_fields_nested_or_flat(self):
		assert jf.custom_fields({'custom': {'tenx_wild_marks': MARKS}, 'sid': 'x'}) == {'tenx_wild_marks': MARKS}
		assert jf.custom_fields({'custom.tenx_wild_search': WORDS}) == {'tenx_wild_search': WORDS}
		assert jf.custom_fields({'sid': 'x'}) == {}


class TestTheCommand:
	def run(self, monkeypatch, sid, args, job=None, fails=False):
		read = []

		def read_job(uri, key, parent):
			read.append(parent)
			if fails:
				raise RuntimeError('HTTP 404')
			return job or {}
		monkeypatch.setattr(jf, 'read_job', read_job)
		command = jf.TenxJobFieldCommand()
		command._metadata.searchinfo = tenx_chunked.searchinfo(
			{'sid': sid, 'args': args, 'splunkd_uri': 'https://127.0.0.1:8089', 'session_key': 'k'})
		return list(command.generate()), read

	def test_marks_stored(self, monkeypatch):
		rows, read = self.run(monkeypatch, 'subsearch_17.5_18.1', ['plan'], {'custom': STORED})
		assert rows == [{'search': 'value="%s" %s' % (MARKS, PLAN)}] and read == ['17.5']

	def test_nothing_stored(self, monkeypatch):
		rows, read = self.run(monkeypatch, 'subsearch_17.5_18.1', ['words'], {'sid': '17.5'})
		assert rows == [{'search': '*'}] and read == ['17.5']

	def test_no_parent_reads_no_job(self, monkeypatch):
		rows, read = self.run(monkeypatch, '17.5', ['marks'])
		assert rows == [{'search': 'value="-"'}] and read == []

	def test_nested_reads_no_job(self, monkeypatch):
		rows, read = self.run(monkeypatch, 'subsearch_nested_17.5_18.1', ['plan'])
		assert rows == [{'search': 'value="-" tenx_ndnoplan'}] and read == []

	def test_a_job_that_cannot_be_read(self, monkeypatch):
		rows, read = self.run(monkeypatch, 'subsearch_17.5_18.1', ['marks'], fails=True)
		assert rows == [{'search': 'value="-"'}] and read == ['17.5']

	def test_one_known_argument(self, monkeypatch):
		for args in ([], ['other'], ['marks', 'words']):
			with pytest.raises(tenx_chunked.Exit):
				self.run(monkeypatch, 'subsearch_17.5_18.1', args)


class TestOverTheProtocol:
	"""The script as Splunk starts it, reading a job from a local endpoint."""

	def serve(self, content):
		seen = []

		class Handler(http.server.BaseHTTPRequestHandler):
			def do_GET(self):
				seen.append((self.path, self.headers.get('Authorization')))
				body = json.dumps({'entry': [{'content': content}]}).encode()
				self.send_response(200)
				self.send_header('Content-Length', str(len(body)))
				self.end_headers()
				self.wfile.write(body)

			def log_message(self, *a):
				pass
		server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
		threading.Thread(target=server.serve_forever, daemon=True).start()
		return server, seen

	def chunk(self, meta):
		data = json.dumps(meta).encode()
		return b'chunked 1.0,%d,0\n' % len(data) + data

	def test_one_row(self):
		server, seen = self.serve({'custom': {'tenx_wild_marks': MARKS}})
		try:
			info = {'sid': 'subsearch_17.5_18.1', 'args': ['marks'], 'command': 'tenxjobfield',
					'splunkd_uri': 'http://127.0.0.1:%d' % server.server_port, 'session_key': 'k'}
			stdin = self.chunk({'action': 'getinfo', 'searchinfo': info}) + self.chunk({'action': 'execute', 'finished': True})
			out = subprocess.run([sys.executable, os.path.join(APP, 'bin', 'tenx_job_field.py')], input=stdin,
								 capture_output=True, timeout=60)
		finally:
			server.shutdown()
		assert out.returncode == 0, out.stderr
		assert seen == [('/services/search/jobs/17.5?output_mode=json', 'Splunk k')]
		assert out.stdout.endswith(b'search,__mv_search\r\n"value=""%s""",\r\n' % MARKS.encode())


class TestTheMacros:
	def test_no_tx_expansion_holds_map_or_rest(self):
		conf = macros()
		for call in ('`tx`', '`txf`', '`txf(XmlWinEventLog)`'):
			text = expand(call, conf)
			assert 'tenxjobfield' in text, call
			for command in ('map', 'rest'):
				assert not re.search(r'\|\s*%s\b' % command, text), (call, command)

	def test_the_command_is_declared_and_kept_out_of_the_assistant(self):
		commands = configparser.RawConfigParser(strict=False, interpolation=None)
		commands.read(os.path.join(APP, 'default', 'commands.conf'))
		assert commands.get('tenxjobfield', 'filename') == 'tenx_job_field.py'
		assert commands.get('tenxjobfield', 'chunked') == 'true'
		bnf = configparser.RawConfigParser(strict=False, interpolation=None)
		bnf.read(os.path.join(APP, 'default', 'searchbnf.conf'))
		assert bnf.get('tenxjobfield-command', 'usage') == 'private'
