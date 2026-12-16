"""
The DML resolution search, which is how a term in the original text becomes a set of
template hashes.

It reads the KV store of templates, the store tenx-inflate expands from. It read the searchable
copies in the template index before, and two things went wrong there. While the search named no
index, Splunk searched only the user's default indexes (`main`), so with the templates kept
anywhere else every term resolved to zero hashes and the search returned nothing, with no error.
And a template whose copy the Consume KV alert action had not written yet expanded its events but
was in no copy, so a word in its text selected none of them (test_rewrite_dictionary_from_kv.py).
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'tenx-for-splunk', 'bin'))

from tenx_search_manager import TenxSearchManager


class RecordingConnection:
	"""Captures the job Splunk would have been asked to create."""

	def __init__(self):
		self.posted = []
		self.user = 'admin'

	def post(self, url, data=None, **kwargs):
		self.posted.append((url, data))
		return {'sid': 'fake-sid'}


CONFIG = {
	'dest_dml_index': 'tenx_dml',
	'dml_source_type': 'tenx_dml_pure',
	'collection_name': 'tenx_dml',
	'timestamp_placeholder': '__TENX_TS__',
	'variable_separator': '$',
}


@pytest.fixture
def manager():
	return TenxSearchManager(RecordingConnection(), dict(CONFIG))


def test_resolution_search_reads_the_kv_store(manager, monkeypatch):
	captured = {}
	monkeypatch.setattr(manager, 'create_search_job', lambda data: captured.update(data))

	manager.create_dml_search('"ProducerStateManager"')

	assert captured['search'] == (
		'| inputlookup tenx-dml-lookup | fields _key, pattern_hash, pattern_search, pattern, template_encoding, label_parts'
		' | eval tenx_t=lower(if(template_encoding=="labelled", mvjoin(mvmap(label_parts, replace(label_parts, "^-?\\d*:", "")), " "),'
		' coalesce(pattern_search, replace(pattern, "[\\x{24}]", ""))))'
		' | where match(tenx_t, "(^|[^\\p{L}\\p{N}])producerstatemanager([^\\p{L}\\p{N}]|$)")'
		' | eval dml_hash=if(template_encoding=="labelled", "(", "") . coalesce(pattern_hash, _key) | stats count by dml_hash')
	assert captured['rf'] == 'dml_hash'


def test_a_labelled_template_holding_the_piece_comes_back_as_its_id(manager, monkeypatch):
	from support.spl_model import Model, split_top
	captured = {}
	monkeypatch.setattr(manager, 'create_search_job', lambda data: captured.update(data))
	manager.create_dml_search('"heartbeat"')
	steps = split_top(captured['search'], '|')
	rows = [{'pattern_hash': 'Ab12Cd34Ef', 'template_encoding': 'labelled', 'label_parts': [':service ', '0: heartbeat ok']},
			{'pattern_hash': 'Zz98Zz98Zz', 'template_encoding': 'labelled', 'label_parts': [':heart', '0:beat']},
			{'pattern_hash': ' -h1', 'pattern_search': 'a heartbeat'}]
	Model().run(' | '.join(s for s in steps if s.startswith('eval')), rows)
	assert [r['dml_hash'] for r in rows] == ['(Ab12Cd34Ef', '(Zz98Zz98Zz', ' -h1']
	assert [r['tenx_t'] for r in rows] == ['service   heartbeat ok', 'heart beat', 'a heartbeat']


def test_resolution_search_reads_no_index(manager, monkeypatch):
	# The template search reads the KV store and names no index, whatever index a setting names.
	manager.tenx_config['dest_dml_index'] = 'somewhere_else'
	captured = {}
	monkeypatch.setattr(manager, 'create_search_job', lambda data: captured.update(data))

	manager.create_dml_search('"error"')

	assert 'index=' not in captured['search'] and 'tenx_dml_pure' not in captured['search']
	assert 'somewhere_else' not in captured['search']


def test_resolution_search_covers_all_time(manager, monkeypatch):
	# A template is stored once, when it is first seen, which can be long before the window
	# the user is searching. Resolution has to look at all of it or it loses old templates.
	captured = {}
	monkeypatch.setattr(manager, 'create_search_job', lambda data: captured.update(data))

	manager.create_dml_search('"error"')

	assert captured['earliest_time'] == '0'
	assert captured['latest_time'] == 'now'


def test_a_lookup_that_reports_cut_rows_or_an_error_is_truncated():
	class Cut(ResultsConnection):
		def __init__(self, messages):
			ResultsConnection.__init__(self, [{'dml_hash': 'h_a'}], result_count=1)
			self.messages = messages

		def get(self, url, params=None, **kwargs):
			if url.endswith('/results'):
				return {'results': self.rows}
			return {'entry': [{'content': {'resultCount': 1, 'messages': self.messages}}]}

	for messages, cut in (([], False), ([{'type': 'INFO', 'text': 'ok'}], False),
						  ([{'type': 'WARN', 'text': 'output will be truncated at 50000 results'}], True),
						  ([{'type': 'WARN', 'text': 'Search exceeded the memory limit'}], True),
						  ([{'type': 'ERROR', 'text': 'KV Store is not available'}], True)):
		hashes, truncated = TenxSearchManager(Cut(messages), dict(CONFIG)).get_dml_results('sid')
		assert hashes == ['h_a'] and truncated is cut, messages


class ResultsConnection(RecordingConnection):
	"""Answers the results endpoint with a fixed set of rows and the job with a resultCount."""
	def __init__(self, rows, result_count):
		RecordingConnection.__init__(self)
		self.rows = rows
		self.result_count = result_count
		self.gets = []

	def get(self, url, params=None, **kwargs):
		self.gets.append((url, params))

		if url.endswith('/results'):
			return {'results': self.rows}

		return {'entry': [{'content': {'resultCount': self.result_count}}]}


def test_results_are_distinct_hashes_read_from_the_results_endpoint():
	# The probe collapses rows to distinct hashes with stats, so the results endpoint, not
	# the events endpoint, is where the answer is; and the cap counts those hashes.
	connection = ResultsConnection([{'dml_hash': 'h_b'}, {'dml_hash': 'h_a'}], result_count=2)
	manager = TenxSearchManager(connection, dict(CONFIG))

	hashes, truncated = manager.get_dml_results('sid-1')

	assert hashes == ['h_a', 'h_b']
	assert truncated is False
	assert connection.gets[0][0].endswith('/search/jobs/sid-1/results')
	assert connection.gets[0][1]['f'] == 'dml_hash'


def test_more_distinct_hashes_than_fetched_is_truncated():
	from tenx_search_manager import DML_FETCH_LIMIT
	connection = ResultsConnection([{'dml_hash': 'h_a'}], result_count=DML_FETCH_LIMIT + 1)
	manager = TenxSearchManager(connection, dict(CONFIG))

	hashes, truncated = manager.get_dml_results('sid-2')

	assert hashes == ['h_a']
	assert truncated is True


def test_jobs_are_created_in_the_callers_app():
	# A dashboard in another app may use that app's private macros, lookups or eventtypes,
	# which resolve only in a job created in that app's namespace.
	manager = TenxSearchManager(RecordingConnection(), dict(CONFIG), app='ops_app')
	assert manager.create_search_job_url() == '/servicesNS/admin/ops_app/search/jobs/'
	assert manager.parse_search_string_url() == '/servicesNS/admin/ops_app/search/parser'


def test_a_search_is_parsed_in_the_app_asked_for():
	# The parser expands the macros the app it is called in can see: a detection's source macro.
	manager = TenxSearchManager(RecordingConnection(), dict(CONFIG), app='tenx-for-splunk')
	assert manager.parse_search_string_url('DA-ESS-ContentUpdate') == '/servicesNS/admin/DA-ESS-ContentUpdate/search/parser'


def test_jobs_default_to_the_search_app():
	assert TenxSearchManager(RecordingConnection(), dict(CONFIG)).create_search_job_url() \
		== '/servicesNS/admin/search/search/jobs/'


class StateConnection(RecordingConnection):
	"""Answers job-state requests from a script."""

	def __init__(self, states):
		RecordingConnection.__init__(self)
		self.states = list(states)

	def get(self, url, params=None, output_mode="json"):
		state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
		return {'entry': [{'content': {'dispatchState': state}}]}


def test_polling_stops_when_the_outer_search_has_ended(monkeypatch):
	import tenx_search_manager
	manager = TenxSearchManager(StateConnection(['RUNNING']), dict(CONFIG))
	monkeypatch.setattr(tenx_search_manager.tenx_util, 'sleep_ms', lambda ms: None)
	checks = []

	def keep_going():
		checks.append(1)
		return len(checks) < 3

	state = manager.poll_for_job_end('nested', 60 * 1000, 1, keep_going=keep_going, check_every_ms=0)

	assert state == tenx_search_manager.JobState.ABORTED
	assert len(checks) == 3


def test_a_cancelled_outer_search_is_not_live():
	import urllib.error

	class Gone(RecordingConnection):
		def get(self, url, params=None, output_mode="json"):
			raise urllib.error.HTTPError(url, 404, 'Not Found', {}, None)

	class Flaky(RecordingConnection):
		def get(self, url, params=None, output_mode="json"):
			raise urllib.error.HTTPError(url, 503, 'Busy', {}, None)

	assert TenxSearchManager(Gone(), dict(CONFIG)).is_job_live('x') is False
	assert TenxSearchManager(Flaky(), dict(CONFIG)).is_job_live('x') is True
	assert TenxSearchManager(StateConnection(['FAILED']), dict(CONFIG)).is_job_live('x') is False
	assert TenxSearchManager(StateConnection(['RUNNING']), dict(CONFIG)).is_job_live('x') is True


def test_transformed_output_is_read_from_results():
	class UrlRecorder(RecordingConnection):
		def get(self, url, params=None, output_mode="json"):
			self.posted.append((url, params))
			return {'results': []}

	connection = UrlRecorder()
	manager = TenxSearchManager(connection, dict(CONFIG), app='ops_app')
	manager.get_search_results('s1', {'offset': 0})
	manager.get_search_results('s2', {'offset': 0}, transformed=True)
	assert connection.posted[0][0].endswith('/s1/events')
	assert connection.posted[1][0].endswith('/s2/results')


def test_an_incomplete_answer_says_why():
	import tenx_search_manager as sm

	class Job(ResultsConnection):
		def __init__(self, result_count, messages=()):
			ResultsConnection.__init__(self, [{'dml_hash': 'h_a'}], result_count)
			self.messages = list(messages)

		def get(self, url, params=None, **kwargs):
			if url.endswith('/results'):
				return {'results': self.rows}
			return {'entry': [{'content': {'resultCount': self.result_count, 'messages': self.messages}}]}

	for connection, cut in ((Job(1), None), (Job(sm.DML_FETCH_LIMIT + 1), sm.CUT_ROWS), (Job(None), None),
							(Job(1, [{'type': 'ERROR', 'text': 'KV Store is not available'}]), sm.CUT_LOOKUP)):
		manager = TenxSearchManager(connection, dict(CONFIG))
		manager.get_dml_results('sid')
		assert manager.last_cut == cut

	manager = TenxSearchManager(RecordingConnection(), dict(CONFIG))
	manager.poll_for_job_end = lambda sid, *a: sm.JobState.TIMEOUT
	assert manager.run_dml_search('"error"') == (None, True) and manager.last_cut == sm.CUT_TIME
