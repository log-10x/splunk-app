"""
The "Keep Template Answers" saved search (bin/tenx_dict_warm.py).

Only admin and sc_admin read or write tenx_dict_cache, so the prefilter of a search by another role neither
keeps nor reads an answer. The scheduled command reads the `tx` searches from _audit and keeps the answers of their words
with the prefilter's own read. What must hold: it looks up exactly the pieces the prefilter looks up for
the same search; it reads in part only what the prefilter would read in part; a piece without a kept
answer never makes kept ones read every record; and what it writes is what the prefilter writes.
"""
import configparser
import json
import os
import re
import types
import urllib.parse

import pytest

import tenx_dict_warm as w
import tenx_prefilter
import tenx_prefilter_parser as p

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
APP = os.path.join(ROOT, 'tenx-for-splunk')
NOW = 1_800_000_000


def prefilter_pieces(search):
	"""The pieces TenxPrefilterCommand.generate looks up for `search`, with field narrowing off."""
	tree = p.Parser(p.tokenize(p.text_after_macro(search))).parse()
	candidates = p.digit_candidates(tree, None)
	return p.lookup_pieces(tree, text_field=None, digits=candidates), bool(candidates)


class TestPieces:

	@pytest.mark.parametrize('search', [
		'search index=w `tx` jsmith "payment failed"',
		'search index=w earliest=-4h `tx` error NOT retry status=500 | stats count by host',
		'search index=w `tx` EventCode=4625 4625 2026-11-13',
		'search index=w `tx` conn* refused 10.0.1.14',
	])
	def test_the_pieces_of_the_prefilter(self, search):
		assert w.search_pieces(search) == prefilter_pieces(search)

	def test_searches_the_prefilter_reads_no_words_of(self):
		assert w.search_pieces('search index=w error') is None
		assert w.search_pieces('search index=w `tx` a | append [search index=v `tx` b]') is None
		assert w.search_pieces('search index=w `tx` (unclosed') is None

	def test_the_settings_text_field_only_where_it_changes_the_prefilter(self):
		every = lambda name: True
		assert w.search_pieces('search index=w `tx` jsmith', every) == w.search_pieces('search index=w `tx` jsmith')
		assert 'bob' in w.search_pieces('search index=w `tx` user=bob', every)[0]
		assert 'bob' not in w.search_pieces('search index=w `tx` user=bob')[0]


class TestTheWarmRecord:

	def test_round_trip_and_age(self):
		seen = {'jsmith': NOW - 60, 'old': NOW - w.WARM_SECONDS - 1, 'error': NOW - 3600}
		record = w.warm_record(seen, NOW - 10, NOW)
		assert record['_key'] == w.WARM_KEY and record['seen'] == ['%d:jsmith' % (NOW - 60), '%d:error' % (NOW - 3600)]
		back, formats = w.read_warm(record)
		assert back == {'jsmith': NOW - 60, 'error': NOW - 3600} and formats == NOW - 10

	def test_at_most_the_latest_pieces(self):
		seen = dict(('p%d' % i, NOW - i) for i in range(w.MAX_PIECES + 5))
		record = w.warm_record(seen, 0, NOW)
		assert len(record['seen']) == w.MAX_PIECES and record['seen'][0] == '%d:p0' % NOW

	def test_unreadable(self):
		assert w.read_warm(None) == ({}, 0.0)
		assert w.read_warm({'seen': ['x', '12:a', 'b:c'], 'formats_at': 'y'}) == ({'a': 12.0}, 0.0)


class TestBatches:

	def entries(self, pieces, full_at=NOW - 600):
		return dict((r['_key'], r) for r in p.cache_records(dict((x, (1, ['TERM(~a)'])) for x in pieces), {'00|%H'},
															 set(pieces), True, full_at))

	def test_kept_and_whole_are_read_apart(self):
		kept = ['k%02d' % i for i in range(w.BATCH + 3)]
		out = w.batches(set(kept) | {'new'}, self.entries(kept), False, NOW, 0)
		assert [len(g) for g, _ in out] == [w.BATCH, 3, 1] and out[-1][0] == {'new'}
		for group, formats in out[:2]:
			assert p.cache_hours(self.entries(kept), group, formats, NOW, 0) is not None

	def test_a_day_old_answer_is_read_whole(self):
		out = w.batches({'a'}, self.entries(['a'], full_at=NOW - p.CACHE_FULL_SECONDS - 1), False, NOW, 0)
		assert out == [({'a'}, False)]
		assert p.cache_hours(self.entries(['a'], full_at=NOW - p.CACHE_FULL_SECONDS - 1), {'a'}, False, NOW, 0) is None

	def test_the_formats_go_with_the_first_batch(self):
		out = w.batches({'a', 'b'}, {}, True, NOW, 0)
		assert out == [({'a', 'b'}, True)]
		assert w.batches(set(), {}, True, NOW, 0) == []


class Splunk(object):
	"""The REST and KV calls of one run: _audit rows, the Consume KV record, the cache and the template store."""

	def __init__(self, audit, cache=None, state=None, dictionary_rows=None):
		self.audit, self.cache = audit, dict(cache or {})
		self.state = {'version_since': NOW - 3600} if state is None else state
		self.dictionary_rows = dictionary_rows or [{'n0': '2', 'hs0': ['TERM(~a)', 'TERM(~b)'], 'n1': '1', 'hs1': 'TERM(~c)'}]
		self.searches, self.saved, self.warm, self.deleted, self.listed = [], [], None, [], 0

	def rest(self, path, data=None, answer=True, method=None):
		if method == 'DELETE':
			assert path.startswith(p.CACHE_PATH + '/') and answer is False
			key = urllib.parse.unquote(path.rsplit('/', 1)[1])
			self.deleted.append(key)
			del self.cache[key]
			return None
		if path == p.STORE_STATE_PATH:
			if self.state is False:
				raise tenx_prefilter.HTTPError(404, b'')
			return self.state
		self.searches.append(data['search'])
		if data['search'] == w.AUDIT_SEARCH:
			return {'results': self.audit}
		return {'results': self.dictionary_rows}

	def kv(self, path, records=None):
		if records is not None:
			self.saved.append(records)
			if path.startswith(w.WARM_PATH + '/'):
				[self.warm] = records
				return []
			assert path.startswith(p.CACHE_PATH + '/')
			for r in records:
				self.cache[r['_key']] = r
			return []
		if path.startswith(w.WARM_PATH + '/' + w.WARM_KEY + '?'):
			if self.warm is None:
				raise tenx_prefilter.HTTPError(404, b'')
			return self.warm
		if path == p.CACHE_PATH + '?output_mode=json&fields=_key':
			self.listed += 1
			return [{'_key': k} for k in self.cache]
		if '/tenx_dict_cache?' in path:
			keys = json.loads(urllib.parse.unquote(path.split('query=', 1)[1]))['_key']['$in']
			return [self.cache[k] for k in keys if k in self.cache]
		if '/collections/data/tenx_dml?' in path:
			return []
		raise AssertionError(path)


def run(splunk, monkeypatch):
	monkeypatch.setattr(w.time, 'time', lambda: float(NOW))
	monkeypatch.setattr(tenx_prefilter.time, 'time', lambda: float(NOW))
	cmd = w.TenxDictWarmCommand()
	cmd._metadata = types.SimpleNamespace(searchinfo=types.SimpleNamespace(
		username='splunk-system-user', splunkd_uri='https://127.0.0.1:8089', session_key='k',
		earliest_time='-20m', latest_time='now'))
	cmd._rest, cmd._kv = splunk.rest, splunk.kv
	cmd._text_field = lambda: None
	return list(cmd.generate())


class TestTheCommand:

	AUDIT = [{'search': 'search index=w `tx` jsmith error', 't': str(NOW - 60)},
			 {'search': 'search index=w error', 't': str(NOW - 30)}]

	def test_a_new_word_is_read_whole_and_kept_as_the_prefilter_keeps_it(self, monkeypatch):
		splunk = Splunk(self.AUDIT)
		[row] = run(splunk, monkeypatch)
		assert row == {'searches': 1, 'pieces': 2, 'read_in_part': 0, 'read_whole': 2, 'failed': 0}
		assert splunk.searches == [w.AUDIT_SEARCH, p.dictionary_search({'error', 'jsmith'})]
		warm, kept = splunk.saved
		assert warm == [w.warm_record({'jsmith': NOW - 60, 'error': NOW - 60}, 0, NOW)]
		assert kept == p.cache_records({'error': (2, ['TERM(~a)', 'TERM(~b)']), 'jsmith': (1, ['TERM(~c)'])}, set(),
									   {'error', 'jsmith'}, False, NOW)

	def test_a_kept_answer_is_read_in_part_and_moved_forward(self, monkeypatch):
		kept = p.cache_records({'error': (2, ['TERM(~a)']), 'jsmith': (1, ['TERM(~c)'])}, set(), {'error', 'jsmith'},
							   False, NOW - 3 * 3600)
		splunk = Splunk([], cache=dict((r['_key'], r) for r in kept), state={'version_since': NOW - 4 * 3600})
		splunk.warm = w.warm_record({'jsmith': NOW - 86400, 'error': NOW - 86400}, 0, NOW)
		[row] = run(splunk, monkeypatch)
		assert row['read_in_part'] == 2 and row['read_whole'] == 0
		# the template store answered the hours since: no search over every record
		assert splunk.searches == [w.AUDIT_SEARCH]
		moved = dict((r['_key'], r) for r in splunk.saved[-1])
		assert moved[p.cache_key('jsmith')]['through_hour'] == p.hour_of(NOW - p.CACHE_LAG_SECONDS)
		assert moved[p.cache_key('jsmith')]['full_at'] == NOW - 3 * 3600

	def test_the_searched_words_go_only_to_the_admin_collection(self, monkeypatch):
		splunk = Splunk(self.AUDIT)
		run(splunk, monkeypatch)
		assert splunk.warm == w.warm_record({'jsmith': NOW - 60, 'error': NOW - 60}, 0, NOW)
		assert w.WARM_KEY not in splunk.cache
		for key, record in splunk.cache.items():
			assert 'jsmith' not in json.dumps(record) and 'error' not in key

	def test_a_first_run_deletes_the_answers_keyed_by_a_word(self, monkeypatch):
		kept = dict((r['_key'], r) for r in p.cache_records({'error': (2, ['TERM(~a)'])}, set(), {'error'}, False, NOW - 600))
		old = {'ps_jsmith': {'_key': 'ps_jsmith', 'n': 0}, 'p_error': {'_key': 'p_error', 'n': 1}}
		splunk = Splunk([], cache=dict(kept, **old))
		run(splunk, monkeypatch)
		assert sorted(splunk.deleted) == sorted(old) and set(kept) <= set(splunk.cache)
		run(splunk, monkeypatch)
		assert splunk.listed == 1

	def test_digits_bring_the_timestamp_formats(self, monkeypatch):
		splunk = Splunk([{'search': 'search index=w `tx` 4625', 't': str(NOW - 60)}],
						dictionary_rows=[{'n0': '1', 'hs0': 'TERM(~a)', 'tenx_formats': '00|%H:%M:%S'}])
		run(splunk, monkeypatch)
		assert splunk.searches[1] == p.dictionary_search({'4625'}, formats=True)
		assert p.FORMATS_KEY in splunk.cache

	def test_no_template_store_record_keeps_nothing(self, monkeypatch):
		splunk = Splunk(self.AUDIT, state=False)
		[row] = run(splunk, monkeypatch)
		assert row['note'] and splunk.saved == [] and splunk.searches == []

	def test_a_failed_read_is_counted(self, monkeypatch):
		splunk = Splunk(self.AUDIT)
		original = splunk.rest

		def failing(path, data=None, answer=True, method=None):
			if data and data['search'] != w.AUDIT_SEARCH:
				return {'results': [], 'messages': [{'type': 'ERROR', 'text': 'KV store unavailable'}]}
			return original(path, data, answer, method)
		splunk.rest = failing
		[row] = run(splunk, monkeypatch)
		assert row['failed'] == 2 and len(splunk.saved) == 1


class TestTheSchedule:

	def conf(self, name):
		c = configparser.RawConfigParser(strict=False)
		c.optionxform = str
		c.read(os.path.join(APP, 'default', name))
		return c

	def test_shipped_unscheduled_and_declared(self):
		saved = self.conf('savedsearches.conf')
		assert saved.get('Keep Template Answers', 'search').strip() == '| tenxdictwarm'
		assert saved.get('Keep Template Answers', 'enableSched') == '0'
		assert saved.get('Keep Template Answers', 'cron_schedule') == '11-59/15 * * * *'
		assert saved.get('Keep Template Answers', 'dispatch.earliest_time') == '-20m'
		assert self.conf('commands.conf').get('tenxdictwarm', 'filename') == 'tenx_dict_warm.py'
		assert self.conf('searchbnf.conf').get('tenxdictwarm-command', 'usage') == 'private'

	@pytest.mark.parametrize('path', [w.WARM_PATH, p.CACHE_PATH])
	def test_only_admin_roles_read_the_searched_words_and_their_answers(self, path):
		# The collections this command and the prefilter keep words or their answers in: each has its own
		# stanza, read and written by admin and sc_admin alone, not exported, not replicated.
		assert path.startswith('/servicesNS/nobody/tenx-for-splunk/storage/collections/data/')
		name = path.rsplit('/', 1)[1]
		meta = open(os.path.join(APP, 'metadata', 'default.meta')).read()
		assert '[collections/%s]\n' % name in meta, name
		block = meta.split('[collections/%s]\n' % name, 1)[1].split('\n[', 1)[0]
		access = re.findall(r'^access = read : \[([^\]]*)\], write : \[([^\]]*)\]$', block, re.M)
		assert len(access) == 1, block
		assert [[r.strip() for r in roles.split(',')] for roles in access[0]] == [['admin', 'sc_admin']] * 2
		assert 'export' not in block
		assert self.conf('collections.conf').get(name, 'replicate') == 'false'

	def test_the_audit_search_holds_no_macro(self):
		assert '`' not in w.AUDIT_SEARCH
