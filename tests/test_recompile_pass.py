"""
The scheduled recompile pass ends after listing the alerts when nothing it reads changed since the
last pass that completed (tenx_recompile_pass.LastPass), and every alert then stays as a full pass
would leave it.
"""
import json
import re
import urllib.error
import urllib.parse

import pytest

import tenx_alert_persist
import tenx_alert_recompile
import tenx_dml_to_kv
import tenx_recompile_pass
import tenx_search_builder
import tenx_search_manager
from tenx_alert_compiler import TenxAlertCompiler
from support.local_search_manager import CsvTemplateStore, LocalSearchManager

CONFIG = {
	'tenx_source_types': ['tenx_encoded'], 'tenx_sources': [], 'dml_source_type': 'tenx_dml_pure',
	'timestamp_placeholder': '__TENX_TS__', 'variable_separator': '$',
	'tenx_extraction_name': 'REPORT-tenx', 'tenx_extraction': 'tenx-hash-vars-extraction',
	'tenx_replay': {},
}
TEMPLATES = [('h_cart1', 'cartstore get item $'), ('h_pay1', 'payment declined for $'), ('h_other', 'nothing to see $')]
NEW = ('h_cart2', 'cartstore quota exceeded for $')
SEARCHES = {'Cart': 'sourcetype=tenx_encoded cartstore', 'Pay': 'sourcetype=tenx_encoded payment declined'}
T0 = 1797000000
DAY = tenx_recompile_pass.FULL_PASS_SECONDS
MARGIN = tenx_recompile_pass.CACHE_LAG_SECONDS + tenx_recompile_pass.STAMP_SECONDS


class Counting(LocalSearchManager):
	calls = 0

	def run_dml_search(self, dml_search, *args, **kwargs):
		Counting.calls += 1
		return LocalSearchManager.run_dml_search(self, dml_search, *args, **kwargs)


def compiler_for(templates, config=CONFIG, manager=None):
	return TenxAlertCompiler(tenx_search_builder.TenxSearchBuilder(
		server_connection=None, tenx_config=config, search_manager=manager or Counting(CsvTemplateStore(templates))))


class Splunk:
	"""The saved-search listing, the confs the parser reads, and the tenx_kv_state collection."""

	def __init__(self, searches=SEARCHES, templates=TEMPLATES):
		self.user = 'splunk-system-user'
		self.stanzas = []
		for name, search in sorted(searches.items()):
			body = compiler_for(templates).compile(search).compiled_search
			self.stanzas.append({'name': name, 'owner': 'alice', 'search': body, 'original': search, 'compiled': body})
		self.kv = {}
		self.confs = {'macros': [], 'eventtypes': [], 'tags': []}
		self.conf_reads = []
		self.writes = []

	def get(self, url, params=None):
		if '/storage/collections/data/tenx_kv_state/' in url:
			key = urllib.parse.unquote(url.rsplit('/', 1)[1])
			if key not in self.kv:
				raise urllib.error.HTTPError(url, 404, 'Not Found', {}, None)
			return dict(self.kv[key])
		name = re.search(r'/configs/conf-(\w+)$', url).group(1)
		if name != 'savedsearches':
			self.conf_reads.append(name)
			return {'entry': [{'name': n, 'content': dict(c, **{'eai:acl': {'x': len(self.conf_reads)}})}
				for n, c in self.confs[name]]}
		return {'entry': [{'name': s['name'], 'acl': {'owner': s['owner'], 'app': 'tenx-for-splunk'},
			'content': {'search': s['search'], tenx_alert_persist.ORIGINAL_SEARCH_KEY: s['original'],
				tenx_alert_persist.COMPILED_SEARCH_KEY: s['compiled'],
				tenx_alert_persist.CONFIRMED_REVIEW_KEY: s.get('confirmed', '')}} for s in self.stanzas]}

	def post(self, url, data):
		if url.endswith('/tenx_kv_state/batch_save'):
			for record in json.loads(data):
				self.kv[record['_key']] = record
			return {}
		self.writes.append(url)
		for s in self.stanzas:
			quoted = urllib.parse.quote(s['name'], safe='')
			if url.endswith('/saved/searches/' + quoted) and 'search' in data:
				s['search'] = data['search']
			elif url.endswith('/conf-savedsearches/' + quoted):
				s['compiled'] = data.get(tenx_alert_persist.COMPILED_SEARCH_KEY, s['compiled'])
		return {}

	def stamp(self, at):
		self.kv['templates_stored'] = {'_key': 'templates_stored', 'stored_at': at}


def run(splunk, now, templates=TEMPLATES, config=CONFIG, version='1.4.0', manager=None):
	"""One scheduled pass at `now`: (summary, dictionary reads)."""
	Counting.calls = 0
	last = tenx_recompile_pass.LastPass(splunk, config, started=now, version=version)
	summary = tenx_alert_recompile.recompile_all(splunk, tenx_alert_recompile.ALL_OWNERS,
		compiler_for(templates, config, manager), migrate_legacy=False, last_pass=last)
	return summary, Counting.calls


def full(splunk, templates=TEMPLATES, config=CONFIG):
	"""A pass by hand: every alert compiled."""
	return tenx_alert_recompile.recompile_all(splunk, tenx_alert_recompile.ALL_OWNERS,
		compiler_for(templates, config), migrate_legacy=False)


def test_a_pass_with_nothing_changed_reads_no_template():
	splunk = Splunk()
	first, reads = run(splunk, T0)
	assert first['pass'] == 'full' and reads > 0 and splunk.kv['recompile']['started'] == T0

	second, reads = run(splunk, T0 + 900)

	assert second['pass'] == 'skipped' and reads == 0 and second['examined'] == 0
	assert splunk.kv['recompile']['started'] == T0


def test_every_alert_after_a_skipped_pass_is_what_a_full_pass_writes():
	splunk = Splunk()
	run(splunk, T0)
	assert run(splunk, T0 + 900)[0]['pass'] == 'skipped'
	before = [s['search'] for s in splunk.stanzas]

	summary = full(splunk)

	assert summary['unchanged'] == len(SEARCHES) and splunk.writes == []
	assert [s['search'] for s in splunk.stanzas] == before


def test_a_template_stored_since_the_last_pass_runs_the_pass():
	splunk = Splunk()
	run(splunk, T0)
	newer = TEMPLATES + [NEW]
	splunk.stamp(T0 + 300)

	summary, reads = run(splunk, T0 + 900, templates=newer)

	assert summary['pass'] == 'full' and summary['updated'] == ['Cart'] and reads > 0
	assert '"~h_cart2"' in splunk.stanzas[0]['search']


def test_a_stamp_within_the_margin_before_the_last_pass_runs_the_pass():
	# A record written just before the last pass started may not have been readable to it.
	splunk = Splunk()
	run(splunk, T0)
	splunk.stamp(T0 - MARGIN + 1)
	assert run(splunk, T0 + 900)[0]['pass'] == 'full'
	splunk.stamp(T0 - MARGIN - 1)
	assert run(splunk, T0 + 1800)[0]['pass'] == 'skipped'


def test_the_pass_that_rewrote_alerts_is_recorded_with_what_it_wrote():
	splunk = Splunk()
	first, _ = run(splunk, T0, templates=TEMPLATES + [NEW])
	assert first['updated'] == ['Cart']

	assert run(splunk, T0 + 900, templates=TEMPLATES + [NEW])[0]['pass'] == 'skipped'


@pytest.mark.parametrize('change', ['replay unit', 'setting', 'app version', 'store loaded again', 'upgrade',
	'alert edited', 'alert added', 'review confirmed'])
def test_a_change_to_what_the_pass_reads_runs_the_pass(change):
	splunk = Splunk()
	config, version = dict(CONFIG), '1.4.0'
	splunk.kv['consume_kv'] = {'_key': 'consume_kv', 'version_since': T0 - 7 * DAY, 'dict_reset': 0}
	run(splunk, T0)
	if change == 'replay unit':
		config['tenx_replay'] = {'WinEventLog': {'indexes': 'wineventlog', 'unit': 'tenx-replay-1', 'left_out': '',
			'commands': '3', 'renamed': ''}}
	elif change == 'setting':
		config['tenx_source_types'] = ['tenx_encoded', 'other_encoded']
	elif change == 'app version':
		version = '1.4.1'
	elif change == 'store loaded again':
		splunk.kv['consume_kv']['dict_reset'] = T0 + 60
	elif change == 'upgrade':
		splunk.kv['consume_kv']['version_since'] = T0 + 60
	elif change == 'alert edited':
		splunk.stanzas[0]['search'] += ' | head 5'
	elif change == 'alert added':
		splunk.stanzas.append(dict(splunk.stanzas[1], name='Pay 2'))
	else:
		splunk.stanzas[0]['confirmed'] = 'abc:not'

	summary, _ = run(splunk, T0 + 900, config=config, version=version)

	assert summary['pass'] == 'full', change


def test_a_macro_the_alerts_use_is_read_and_its_change_runs_the_pass():
	splunk = Splunk(searches={'Cart': 'sourcetype=tenx_encoded `cart_words`'})
	splunk.confs['macros'] = [('cart_words', {'definition': 'cartstore'})]
	run(splunk, T0)
	assert run(splunk, T0 + 900)[0]['pass'] == 'skipped' and 'macros' in splunk.conf_reads

	splunk.confs['macros'] = [('cart_words', {'definition': 'cartstore OR basket'})]

	assert run(splunk, T0 + 1800)[0]['pass'] == 'full'


def test_no_conf_is_read_for_alerts_that_use_no_macro_event_type_or_tag():
	splunk = Splunk()
	run(splunk, T0)
	run(splunk, T0 + 900)
	assert splunk.conf_reads == []


def test_an_alert_with_a_subsearch_is_compiled_on_every_pass():
	splunk = Splunk()
	splunk.stanzas[0]['original'] = 'sourcetype=tenx_encoded cartstore [| inputlookup carts | fields cart]'
	run(splunk, T0)
	assert run(splunk, T0 + 900)[0]['pass'] == 'full'


def test_every_alert_is_compiled_once_a_day():
	splunk = Splunk()
	run(splunk, T0)
	assert run(splunk, T0 + DAY - 900)[0]['pass'] == 'skipped'
	assert run(splunk, T0 + DAY)[0]['pass'] == 'full'
	assert splunk.kv['recompile']['started'] == T0 + DAY


def test_a_pass_whose_records_cannot_be_read_runs():
	class Unreadable(Splunk):
		def get(self, url, params=None):
			if '/tenx_kv_state/' in url and getattr(self, 'down', False):
				raise urllib.error.HTTPError(url, 503, 'KV store not ready', {}, None)
			return Splunk.get(self, url, params)

	splunk = Unreadable()
	run(splunk, T0)
	splunk.down = True
	assert run(splunk, T0 + 900)[0]['pass'] == 'full'


class TimingOut(Counting):
	"""A dictionary read that does not finish in its time for one piece."""
	def run_dml_search(self, dml_search, *args, **kwargs):
		Counting.calls += 1
		if 'declined' in dml_search:
			self.last_cut = tenx_search_manager.CUT_TIME
			return None, True
		self.last_cut = None
		return LocalSearchManager.run_dml_search(self, dml_search, *args, **kwargs)


class CutAtRows(Counting):
	"""More templates carry a piece than a read fetches: the same on every read."""
	def run_dml_search(self, dml_search, *args, **kwargs):
		Counting.calls += 1
		self.last_cut = tenx_search_manager.CUT_ROWS
		return LocalSearchManager.run_dml_search(self, dml_search, *args, **kwargs)[0], True


@pytest.mark.parametrize('manager, recorded', [(TimingOut, False), (CutAtRows, True)])
def test_a_pass_with_a_read_left_unfinished_is_not_recorded(manager, recorded):
	splunk = Splunk()
	summary, _ = run(splunk, T0, manager=manager(CsvTemplateStore(TEMPLATES)))
	assert summary['pass'] == 'full'
	assert ('recompile' in splunk.kv) is recorded


def test_a_pass_with_an_alert_to_retry_or_a_failed_write_is_not_recorded():
	splunk = Splunk()
	run(splunk, T0, manager=Counting(CsvTemplateStore(TEMPLATES), fail_dml=True))
	assert 'recompile' not in splunk.kv

	class Refusing(Splunk):
		def post(self, url, data):
			if '/saved/searches/' in url:
				raise RuntimeError('HTTP Error 500')
			return Splunk.post(self, url, data)

	splunk = Refusing()
	summary, _ = run(splunk, T0, templates=TEMPLATES + [NEW])
	assert summary['errors'] == 1 and 'recompile' not in splunk.kv


def test_a_rejected_alert_leaves_the_pass_recorded_and_the_next_one_skipped():
	from tenx_alert_compiler import AlertCompileResult, AlertStrategy

	class Rejecting:
		def __init__(self, inner, source):
			self.inner, self.source, self.builder = inner, source, inner.builder

		def compile(self, source, app=None):
			if source == self.source:
				return AlertCompileResult(AlertStrategy.REJECTED, None, source, reason='search is too complex')
			return self.inner.compile(source, app)

	splunk = Splunk()
	before = [s['search'] for s in splunk.stanzas]
	for now in (T0, T0 + 900):
		last = tenx_recompile_pass.LastPass(splunk, CONFIG, started=now, version='1.4.0')
		summary = tenx_alert_recompile.recompile_all(splunk, tenx_alert_recompile.ALL_OWNERS,
			Rejecting(compiler_for(TEMPLATES), SEARCHES['Pay']), migrate_legacy=False, last_pass=last)
		assert summary['pass'] == ('full' if now == T0 else 'skipped')
	assert splunk.kv['recompile']['started'] == T0
	assert [s['search'] for s in splunk.stanzas] == before


def test_a_tx_saved_search_neither_runs_the_pass_nor_changes_its_digest():
	splunk = Splunk()
	run(splunk, T0)
	splunk.stanzas.append({'name': 'Old', 'owner': 'bob', 'search': '| tx error [search index=a | head 1]',
		'original': '', 'compiled': ''})
	assert run(splunk, T0 + 900)[0]['pass'] == 'skipped'
	splunk.stanzas[-1]['search'] = '| tx failed [search index=b | head 1]'
	assert run(splunk, T0 + 1800)[0]['pass'] == 'skipped'


def test_the_budget_spent_before_a_read_leaves_the_pass_unrecorded(monkeypatch):
	monkeypatch.setattr(tenx_search_builder, 'PROBE_BUDGET_MS', 0)
	splunk = Splunk()
	run(splunk, T0)
	assert 'recompile' not in splunk.kv


def test_a_pass_by_hand_compiles_every_alert():
	splunk = Splunk()
	run(splunk, T0)
	Counting.calls = 0
	summary = full(splunk)
	assert summary['pass'] == 'full' and summary['unchanged'] == len(SEARCHES) and Counting.calls > 0


def test_the_command_skips_only_when_asked_and_the_saved_search_asks():
	import configparser
	import os
	text = open(os.path.join(os.path.dirname(tenx_recompile_pass.__file__), 'tenxrecompile.py')).read()
	assert "skip_unchanged = Option(require=False, validate=validators.Boolean(), default=False)" in text
	assert "LastPass(server_connection, tenx_config, started) if self.skip_unchanged else None" in text
	conf = configparser.RawConfigParser(strict=False)
	conf.read(os.path.join(os.path.dirname(os.path.dirname(tenx_recompile_pass.__file__)), 'default', 'savedsearches.conf'))
	assert conf.get('Recompile Compiled Alerts', 'search').strip() == '| tenxrecompile skip_unchanged=true'


def test_the_record_names_agree_with_consume_kv():
	assert tenx_recompile_pass.STATE_COLLECTION == tenx_dml_to_kv.STATE_COLLECTION
	assert tenx_recompile_pass.CONSUME_KEY == tenx_dml_to_kv.STATE_KEY
	assert tenx_recompile_pass.STORED_KEY == tenx_dml_to_kv.STORED_KEY
	assert tenx_recompile_pass.STORED_AT == tenx_dml_to_kv.STORED_AT
	assert tenx_recompile_pass.STAMP_SECONDS == tenx_dml_to_kv.STAMP_SECONDS
	assert set(tenx_recompile_pass.CONSUME_FIELDS) == {tenx_dml_to_kv.STATE_VERSION_SINCE, tenx_dml_to_kv.STATE_DICT_RESET}
	import tenx_prefilter_parser
	assert tenx_recompile_pass.CACHE_LAG_SECONDS == tenx_prefilter_parser.CACHE_LAG_SECONDS


class StampKV:
	KV_KEY = '_key'

	def __init__(self, ok=True):
		self.saved, self.ok = [], ok

	def save_batch(self, records):
		self.saved.append(records)
		return self.ok


def test_consume_kv_stamps_before_a_write_and_again_after_a_minute():
	kv, clock = StampKV(), [T0]
	stamp = tenx_dml_to_kv.stamper(kv, clock=lambda: clock[0])
	stamp()
	clock[0] += 59
	stamp()
	clock[0] += 1
	stamp()
	assert [r[0]['stored_at'] for r in kv.saved] == [T0, T0 + 60]
	assert kv.saved[0][0]['_key'] == 'templates_stored'


def test_a_stamp_that_cannot_be_written_stops_the_write():
	with pytest.raises(RuntimeError):
		tenx_dml_to_kv.stamper(StampKV(ok=False))()
