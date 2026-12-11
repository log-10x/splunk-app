"""
Within one recompile pass each lookup term is read once and its answer serves every alert, and a
complete answer the `tx` prefilter keeps stands in for the read (tenx_recompile_pass.PassProbes,
KeptAnswers). Every alert compiles to the text, strategy and review reasons a read of its own gives.
"""
import json
import re
import urllib.error
import urllib.parse

import pytest

import tenx_alert_recompile
import tenx_prefilter_parser as parser
import tenx_recompile_pass
import tenx_search_builder
import tenx_search_manager
from tenx_alert_compiler import TenxAlertCompiler
from support.local_search_manager import LocalSearchManager

CONFIG = {
	'tenx_source_types': ['tenx_encoded'], 'tenx_sources': [], 'dml_source_type': 'tenx_dml_pure',
	'timestamp_placeholder': '__TENX_TS__', 'variable_separator': '$',
	'tenx_extraction_name': 'REPORT-tenx', 'tenx_extraction': 'tenx-hash-vars-extraction', 'tenx_replay': {},
}
NOW = 1797000000
KEPT_AT = NOW - 6 * 3600
OLD_HOUR = str(parser.hour_of(KEPT_AT) - 48)

ALERTS = [
	'sourcetype=tenx_encoded cartstore',
	'sourcetype=tenx_encoded cartstore quota',
	'sourcetype=tenx_encoded payment declined',
	'sourcetype=tenx_encoded payment NOT refund',
	'sourcetype=tenx_encoded "payment declined" cartstore',
	'sourcetype=tenx_encoded user-id=7 declined',
	'sourcetype=tenx_encoded pay* declined',
	'sourcetype=tenx_encoded quota | stats count by host',
	'sourcetype=tenx_encoded user-id declined',
	'sourcetype=tenx_encoded "user-id" login',
]


def record(key, text, hour=OLD_HOUR, search=True):
	r = {'_key': key, 'pattern_hash': key, 'pattern': text, 'stored_hour': str(hour)}
	if search:
		r['pattern_search'] = text.replace('$', '')
	return r


STORE = [
	record('h_cart1', 'cartstore get item $'),
	record('h_cart2', 'cartstore quota exceeded for $'),
	record('h_pay1', 'payment declined for $', search=False),
	record('h_pay2', 'payment refund issued $'),
	record('h_user', 'user-id=$ declined at login'),
	record('h_other', 'nothing to see $'),
]


def spl_regex(piece):
	"""tenx_search_manager.piece_regex as Python reads it, over lowered ASCII text."""
	text = tenx_search_manager.piece_regex(piece).replace(tenx_search_manager.NOT_WORD, '[^a-z0-9]')
	return re.compile(re.sub(r'\\x\{([0-9a-f]{2})\}', r'\\x\1', text))


class StoreManager(LocalSearchManager):
	"""The dictionary read as TenxSearchManager.create_dml_search runs it, over KV records."""

	def __init__(self, records):
		LocalSearchManager.__init__(self, None, timestamp_formats=['%Y-%m-%d %H:%M:%S'])
		self.records = records
		self.reads = []
		self.format_reads = 0

	def run_dml_search(self, dml_search, *args, **kwargs):
		self.reads.append(dml_search)
		self.last_cut = None
		regex = spl_regex(tenx_search_manager.term_piece(dml_search))
		hits = set()
		for r in self.records:
			text = r.get('pattern_search')
			text = (r['pattern'].replace('$', '') if text is None else text).lower()
			if regex.search(text):
				hits.add(r.get('pattern_hash') or r['_key'])
		return sorted(hits), False

	def get_timestamp_formats(self, *args, **kwargs):
		self.format_reads += 1
		return LocalSearchManager.get_timestamp_formats(self, *args, **kwargs)


def kept_entries(records, pieces, started=KEPT_AT):
	"""The tenx_dict_cache records a full read by the prefilter at `started` keeps."""
	dictionary, _ = parser.answer_records(records, pieces, False)
	return dict((r['_key'], r) for r in parser.cache_records(dictionary, None, pieces, False, started))


class Splunk:
	"""The REST reads KeptAnswers makes: the Consume KV record, tenx_dict_cache and tenx_dml."""

	def __init__(self, records, entries, consume=None):
		self.records = records
		self.entries = entries
		self.consume = {'_key': 'consume_kv', 'version_since': KEPT_AT - 86400 * 30, 'dict_reset': 0} if consume is None else consume
		self.record_reads = 0

	def get(self, path, params=None):
		if path.endswith('/tenx_kv_state/consume_kv'):
			if not self.consume:
				raise urllib.error.HTTPError(path, 404, 'Not Found', {}, None)
			return dict(self.consume)
		if path.startswith(parser.CACHE_PATH + '/'):
			key = urllib.parse.unquote(path[len(parser.CACHE_PATH) + 1:])
			if key not in self.entries:
				raise urllib.error.HTTPError(path, 404, 'Not Found', {}, None)
			return dict(self.entries[key])
		assert path == parser.DML_PATH
		self.record_reads += 1
		hours = set(json.loads(params['query'])[parser.STORED_HOUR]['$in'])
		rows = sorted((r for r in self.records if r.get('stored_hour') in hours), key=lambda r: r['_key'])
		fields = params['fields'].split(',')
		rows = [dict((k, v) for k, v in r.items() if k in fields) for r in rows]
		return rows[int(params['skip']):int(params['skip']) + int(params['limit'])]


def compile_each(alerts, manager_for, config=CONFIG):
	"""(compiled search, strategy, review codes) of each alert, compiled with manager_for(i)'s manager."""
	out = []
	for i, search in enumerate(alerts):
		result = TenxAlertCompiler(tenx_search_builder.TenxSearchBuilder(
			server_connection=None, tenx_config=config, search_manager=manager_for(i))).compile(search)
		out.append((result.compiled_search, result.strategy, tuple(result.review_codes or ())))
	return out


def alone(records, alerts=ALERTS, config=CONFIG):
	"""Every alert compiled with a read of its own."""
	return compile_each(alerts, lambda i: StoreManager(records), config)


def in_one_pass(records, kept=None, alerts=ALERTS, config=CONFIG):
	"""Every alert compiled in one pass: (results, the wrapped manager, the pass's probes)."""
	manager = StoreManager(records)
	probes = tenx_recompile_pass.PassProbes(manager, share=True, kept=kept)
	return compile_each(alerts, lambda i: probes, config), manager, probes


def test_each_term_is_read_once_a_pass_and_every_alert_compiles_as_alone():
	results, manager, probes = in_one_pass(STORE)

	assert results == alone(STORE)
	assert len(manager.reads) == len(set(manager.reads)) and probes.counts['answers_shared'] > 0
	assert manager.format_reads <= 1


def test_without_sharing_every_alert_reads_its_own_terms():
	manager = StoreManager(STORE)
	probes = tenx_recompile_pass.PassProbes(manager, share=False)
	assert compile_each(ALERTS, lambda i: probes) == alone(STORE)
	assert len(manager.reads) > len(set(manager.reads)) and probes.counts['answers_shared'] == 0


def test_an_answer_that_ran_out_of_time_is_read_again():
	class Slow(StoreManager):
		def run_dml_search(self, dml_search, *args, **kwargs):
			if dml_search == '"payment"' and dml_search not in self.reads:
				self.reads.append(dml_search)
				self.last_cut = tenx_search_manager.CUT_TIME
				return None, True
			return StoreManager.run_dml_search(self, dml_search, *args, **kwargs)

	manager = Slow(STORE)
	probes = tenx_recompile_pass.PassProbes(manager, share=True)
	compile_each(ALERTS, lambda i: probes)
	assert manager.reads.count('"payment"') == 2 and probes.unfinished == 1


def test_kept_answers_stand_in_for_the_reads_and_give_the_same_alerts():
	splunk = Splunk(STORE, kept_entries(STORE, ['cartstore', 'quota', 'payment', 'declined', 'refund']))
	kept = tenx_recompile_pass.KeptAnswers(splunk, CONFIG, now=NOW)

	asked = set(in_one_pass(STORE)[1].reads)

	results, manager, probes = in_one_pass(STORE, kept)

	assert results == alone(STORE)
	words = set('"%s"' % w for w in ('cartstore', 'quota', 'payment', 'declined', 'refund')) & asked
	assert probes.counts['answers_kept'] == len(words) >= 4 and not words & set(manager.reads)
	assert splunk.record_reads == 1


def test_a_template_stored_since_the_kept_read_is_in_the_answer():
	newer = STORE + [record('h_cart3', 'cartstore lock wait $', hour=parser.hour_of(NOW))]
	splunk = Splunk(newer, kept_entries(STORE, ['cartstore', 'quota']))

	results, _, probes = in_one_pass(newer, tenx_recompile_pass.KeptAnswers(splunk, CONFIG, now=NOW))

	assert results == alone(newer) and probes.counts['answers_kept'] == 2
	assert '"~h_cart3"' in results[0][0]


def test_a_template_written_again_without_the_word_leaves_the_answer():
	# The kept answer was completed after the rewrite (cache_advanced) and still names h_cart2.
	rewritten = [r for r in STORE if r['_key'] != 'h_cart2'] + [
		record('h_cart2', 'basket quota exceeded for $', hour=parser.hour_of(KEPT_AT + 3600))]
	entries = kept_entries(STORE, ['cartstore', 'quota'])
	fresh, _ = parser.answer_records([r for r in rewritten if r['_key'] == 'h_cart2'], ['cartstore', 'quota'], False)
	for r in parser.cache_advanced(entries, fresh, None, ['cartstore', 'quota'], False, KEPT_AT + 7200):
		entries[r['_key']] = r
	assert '"~h_cart2"' in entries[parser.cache_key('cartstore')]['hs']
	splunk = Splunk(rewritten, entries)

	results, _, probes = in_one_pass(rewritten, tenx_recompile_pass.KeptAnswers(splunk, CONFIG, now=NOW))

	assert results == alone(rewritten) and probes.counts['answers_kept'] == 2
	assert '"~h_cart2"' not in results[0][0]


@pytest.mark.parametrize('case', ['separator', 'wildcard', 'too many', 'a day old', 'store loaded again',
	'no consume record', 'hash with a star', 'too many records since', 'text outside ascii'])
def test_a_kept_answer_that_may_differ_from_the_read_is_not_used(case):
	records, config, pieces, now = list(STORE), dict(CONFIG), ['cartstore'], NOW
	entries = kept_entries(records, pieces)
	consume = None
	alerts = ALERTS
	if case == 'separator':
		config['variable_separator'] = '|'
	elif case == 'wildcard':
		entries = kept_entries(records, ['pay*'])
		alerts = ['sourcetype=tenx_encoded pay* declined']
	elif case == 'too many':
		entries[parser.cache_key('cartstore')].update(n=parser.MAX_TEMPLATES + 1, hs=[])
	elif case == 'a day old':
		now = KEPT_AT + parser.CACHE_FULL_SECONDS + 1
	elif case == 'store loaded again':
		consume = {'_key': 'consume_kv', 'version_since': 0, 'dict_reset': KEPT_AT + 60}
	elif case == 'no consume record':
		consume = {}
	elif case == 'hash with a star':
		records.append(record('h_*cart', 'cartstore gone $'))
		entries = kept_entries(records, pieces)
	elif case == 'too many records since':
		records += [record('h_n%05d' % i, 'filler %d $' % i, hour=parser.hour_of(NOW)) for i in range(parser.RECORDS_MOST + 1)]
	else:
		records.append(record('h_utf', 'caf\u00e9 cartstore $', hour=parser.hour_of(NOW)))
	splunk = Splunk(records, entries, consume)

	results, _, probes = in_one_pass(records, tenx_recompile_pass.KeptAnswers(splunk, config, now=now), alerts, config)

	assert results == alone(records, alerts, config)
	assert probes.counts['answers_kept'] == 0, case


def test_more_records_since_than_one_read_takes_reads_them_once_a_pass():
	records = STORE + [record('h_n%05d' % i, 'filler %d $' % i, hour=parser.hour_of(NOW)) for i in range(parser.RECORDS_MOST + 1)]
	splunk = Splunk(records, kept_entries(STORE, ['cartstore', 'payment', 'quota']))
	in_one_pass(records, tenx_recompile_pass.KeptAnswers(splunk, CONFIG, now=NOW))
	assert splunk.record_reads == 1


def test_a_template_deleted_by_hand_stays_in_a_kept_answer():
	# The one case the kept answer names a template the read would not: the alert selects the
	# compact events of one more template, which the search after expansion removes.
	deleted = [r for r in STORE if r['_key'] != 'h_cart1']
	splunk = Splunk(deleted, kept_entries(STORE, ['cartstore']))
	results, _, _ = in_one_pass(deleted, tenx_recompile_pass.KeptAnswers(splunk, CONFIG, now=NOW), ALERTS[:1])
	assert '"~h_cart1"' in results[0][0] and '"~h_cart1"' not in alone(deleted, ALERTS[:1])[0][0]


class Splunked:
	"""The saved-search listing and writes recompile_all makes."""

	def __init__(self, stanzas):
		self.user = 'splunk-system-user'
		self.stanzas = stanzas

	def get(self, url, params=None):
		import tenx_alert_persist as persist
		return {'entry': [{'name': s['name'], 'acl': {'owner': 'alice', 'app': 'tenx-for-splunk'},
			'content': {'search': s['search'], persist.ORIGINAL_SEARCH_KEY: s['original'],
				persist.COMPILED_SEARCH_KEY: s['search']}} for s in self.stanzas]}

	def post(self, url, data):
		for s in self.stanzas:
			if url.endswith('/saved/searches/' + urllib.parse.quote(s['name'], safe='')) and 'search' in data:
				s['search'] = data['search']
		return {}


@pytest.mark.parametrize('share', [False, True])
def test_a_pass_writes_the_same_alerts_with_answers_shared_or_not(share):
	newer = STORE + [record('h_cart3', 'cartstore lock wait $', hour=parser.hour_of(NOW))]
	old = alone(STORE)
	conn = Splunked([{'name': 'A%d' % i, 'search': old[i][0], 'original': a} for i, a in enumerate(ALERTS) if old[i][0]])
	manager = StoreManager(newer)
	compiler = TenxAlertCompiler(tenx_search_builder.TenxSearchBuilder(server_connection=None, tenx_config=CONFIG,
		search_manager=manager))

	summary = tenx_alert_recompile.recompile_all(conn, '-', compiler, migrate_legacy=False, share=share)

	want = dict(('A%d' % i, r[0]) for i, r in enumerate(alone(newer)) if old[i][0])
	got = dict((s['name'], s['search']) for s in conn.stanzas)
	for name in got:
		assert got[name] == want[name] or name not in summary['updated']
	assert summary['updated'] and all(got[n] == want[n] for n in summary['updated'])
	assert summary['template_reads'] == len(manager.reads)
	assert (summary['answers_shared'] > 0) is share and compiler.builder.search_manager is manager


def test_the_command_shares_answers_unless_asked_not_to():
	import os
	text = open(os.path.join(os.path.dirname(tenx_recompile_pass.__file__), 'tenxrecompile.py')).read()
	assert "share_answers = Option(require=False, validate=validators.Boolean(), default=True)" in text
	assert "KeptAnswers(server_connection, tenx_config, now=started) if self.share_answers else None" in text
	assert "share=self.share_answers, kept=kept, lock=tenx_recompile_pass.PassLock(server_connection))" in text
