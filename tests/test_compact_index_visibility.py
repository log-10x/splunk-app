"""
Compact index events are found only through `tx`. The compact-index-lines macro counts them from the index metadata, and the Compact Index
Searches Without tx saved search lists the searches recorded in _audit that named a compact index without `tx`.
"""
import configparser
import os
import re
import xml.etree.ElementTree as ET

APP = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'tenx-for-splunk'))


def conf(name):
	c = configparser.RawConfigParser(strict=False, interpolation=None)
	c.optionxform = str
	c.read(os.path.join(APP, 'default', name))
	return c


def definition(name):
	return conf('macros.conf').get(name, 'definition')


def eval_regex(pattern):
	"""An SPL string pattern as Python reads it: \\x60 is the backtick, named groups in Python's form."""
	return re.compile(pattern.replace('(?<', '(?P<'))


def audit_patterns():
	d = definition('tenx-compact-index-searches')
	skip_tx, skip_meta = re.findall(r'NOT match\(tenx_q, "((?:[^"\\]|\\.)*)"\)', d)
	index = re.search(r'rex field=tenx_q max_match=0 "((?:[^"\\]|\\.)*)"', d).group(1).replace('\\"', '"')
	return eval_regex(skip_tx), eval_regex(skip_meta), eval_regex(index)


def named_compact_indexes(search, indexes):
	"""The compact indexes the saved search reports for one recorded search text."""
	skip_tx, skip_meta, index = audit_patterns()
	if skip_tx.search(search) or skip_meta.search(search):
		return set()
	hit = set()
	for ix in index.findall(search):
		if ix == '*':
			continue
		pattern = '^' + ix.lower().replace('.', '\\.').replace('*', '.*') + '$'
		hit |= {t for t in indexes if re.match(pattern, t)}
	return hit


class TestCompactIndexLines:
	def test_counted_from_the_metadata_of_the_events_tx_reads(self):
		d = definition('tenx-compact-index-lines')
		assert d.startswith('tstats count as compact_index_lines where index=* `tenx-events` sourcetype=tenx_compact_index ')
		assert d.endswith('by index, source, tenx_sourcetype')

	def test_beside_a_search_per_source(self):
		d = definition('tenx-compact-index-beside')
		assert d.startswith('stats count as events by source | append [| tstats count as compact_index_lines where index=* `tenx-events` sourcetype=tenx_compact_index by source]')

	def test_saved_search(self):
		s = conf('savedsearches.conf')
		assert s.get('Compact Index Lines', 'search').startswith('| `tenx-compact-index-lines`')
		assert s.get('Compact Index Lines', 'enableSched') == '0'


class TestCompactIndexSearchesWithoutTx:
	COMPACT = {'cn_compact', 'compact_k8s'}

	def test_no_backtick_inside_the_definition_but_its_own_macros(self):
		d = definition('tenx-compact-index-searches')
		assert re.findall(r'`[^`]*`', d) == []

	def test_every_index_alone_is_not_a_name(self):
		assert '| mvexpand tenx_ix | where tenx_ix!="*" | ' in definition('tenx-compact-index-searches')

	def test_reads_every_index_that_holds_the_compact_index_sourcetype(self):
		d = definition('tenx-compact-index-searches')
		assert '| append [| tstats count where index=* earliest=0 latest=+10y sourcetype=tenx_compact_index by index | stats values(index) as tenx_compact_indexes ' in d
		assert '| eventstats values(tenx_compact_indexes) as tenx_compact_indexes | where isnull(tenx_list) |' in d
		assert d.startswith('search index=_audit sourcetype=audittrail action=search info=granted search=* ')

	def test_a_search_that_names_a_compact_index_without_tx(self):
		for q in ("search index=cn_compact failure", 'search index="cn_compact" kubernetes.container_name="cart"',
				  "search index=main OR index=CN_COMPACT | stats count by source", "search index::cn_compact", "search index=cn_* failure",
				  "search index=compact* failure | where x=1", "| search index=cn_compact"):
			assert named_compact_indexes(q, self.COMPACT), q

	def test_a_search_through_tx_or_metadata_is_left_out(self):
		for q in ("search index=cn_compact `tx` failure", "search (index=main OR index=cn_compact) `tx` | stats count",
				  "search index=cn_compact | tx failure", "| tstats count where index=cn_compact by source",
				  "| metadata type=sources index=cn_compact", "| dbinspect index=cn_compact", "| `tenx-compact-index-lines`",
				  "search index=main failure", "search failure", "search index=* failure"):
			assert not named_compact_indexes(q, self.COMPACT), q

	def test_index_names_are_matched_whole(self):
		assert not named_compact_indexes("search index=cn_compact_old failure", self.COMPACT)
		assert named_compact_indexes("search index=cn_compact_old OR index=cn_compact failure", self.COMPACT) == {'cn_compact'}

	def test_runs_daily_and_alerts_on_any_row(self):
		s = dict(conf('savedsearches.conf').items('Compact Index Searches Without tx'))
		assert s['search'] == '`tenx-compact-index-searches`'
		assert s['enableSched'] == '1' and s['cron_schedule'].split()[2:] == ['*', '*', '*']
		assert (s['counttype'], s['relation'], s['quantity']) == ('number of events', 'greater than', '0')

	def test_shared_with_every_app(self):
		meta = open(os.path.join(APP, 'metadata', 'default.meta'), encoding='utf-8').read()
		for name in ('tenx-compact-index-lines', 'tenx-compact-index-beside', 'tenx-compact-index-searches'):
			assert re.search(r'\[macros/%s\]\naccess = [^\n]*\nexport = system' % re.escape(name), meta), name


class TestHealth:
	def test_health_shows_both(self):
		view = ET.parse(os.path.join(APP, 'default', 'data', 'ui', 'views', 'tenx_health.xml')).getroot()
		titles = {p.findtext('title'): p for p in view.iter('panel')}
		assert '`tenx-compact-index-lines`' in titles['10. Lines above budget in a compact index'].find('.//query').text
		search = titles['11. Searches of lines above budget without tx'].find('search')
		assert search.get('id') == 'compact_index_search' and search.findtext('query') == '`tenx-compact-index-searches`'
		assert titles['Searches of lines above budget without tx'].get('depends') == '$show_compact_index_search$'
