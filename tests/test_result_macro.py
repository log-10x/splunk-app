"""
The tenx-result macro: the Overview page's figures as one row, on every range.
"""
import os
import re

import pytest

from test_app_package import APP, conf
from test_overview_page import panel, rows_query, search

FIELDS = ('events original_chars compact_chars template_chars text_saved_pct reduction_pct not_expanded license_bytes '
		  'verdict')


def definition():
	return conf('macros.conf').get('tenx-result', 'definition')


def test_reads_the_events_the_page_reads():
	d = definition()
	assert d.startswith('(`tenx-events`) | ')
	assert '`tx`' not in d and 'earliest' not in d and 'latest' not in d
	for part in ('len(_raw)', '`tenx-inflate`', 'match(_raw, "^~"), 1, 0)', '| append [| tstats count as events'):
		assert part in d and part in search('vol').findtext('query'), part
	assert 'index=tenx_dml sourcetype=tenx_dml_raw_json | stats count sum(eval(len(_raw))) as t' in d
	assert search('tpl').findtext('query').startswith('index=tenx_dml sourcetype=tenx_dml_raw_json | stats count sum(eval(len(_raw))) as t')


def test_the_sample_is_the_size_of_the_page_s():
	ratio = 'eval ratio=max(1, ceiling(count/100000))'
	assert ratio in definition() and ratio in search('size').findtext('query')
	assert definition().index('random() %') < definition().index('`tenx-inflate`')


def test_the_percentages_round_as_the_page_s():
	d = definition()
	assert 'round(100*(1-compact_chars/original_chars), 1)' in d and 'round(100*(1-c/o), 1)' in rows_query()
	assert 'round(100*(1-(compact_chars+template_chars)/original_chars))' in d
	assert 'round(100*(1-(c+t)/o))' in panel('Reduction')[1]


def test_one_row_on_every_range():
	d = definition()
	# stats returns a row over no events, or over missing values, only with count beside the sums
	assert '| stats count sum(eval(len(_raw))) as t | eval index="tenx_dml"' in d
	assert '| where events>0 OR index=="tenx_dml" | stats count sum(events)' in d
	assert d.endswith('| table ' + FIELDS)


@pytest.mark.parametrize('events, not_expanded, verdict', [
	(0, 0, 'no compact event in range'), (5, 2, 'templates not loaded yet'), (5, 0, 'measured')])
def test_verdict(events, not_expanded, verdict):
	cases = re.search(r'verdict=case\((.*?)\) \| table', definition()).group(1)
	parts = re.findall(r'([^",]+), "([^"]+)"', cases)
	assert next(v for c, v in parts if eval(c.strip().replace('true()', 'True'), {}, dict(
		events=events, not_expanded=not_expanded))) == verdict


def test_shared_with_every_app():
	meta = open(os.path.join(APP, 'metadata', 'default.meta'), encoding='utf-8').read()
	assert re.search(r'\[macros/tenx-result\]\naccess = read : \[ \* \][^\n]*\nexport = system', meta)
