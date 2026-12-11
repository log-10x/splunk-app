"""
The Overview page's figures: the volume saved and the reduction count the template records indexed in
the range against the saving, as Splunk counts both; the per-source rows give the event text alone.
"""
import os
import re
import xml.etree.ElementTree as ET

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
VIEW = os.path.join(ROOT, 'tenx-for-splunk', 'default', 'data', 'ui', 'views', 'tenx_overview.xml')

# The 8,311 Windows Security events in XML (app README, Measured Licence Reduction by Source).
RAW, COMPACT, TEMPLATES = 10744067, 1983272, 2404772


def root():
	return ET.parse(VIEW).getroot()


def search(id_):
	return next(s for s in root().iter('search') if s.get('id') == id_)


def panel(title):
	p = next(p for p in root().iter('panel') if p.findtext('title') == title)
	return p, p.find('.//search').findtext('query')


def rows_table():
	return next(root().iter('table'))


def rows_query():
	return rows_table().find('search').findtext('query')


def spl_eval(query, field, **values):
	"""Evaluates `eval <field>=<expr>` of query in Python, for the arithmetic SPL and Python share."""
	expr = re.search(r'\b%s=(.+?)(?:\s*\||$)' % field, query, re.S).group(1)
	if expr.count('(') != expr.count(')'):
		expr = expr[:expr.rfind(')')]
	return eval(expr, {'round': round}, dict(values))


class TestTemplateRecordsCounted:
	def test_every_template_record_in_the_range_is_read(self):
		tpl = search('tpl')
		assert tpl.findtext('query').startswith('index=tenx_dml sourcetype=tenx_dml_raw_json |')
		assert 'sum(eval(len(_raw))) as t' in tpl.findtext('query')
		assert (tpl.findtext('earliest'), tpl.findtext('latest')) == ('$t.earliest$', '$t.latest$')
		assert tpl.find('sampleRatio') is None
		assert tpl.find('done/set').attrib == {'token': 'tpl_b'} and tpl.findtext('done/set') == '$result.t$'

	def test_the_reduction_matches_the_licence_figure(self):
		_, q = panel('Reduction')
		assert 'eval t=$tpl_b$' in q
		assert spl_eval(q, 'pct', o=RAW, c=COMPACT, t=TEMPLATES) == 59
		assert spl_eval(q, 'pct', o=RAW, c=COMPACT, t=0) == 82

	def test_the_volume_saved_subtracts_the_template_records(self):
		_, q = panel('Volume saved')
		assert 'eval t=$tpl_b$' in q and 'round((o-c-t)/div, 1)' in q

	def test_the_labels_say_template_records_are_counted(self):
		for title in ('Volume saved', 'Reduction'):
			p, _ = panel(title)
			label = p.find(".//option[@name='underLabel']").text
			assert label.endswith('template records counted'), title

	def test_the_rows_say_they_are_event_text(self):
		q = rows_query()
		assert '"Text saved %"=round(100*(1-c/o), 1)' in q
		assert 'Saved %' not in q.replace('Text saved %', '')

	def test_the_readme_describes_the_page(self):
		readme = open(os.path.join(ROOT, 'README.md'), encoding='utf-8').read()
		assert ('the reduction with the template records indexed in the range (`tenx_dml`) counted '
				'against the saving') in readme
		assert 'template records not counted' not in readme
