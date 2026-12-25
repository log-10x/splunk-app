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
	expr = re.search(r'\b%s=(.+?)(?:,\s*\w+=|\s*\||$)' % field, query, re.S).group(1)
	if expr.count('(') != expr.count(')'):
		expr = expr[:expr.rfind(')')]
	return eval(expr, {'round': round}, dict(values))


class TestTemplateRecordsCounted:
	def test_every_template_record_in_the_range_is_read(self):
		tpl = search('tpl')
		assert tpl.findtext('query').startswith('index=tenx_dml sourcetype=tenx_dml_raw_json |')
		# stats returns a row over no events only with count beside the sum, and the page's t is that row's
		assert '| stats count sum(eval(len(_raw))) as t | fillnull value=0 t' in tpl.findtext('query')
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

	def test_sizes_are_named_as_characters_and_scaled_by_powers_of_ten(self):
		# len() counts characters, so no figure is labelled in bytes
		text = open(VIEW, encoding='utf-8').read()
		assert 'len(_raw)' in text
		assert not re.search(r'\bMB\b|\bGB\b|1048576|1073741824', text)
		_, q = panel('Volume saved')
		assert ('eval div=if(o>=1000000000, 1000000000, 1000000), unit=if(o>=1000000000, "billion", "million")'
				in q)
		assert 'unit." characters"' in q
		rows = rows_query()
		assert '"Original (million characters)"=round(original_b/1000000, 1)' in rows
		assert '"Compact (million characters)"=round(compact_b/1000000, 1)' in rows

	def test_the_rows_say_they_are_event_text(self):
		q = rows_query()
		assert '"Text saved %"=round(100*(1-c/o), 1)' in q
		assert 'Saved %' not in q.replace('Text saved %', '')

	def test_the_readme_describes_the_page(self):
		readme = open(os.path.join(ROOT, 'README.md'), encoding='utf-8').read()
		assert ('the reduction with the template records indexed in the range (`tenx_dml`) counted '
				'against the saving') in readme
		assert 'template records not counted' not in readme


class TestRowLink:
	"""A row opens 15 minutes of its source, not the page's whole range, and expands events only through tx."""

	def test_the_exact_counts_carry_each_source_newest_event(self):
		assert ('| append [| tstats count as events max(_time) as newest where `tenx-events` by index sourcetype]'
				in search('vol').findtext('query'))

	def test_the_link_opens_the_15_minutes_up_to_the_newest_event(self):
		link = rows_table().findtext('drilldown/link')
		assert link == 'search?q=$row.tx_q|u$&earliest=$row.tx_earliest$&latest=$row.tx_latest$'
		assert '$t.earliest$' not in link
		q = rows_query()
		newest = 1765360000.0
		latest = spl_eval(q, 'tx_latest', floor=int, newest=newest)
		assert latest == newest + 1
		assert spl_eval(q, 'tx_earliest', tx_latest=latest) == newest + 1 - 900

	def test_tx_only_for_tenx_encoded(self):
		q = rows_query()
		expr = re.search(r'tx_q=(.+)', q).group(1)
		assert expr == ('"index=".index." sourcetype::".sourcetype.if(sourcetype=="tenx_encoded", '
						'" ".urldecode("%60")."tx".urldecode("%60"), "")')

	def test_the_link_fields_are_hidden(self):
		shown = rows_table().findtext('fields')
		assert shown == ('["Index","Sourcetype","Events","Original (million characters)",'
						 '"Compact (million characters)","Text saved %"]')
		table_cmd = re.search(r'\| table (.+)$', rows_query()).group(1)
		assert table_cmd.endswith(' tx_q tx_earliest tx_latest')

	def test_the_readme_describes_the_link(self):
		readme = open(os.path.join(ROOT, 'README.md'), encoding='utf-8').read()
		assert ('A row opens a search of that source over the 15 minutes up to its newest event in the range: '
				'through `tx` for a source indexed as `tenx_encoded`, and as typed for a source indexed under '
				'its original sourcetype') in readme
		assert 'click a row to search its newest 15 minutes' in open(VIEW, encoding='utf-8').read()
