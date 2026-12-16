"""
Template Store Integrity compares the template store with the template records in the index, which
Splunk only appends to. Health runs the same search; the saved search runs daily over all time as an
alert that triggers on any row.
"""
import configparser
import os
import xml.etree.ElementTree as ET

APP = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'tenx-for-splunk'))


def saved():
	conf = configparser.RawConfigParser(strict=False, interpolation=None)
	conf.read(os.path.join(APP, 'default', 'savedsearches.conf'))
	return conf


def integrity():
	return saved().get('Template Store Integrity', 'search')


def test_it_runs_daily_and_alerts_on_any_row():
	conf = saved()
	name = 'Template Store Integrity'
	assert conf.get(name, 'enableSched') == '1'
	assert conf.get(name, 'cron_schedule') == '23 4 * * *'
	assert (conf.get(name, 'counttype'), conf.get(name, 'relation'), conf.get(name, 'quantity')) == (
		'number of events', 'greater than', '0')
	assert conf.get(name, 'alert.track') == '1'
	assert conf.get(name, 'dispatch.earliest_time') == '0'


def test_it_reads_every_template_record_and_every_stored_record():
	search = integrity()
	assert search.startswith('index=tenx_dml sourcetype=tenx_dml_raw_json | ')
	assert '_index_latest' not in search
	assert ' | inputlookup append=true tenx-dml-lookup | ' in search
	# the stored key and the indexed hash meet trimmed, as Consume KV keys them
	assert 'tenx_key=trim(templateHash)' in search and 'tenx_key=coalesce(tenx_key, _key)' in search


def test_it_reads_labelled_template_records_by_their_marker():
	search = integrity()
	assert 'eval tenx_lab=if(json_extract(_raw, "templateEncoding")=="labelled", 1, null())' in search
	assert 'tenx_lab=if(template_encoding=="labelled", 1, tenx_lab)' in search
	assert 'case(tenx_stored=="labelled" AND tenx_texts==0, "stored, no template record in the index", ' in search
	assert 'tenx-label-map-lookup' not in search and 'labelMap' not in search
	# a null template is the empty template, as Consume KV reads it
	assert 'eval template=if(template=="null" AND isnull(json_extract(_raw, "template")), "", template)' in search


def test_it_names_the_three_findings_with_time_host_and_source_of_each_text():
	search = integrity()
	for finding in ('"stored, no template record in the index"', '"stored text differs from every indexed text"',
					'"two or more texts indexed under one hash"'):
		assert finding in search
	assert 'min(_indextime) as tenx_first, earliest(host) as tenx_host, earliest(source) as tenx_source' in search
	assert search.endswith('| table Template Finding "First indexed" Host Source Records "Text stored" "Text MD5"')


def test_health_runs_the_same_search_and_counts_its_hashes():
	view = ET.parse(os.path.join(APP, 'default', 'data', 'ui', 'views', 'tenx_health.xml')).getroot()
	base = next(s for s in view.iter('search') if s.get('id') == 'integrity')
	assert base.findtext('query') == integrity()
	# all time, and only once chosen on the page: the search waits for the token the link sets
	assert base.findtext('earliest') == '$integrity_from$'
	link = next(i for i in view.iter('input') if i.get('token') == 'integrity_from')
	assert link.get('type') == 'link' and link.find('default') is None
	assert [c.get('value') for c in link.iter('choice')] == ['0']
	posts = [s.findtext('query') for s in view.iter('search') if s.get('base') == 'integrity']
	assert 'stats dc(Template) as n' in posts
