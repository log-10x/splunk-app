"""
Template Store Writes lists who wrote to or deleted from the template store and when: the REST calls
that write to the tenx_dml collection, from splunkd's access log in _internal, and the searches that
write to it with outputlookup, from _audit. The two rex steps are checked here on access log lines.
"""
import configparser
import os
import re

APP = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'tenx-for-splunk'))


def writes():
	conf = configparser.RawConfigParser(strict=False, interpolation=None)
	conf.read(os.path.join(APP, 'default', 'savedsearches.conf'))
	return conf, conf.get('Template Store Writes', 'search')


def rex(search, field):
	"""The pattern of the rex step on this field, as Python reads it."""
	pattern = re.search(r'\| rex field=' + field + r' "((?:[^"\\]|\\.)*)"', search).group(1)
	return re.compile(pattern.replace('\\"', '"').replace('(?<', '(?P<'))


def parse(line):
	_, search = writes()
	row = rex(search, '_raw').match(line)
	row = row.groupdict() if row else {}
	uri = rex(search, 'tenx_uri').search(row.get('tenx_uri', ''))
	row.update(uri.groupdict() if uri else {})
	return row


def test_it_reads_the_access_log_and_the_audit_index_by_hand():
	conf, search = writes()
	assert conf.get('Template Store Writes', 'enableSched') == '0'
	assert search.startswith('(index=_internal sourcetype=splunkd_access "/storage/collections/") OR '
							 '(index=_audit action=search info=granted outputlookup) | ')
	# sort 0: every row, newest first (sort without a count keeps 10,000)
	assert search.endswith('| table _time User Action Record Status Detail | sort 0 - _time')


def test_a_write_to_one_record_names_the_user_method_record_and_status():
	row = parse('10.0.0.5 - jdoe [10/Dec/2026:10:00:00.123 +0000] "POST /servicesNS/nobody/tenx-for-splunk/'
				'storage/collections/data/tenx_dml/-Abc123 HTTP/1.1" 200 312 "-" "curl/8" - 4ms')
	assert (row['tenx_user'], row['tenx_method'], row['tenx_status']) == ('jdoe', 'POST', '200')
	assert (row['tenx_area'], row['tenx_collection'], row['tenx_record']) == ('data', 'tenx_dml', '-Abc123')


def test_a_batch_write_and_a_delete_of_every_record_are_read():
	row = parse('127.0.0.1 - splunk-system-user [10/Dec/2026:10:05:00.000 +0000] "POST /servicesNS/nobody/'
				'tenx-for-splunk/storage/collections/data/tenx_dml/batch_save HTTP/1.1" 200 10 "-" "-" - 9ms')
	assert row['tenx_record'] == 'batch_save'
	row = parse('10.0.0.5 - admin [10/Dec/2026:10:06:00.000 +0000] "DELETE /servicesNS/nobody/tenx-for-splunk/'
				'storage/collections/data/tenx_dml?output_mode=json HTTP/1.1" 200 0 "-" "-" - 3ms')
	assert (row['tenx_method'], row['tenx_collection'], row['tenx_record']) == ('DELETE', 'tenx_dml', None)


def test_other_collections_and_reads_are_left_out():
	_, search = writes()
	assert 'tenx_collection=="tenx_dml"' in search
	assert 'coalesce(tenx_record, "")!="batch_find"' in search
	assert parse('1.2.3.4 - a [x] "POST /servicesNS/nobody/tenx-for-splunk/storage/collections/data/'
				 'tenx_dml_refused/k HTTP/1.1" 200 1')['tenx_collection'] == 'tenx_dml_refused'


def test_a_search_that_writes_the_store_with_outputlookup_is_listed():
	_, search = writes()
	audit = re.search(r'match\(tenx_search, "((?:[^"\\]|\\.)*)"\)', search).group(1).replace('\\\\', '\\')
	assert re.search(audit, "'search | inputlookup tenx-dml-lookup | eval pattern=\"x\" | outputlookup tenx-dml-lookup'")
	assert re.search(audit, "'search | outputlookup append=true tenx_dml'")
	assert not re.search(audit, "'search | outputlookup my_assets'")
	assert not re.search(audit, "'search | outputlookup tenx_dml_refused'")
