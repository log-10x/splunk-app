"""
props.conf [source::XmlWinEventLog:Microsoft-Windows-Sysmon/Operational]: the hash fields the Sysmon add-on reads from
the event text, given to a compact event from the attached Hashes or Hash, and EventType from the name Splunk gives the
attached EventType. The raw side applies the add-on's own regexes to the event text; the compact side runs the app's
calculated fields (tests/support/spl_model.py) on the fields attached from the same event.
"""
import configparser
import os
import re

import pytest

import tenx_replay_builder as b
from support.spl_model import Model

APP = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'tenx-for-splunk'))
SYSMON = 'source::XmlWinEventLog:Microsoft-Windows-Sysmon/Operational'
HASHES = ('MD5', 'SHA1', 'SHA256', 'IMPHASH')

# Splunk Add-on for Sysmon 5.0.1 transforms.conf [sysmon-md5], [sysmon-sha1], [sysmon-sha256], [sysmon-imphash], run by
# props.conf REPORT-sysmon on this source over the whole event text.
ADD_ON = {
	'MD5': r'MD5\=([a-fA-F0-9]{32}?)',
	'SHA1': r'SHA1\=([a-fA-F0-9]{40}?)',
	'SHA256': r'SHA256\=([a-fA-F0-9]{64}?)',
	'IMPHASH': r'IMPHASH\=([a-fA-F0-9]{32}?)',
}

MD5, SHA1 = 'ECD0DFD77605C6C7D0E9445CBC02E242', 'A94A8FE5CCB19BA61C4C0873D391E987982FBBD3'
SHA256 = '03FA16902B2DD7C9C1925214FA39A1FEBFC0460A0FCF1072E079ED3BAF7979AC'
IMPHASH = '7732C250BD875DB35218A68FA1775A9D'
# (event code, attached field, value): the forms the Sysmon events carry, as Data Name='Hashes' (1, 6, 7, 23, 26, 29) or
# Data Name='Hash' (15).
CASES = {
	'event 1, MD5 SHA256 IMPHASH': ('1', 'Hashes', 'MD5=%s,SHA256=%s,IMPHASH=%s' % (MD5, SHA256, IMPHASH)),
	'event 7, all four': ('7', 'Hashes', 'SHA1=%s,MD5=%s,SHA256=%s,IMPHASH=%s' % (SHA1, MD5, SHA256, IMPHASH)),
	'event 23, SHA256 only': ('23', 'Hashes', 'SHA256=' + SHA256),
	'event 15, Hash': ('15', 'Hash', 'MD5=%s,SHA256=%s,IMPHASH=00000000000000000000000000000000' % (MD5, SHA256)),
	'event 1, lower case': ('1', 'Hashes', 'MD5=%s,IMPHASH=%s' % (MD5.lower(), IMPHASH.lower())),
	'event 1, a short MD5': ('1', 'Hashes', 'MD5=ABC,SHA256=' + SHA256),
}


def conf(name):
	parser = configparser.RawConfigParser(strict=True, interpolation=None)
	parser.optionxform = str
	with open(os.path.join(APP, 'default', name), encoding='utf-8') as f:
		parser.read_file(f)
	return parser


def evals():
	props = conf('props.conf')
	# The model reads a backslash in a string literal as an escape; Splunk keeps "\1" for replace().
	return ', '.join('%s=%s' % (f, props.get(SYSMON, 'EVAL-' + f).replace('"\\1"', '"\\\\1"')) for f in HASHES)


def raw_text(code, field, value):
	return ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>%s</EventID></System>"
			"<EventData><Data Name='RuleName'>-</Data><Data Name='%s'>%s</Data></EventData></Event>" % (code, field, value))


def raw_fields(text):
	out = {}
	for f, regex in ADD_ON.items():
		m = re.search(regex, text)
		if m:
			out[f] = m.group(1)
	return out


def compact(code, field, value):
	event = {'tenx_sourcetype': 'XmlWinEventLog', 'EventCode': code, field: value, '_raw': '~h,1'}
	Model().run('eval ' + evals(), [event])
	return event


class TestTheStanza:
	def test_it_holds_the_four_calculated_fields_the_alias_and_the_label_class(self):
		assert sorted(conf('props.conf').options(SYSMON)) == sorted(['EVAL-' + f for f in HASHES] + ['FIELDALIAS-tenx_eventtype',
																	  'REPORT-000tenxl_sysmon'])

	@pytest.mark.parametrize('field', HASHES)
	def test_each_reads_hashes_then_hash_with_the_add_ons_pattern(self, field):
		value = conf('props.conf').get(SYSMON, 'EVAL-' + field)
		n = re.search(r'\{(\d+)\}', ADD_ON[field]).group(1)
		part = '%s=[a-fA-F0-9]{%s}' % (field, n)
		step = 'if(match(%%s, "%s"), replace(%%s, "^.*?%s=([a-fA-F0-9]{%s}).*$", "\\1"), null())' % (part, field, n)
		assert value == 'if(isnull(tenx_sourcetype), %s, coalesce(%s, %s, %s))' % (
			field, field, step % ('Hashes', 'Hashes'), step % ('Hash', 'Hash'))

	def test_the_alias_sets_eventtype_only_where_it_has_no_value(self):
		assert b.parse_aliases(conf('props.conf').get(SYSMON, 'FIELDALIAS-tenx_eventtype')) == \
			[('extracted_EventType', 'ASNEW', 'EventType')]

	@pytest.mark.parametrize('source, applies', [
		('XmlWinEventLog:Microsoft-Windows-Sysmon/Operational', True),
		('XmlWinEventLog:Security', False),
		('WinEventLog:Microsoft-Windows-Sysmon/Operational', False),
		('XmlWinEventLog:WEC-Sysmon', False),
	])
	def test_the_source_it_applies_to(self, source, applies):
		assert b.Stanza(SYSMON, {}).matches(source) is applies


class TestAgainstTheAddOnsExtractions:
	@pytest.mark.parametrize('name', sorted(CASES))
	def test_compact_gets_the_raw_events_values(self, name):
		code, field, value = CASES[name]
		raw, cx = raw_fields(raw_text(code, field, value)), compact(code, field, value)
		assert dict((f, cx.get(f)) for f in HASHES) == dict((f, raw.get(f)) for f in HASHES)

	def test_the_values_measured_on_the_trial(self):
		# allfields_20261213_014158.md, sysmon9: the raw MD5 and SHA256 of record 19690696 that the compact event lacked.
		value = 'MD5=EEB7A2162E4DBE32B56BEB84658483AE,SHA256=A9A4FD9C1BB7C5CF8F77F761CAE60F4AC4AFB8DAEEBB46B3AD6983D5E599CDC1'
		cx = compact('1', 'Hashes', value)
		assert cx['MD5'] == 'EEB7A2162E4DBE32B56BEB84658483AE'
		assert cx['SHA256'] == 'A9A4FD9C1BB7C5CF8F77F761CAE60F4AC4AFB8DAEEBB46B3AD6983D5E599CDC1'
		assert 'IMPHASH' not in cx

	def test_a_value_the_event_already_has_is_kept(self):
		event = {'tenx_sourcetype': 'XmlWinEventLog', 'MD5': MD5, 'Hashes': 'MD5=' + 'B' * 32, '_raw': 'text'}
		Model().run('eval ' + evals(), [event])
		assert event['MD5'] == MD5

	def test_an_event_without_hashes_gets_none(self):
		event = {'tenx_sourcetype': 'XmlWinEventLog', 'EventCode': '3', '_raw': '~h,1'}
		Model().run('eval ' + evals(), [event])
		assert not set(event) & set(HASHES)


class TestOnARawEvent:
	def test_each_returns_the_raw_events_own_value(self):
		event = {'MD5': MD5, 'SHA256': SHA256, 'Hashes': 'MD5=%s,SHA256=%s' % ('C' * 32, 'D' * 64), '_raw': 'text'}
		Model().run('eval ' + evals(), [event])
		assert (event['MD5'], event['SHA256']) == (MD5, SHA256)
		assert 'SHA1' not in event and 'IMPHASH' not in event

	def test_a_raw_event_the_add_on_gave_no_hash_gets_none(self):
		event = {'Hashes': 'MD5=' + MD5, '_raw': 'text'}
		Model().run('eval ' + evals(), [event])
		assert 'MD5' not in event
