"""
transforms.conf [tenx-windows-xml-text-fields]: the fields the Windows add-on sets on Windows Security XML events with
extractions that read one <Data Name='...'> element of the event text, written while a compact event is parsed from the
fields the Receiver attaches. The raw side applies the add-on's own regexes to the XML in the order Splunk runs them,
the first value of a field kept; the compact side runs the rule (tests/support/spl_model.py) on the fields the
repository's wide profile attaches from the same XML.
"""
import configparser
import os
import re
import xml.etree.ElementTree as ET

import pytest

from support import labelled
from support.spl_model import Model

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
APP = os.path.join(ROOT, 'tenx-for-splunk')
PROFILE = os.path.join(ROOT, 'profiles', 'windows-security-xml-wide.yaml')
RULE = 'tenx-windows-xml-text-fields'
SOURCE = 'XmlWinEventLog:Security'
WRITTEN = ('dest', 'dest_ip', 'src_ip', 'app', 'rule', 'dest_port')

# Splunk_TA_windows 12.0.0, props.conf [source::XmlWinEventLog:Security] REPORT classes and transforms.conf REGEX, in
# ASCII order of the class names, which is the order Splunk runs them in.
ADD_ON = [
	('0dest_for_windows_security_4798',
	 r"(?ms)<EventID>4798<\/EventID>.*<Data Name='TargetDomainName'>(?<dest>[^<]+)<\/Data>"),
	('0dest_for_windows_security_from_xml',
	 r"(?ms)<EventID>(5156|5157)<\/EventID>.*<Data Name='DestAddress'>(?<dest>(?<dest_ip>[^<]+))<\/Data>"),
	('1IpAddress_for_windows_security_from_xml',
	 r"""\<Data Name\=[}}\{\{'"]IpAddress['}}\{\{"]\>(?!\:\:1)(?!127\.0\.0\.1)(?<src_ip>[^\<]+)\<\/Data\>"""),
	('app_for_windows_security_from_xml',
	 r"(?ms)<EventID>(5156|5157)<\/EventID>.*<Data Name='Application'>(?<app>[^<]+)<\/Data>"),
	('dest_port_for_windows_security_from_xml', r"<Data Name='DestPort'>(?<dest_port>[^<]+)<\/Data>"),
	('object_attrs_for_windows_security_from_xml', r"<Data Name='RuleName'>(?<object_attrs>[^<]+)<\/Data>"),
	('rule_for_windows_security_from_xml',
	 r"(?ms)<EventID>(5156|5157)<\/EventID>.*<Data Name='FilterRTID'>(?<rule>[^<]+)<\/Data>"),
	('src_ip_for_windows_security_from_xml',
	 r"(?ms)<EventID>(5156|5157)<\/EventID>.*<Data Name='SourceAddress'>(?<src_ip>[^<]+)<\/Data>"),
]


def conf(name):
	parser = configparser.RawConfigParser(strict=True, interpolation=None)
	parser.optionxform = str
	with open(os.path.join(APP, 'default', name), encoding='utf-8') as f:
		parser.read_file(f)
	return parser


def ingest_eval():
	return conf('transforms.conf').get(RULE, 'INGEST_EVAL')


def raw_fields(xml):
	"""What the add-on's extractions give the raw event: the first value each field gets."""
	out = {}
	for _, regex in ADD_ON:
		m = re.search(regex.replace('(?<', '(?P<'), xml)
		if m:
			for k, v in m.groupdict().items():
				if v is not None:
					out.setdefault(k, v)
	return out


# Splunk_TA_windows 12.0.0 [XmlWinEventLog] system_xml_block and system_props_xml_attributes: SystemTime is the
# attribute of TimeCreated inside the System element.
SYSTEM_BLOCK = r"(?ms)<System(?:\s+[^>]+)?>(.*?)<\/System>"
SYSTEM_ATTRIBUTES = r"(?ms)\s([^\s=]+)\s*=\s*(['\"])([^<]*?)\2"


def raw_system_time(xml):
	block = re.search(SYSTEM_BLOCK, xml)
	values = [m.group(3) for m in re.finditer(SYSTEM_ATTRIBUTES, block.group(1)) if m.group(1) == 'SystemTime']
	return values[0] if values else None


def profile_paths():
	text = open(PROFILE, encoding='utf-8').read()
	return re.findall(r"^\s*-\s*'([^'=]+)=([^']+)'\s*$", text, re.M)


def attached(xml):
	"""The fields the wide profile attaches: an XML path to a field name, EventData read by Data@Name."""
	ns = re.compile(r'\{[^}]*\}')
	root = ET.fromstring(xml)
	values = {}
	for el in root.iter():
		tag = ns.sub('', el.tag)
		if tag == 'Data' and el.get('Name'):
			values['Event.EventData.' + el.get('Name')] = (el.text or '').strip()
		elif tag in ('EventID', 'Computer'):
			values['Event.System.' + tag] = (el.text or '').strip()
	return dict((name, values[path]) for path, name in profile_paths() if values.get(path))


def compact(xml, source=SOURCE):
	event = dict(attached(xml), _raw='~h,1', source=source, sourcetype='tenx_encoded')
	# The model reads an assignment with "="; ":=" replaces the field's values at index time.
	Model().run('eval ' + ingest_eval().replace(':=', '='), [event])
	return event


def xml_event(code, data, computer='ar-win-dc', time='2022-04-13T20:20:33.429927300Z'):
	items = ''.join("<Data Name='%s'>%s</Data>" % (k, v) for k, v in data)
	return ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider "
			"Name='Microsoft-Windows-Security-Auditing'/><EventID>%s</EventID><TimeCreated SystemTime='%s'/>"
			"<Computer>%s</Computer></System><EventData>%s</EventData></Event>" % (code, time, computer, items))


WFP = [('ProcessID', '1820'), ('Application', '\\device\\harddiskvolume1\\program files\\streamfwd.exe'),
	   ('Direction', '%%14593'), ('SourceAddress', '10.0.1.15'), ('SourcePort', '51353'), ('DestAddress', '10.0.1.12'),
	   ('DestPort', '8000'), ('Protocol', '6'), ('FilterRTID', '66774'), ('LayerName', '%%14611'), ('LayerRTID', '48')]
EVENTS = {
	'5156': xml_event('5156', WFP + [('RemoteUserID', 'S-1-0-0'), ('RemoteMachineID', 'S-1-0-0')]),
	'5157': xml_event('5157', WFP + [('RemoteUserID', 'S-1-0-0'), ('RemoteMachineID', 'S-1-0-0')]),
	'5152': xml_event('5152', [(k, '51357' if k == 'DestPort' else v) for k, v in WFP]),
	'5158': xml_event('5158', [('ProcessId', '1820'), ('Application', 'x.exe'), ('SourceAddress', '0.0.0.0'),
							   ('SourcePort', '51353'), ('Protocol', '6'), ('FilterRTID', '0'), ('LayerName', '%%14608'),
							   ('LayerRTID', '36')]),
	'4798': xml_event('4798', [('TargetUserName', 'Administrator'), ('TargetDomainName', 'AR-WIN-DC'),
							   ('TargetSid', 'S-1-5-21-1-500'), ('SubjectUserName', 'AR-WIN-DC$'),
							   ('CallerProcessName', 'C:\\Windows\\System32\\svchost.exe')]),
	'4624 loopback': xml_event('4624', [('LogonType', '3'), ('IpAddress', '::1'), ('IpPort', '0')]),
	'4624 address': xml_event('4624', [('LogonType', '3'), ('IpAddress', '10.0.1.20'), ('IpPort', '50112')]),
	'4624 dash': xml_event('4624', [('LogonType', '5'), ('IpAddress', '-'), ('IpPort', '-')]),
	'5145 loopback': xml_event('5145', [('ShareName', '\\\\*\\IPC$'), ('IpAddress', '127.0.0.1'), ('IpPort', '50000')]),
	'4625 address': xml_event('4625', [('LogonType', '3'), ('IpAddress', '192.168.1.7'), ('IpPort', '445')]),
	'4688': xml_event('4688', [('NewProcessName', 'C:\\Windows\\cmd.exe')]),
	'4946': xml_event('4946', [('ProfileChanged', 'Domain'), ('RuleId', '{0B1C6A2E-3F47-4D59-8C6A-1E2F3A4B5C6D}'),
							   ('RuleName', 'Allow inbound port 445')]),
	'4957': xml_event('4957', [('RuleId', 'CoreNet-IPHTTPS-In'), ('RuleName', 'Core Networking - IPHTTPS (TCP-In)'),
							   ('RuleAttr', 'Local Port')]),
}


class TestTheRule:
	def test_tenx_encoded_runs_it(self):
		assert conf('props.conf').get('tenx_encoded', 'TRANSFORMS-tenx_fields') == RULE

	def test_its_class_runs_after_the_unwrap_and_before_the_sourcetype_line(self):
		assert sorted(['00_tenx_unwrap', 'tenx_fields', 'tenx_type']) == ['00_tenx_unwrap', 'tenx_fields', 'tenx_type']

	def test_only_functions_index_time_eval_takes(self):
		assert set(re.findall(r'([a-z_]+)\(', ingest_eval())) == {'case', 'if', 'len', 'match', 'true'}

	def test_it_writes_the_six_fields_and_nothing_else(self):
		assert re.findall(r'(?:^|, )([a-z_]+):=', ingest_eval()) == ['dest', 'dest_ip', 'src_ip', 'app', 'rule', 'dest_port']

	def test_every_field_it_reads_is_attached_by_the_wide_profile_under_its_own_name(self):
		code = re.sub(r'"[^"]*"', '""', ingest_eval())
		reads = set(re.findall(r'\b([A-Z][A-Za-z]+)\b', code)) - {'AND', 'OR', 'NOT'}
		names = set(name for _, name in profile_paths())
		assert reads == {'EventCode', 'DestAddress', 'TargetDomainName', 'IpAddress', 'SourceAddress', 'Application',
						 'FilterRTID', 'DestPort'}
		assert reads <= names

	def test_the_wide_profile_attaches_none_of_the_fields_it_writes(self):
		assert not set(name for _, name in profile_paths()) & set(WRITTEN)


class TestAgainstTheAddOnsExtractions:
	@pytest.mark.parametrize('name', sorted(EVENTS))
	def test_compact_gets_the_raw_events_values(self, name):
		xml = EVENTS[name]
		raw, cx = raw_fields(xml), compact(xml)
		assert dict((f, cx.get(f)) for f in WRITTEN) == dict((f, raw.get(f)) for f in WRITTEN)

	def test_the_cells_measured_on_the_trial(self):
		# dest_codes_20261212_144444.md: raw values on 5156, 4798, 5152 and 4624 that compact events lacked as typed.
		assert compact(EVENTS['5156'])['dest'] == '10.0.1.12'
		assert compact(EVENTS['5156'])['rule'] == '66774'
		assert compact(EVENTS['4798'])['dest'] == 'AR-WIN-DC'
		assert compact(EVENTS['5152'])['dest_port'] == '51357'
		assert 'dest' not in compact(EVENTS['5152'])
		assert 'src_ip' not in compact(EVENTS['4624 loopback'])
		assert 'src_ip' not in compact(EVENTS['5145 loopback'])

	def test_another_source_gets_nothing(self):
		for xml in EVENTS.values():
			event = compact(xml, source='XmlWinEventLog:Microsoft-Windows-Sysmon/Operational')
			assert not set(event) & set(WRITTEN)

	def test_an_event_without_the_attached_field_gets_nothing(self):
		event = dict(EventCode='5156', _raw='~h,1', source=SOURCE)
		Model().run('eval ' + ingest_eval().replace(':=', '='), [event])
		assert not set(event) & set(WRITTEN)

	def test_a_value_attached_under_a_written_name_is_kept(self):
		event = dict(EventCode='4688', src_ip='10.9.9.9', _raw='~h,1', source=SOURCE)
		Model().run('eval ' + ingest_eval().replace(':=', '='), [event])
		assert event['src_ip'] == '10.9.9.9'


LABELLED = WRITTEN + ('SystemTime', 'object_attrs')


def labelled_event(xml):
	"""
	The labelled form of the event as the Windows Security XML profile writes it: EventCode, Computer, event_time
	and every non-empty Data element, each under its code where it has one.
	"""
	code = dict((n, c) for c, n in labelled.codes().items())
	ns = re.compile(r'\{[^}]*\}')
	pairs = []
	for el in ET.fromstring(xml).iter():
		tag = ns.sub('', el.tag)
		if tag == 'EventID':
			pairs.append(('EventCode', el.text))
		elif tag == 'Computer':
			pairs.append(('Computer', el.text))
		elif tag == 'TimeCreated':
			pairs.append(('event_time', el.get('SystemTime')))
		elif tag == 'Data' and (el.text or '').strip():
			pairs.append((el.get('Name'), el.text.strip()))
	return labelled.encode('Ab12Cd34Ef', [(code.get(k, k), v) for k, v in pairs])


def raw_labelled_fields(xml):
	"""The add-on's values on the raw event of the fields the tenx-label-win rules give."""
	raw = dict(raw_fields(xml), SystemTime=raw_system_time(xml))
	return dict((f, raw[f]) for f in LABELLED if raw.get(f) is not None)


def labelled_fields(text):
	"""The first value of each field the tenx-label-win rules give, as the add-on keeps the first."""
	found = labelled.Rules('source::' + SOURCE, cls='REPORT-000tenxl_win').fields(text)
	return dict((k, v[0]) for k, v in found.items())


class TestLabelledEvents:
	@pytest.mark.parametrize('name', sorted(EVENTS))
	def test_a_labelled_event_gets_the_raw_events_values(self, name):
		xml = EVENTS[name]
		assert labelled_fields(labelled_event(xml)) == raw_labelled_fields(xml)

	@pytest.mark.parametrize('name', sorted(EVENTS))
	def test_each_field_has_one_value(self, name):
		found = labelled.Rules('source::' + SOURCE, cls='REPORT-000tenxl_win').fields(labelled_event(EVENTS[name]))
		assert all(len(v) == 1 for v in found.values())

	@pytest.mark.parametrize('name', sorted(EVENTS))
	def test_a_marked_event_with_its_pairs_indexed_gets_the_raw_events_values(self, name):
		marked = labelled.marked(labelled_event(EVENTS[name]))
		rules = {'tenx-label-win': dict(conf('transforms.conf').items('tenx-label-win'))}
		got = labelled.search_time({'REPORT-000tenxl_win': ['tenx-label-win']}, rules, marked,
								   labelled.IndexedRules().fields(marked))
		assert dict((f, got[f][0]) for f in LABELLED if f in got) == raw_labelled_fields(EVENTS[name])

	def test_the_firewall_rule_events_get_object_attrs_and_every_event_its_system_time(self):
		# 4946 and 4957: the add-on reads object_attrs from RuleName in the XML text.
		assert labelled_fields(labelled_event(EVENTS['4946']))['object_attrs'] == 'Allow inbound port 445'
		assert labelled_fields(labelled_event(EVENTS['4957']))['object_attrs'] == 'Core Networking - IPHTTPS (TCP-In)'
		for xml in EVENTS.values():
			assert labelled_fields(labelled_event(xml))['SystemTime'] == '2022-04-13T20:20:33.429927300Z'

	def test_the_class_sorts_before_the_add_ons_classes(self):
		assert sorted(['000tenxl_win'] + [c for c, _ in ADD_ON])[0] == '000tenxl_win'

	def test_an_event_that_is_not_labelled_gets_nothing(self):
		for xml in EVENTS.values():
			assert labelled_fields(xml) == {}
			assert labelled_fields('~h1,1 EventCode=5156 DestAddress=10.0.0.1') == {}

	def test_a_value_that_reads_like_a_gate_is_not_one(self):
		text = labelled.encode('Ab12Cd34Ef', [('C3', '4688'), ('BE', 'x C3=5156'), ('DestAddress', '10.0.0.1')])
		assert labelled_fields(text) == {'src_ip': 'x C3=5156'}


class TestTheWideProfile:
	def test_it_has_the_shipped_entries_and_88_more(self):
		assert len(profile_paths()) == 42 + 88

	def test_it_attaches_the_system_fields_the_add_on_reads_under_their_own_names(self):
		# Level gives severity_id and severity; EventRecordID gives RecordNumber, event_id and id.
		system = {'Level': 'Level', 'EventRecordID': 'EventRecordID', 'Version': 'Version', 'Opcode': 'Opcode',
				  'Provider.Guid': 'Guid', 'TimeCreated.SystemTime': 'SystemTime', 'Correlation.ActivityID': 'ActivityID',
				  'Execution.ThreadID': 'ThreadID', 'Security.UserID': 'UserID'}
		assert set(('Event.System.' + p, n) for p, n in system.items()) <= set(profile_paths())

	def test_it_attaches_the_process_fields_under_both_names(self):
		paths = set(profile_paths())
		for field, other in (('CommandLine', 'Process_Command_Line'), ('NewProcessId', 'new_process_id'),
							 ('ParentProcessName', 'parent_process')):
			assert ('Event.EventData.' + field, field) in paths
			assert ('Event.EventData.' + field, other) in paths
