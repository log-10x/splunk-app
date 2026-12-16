"""
transforms.conf [tenx-label-sysmon-registry-value]: RegistryValueType and RegistryValueData on a labelled Sysmon event,
from its Details pair. The raw side applies the Sysmon add-on's own regexes to the XML; the labelled side runs the rule
(tests/support/labelled.py) on the event as the Sysmon profile writes it.
"""
import re
import xml.etree.ElementTree as ET

import pytest

from support import labelled

STANZA = 'source::XmlWinEventLog:Microsoft-Windows-Sysmon/Operational'
CLASS = 'REPORT-000tenxl_sysmon'
FIELDS = ('RegistryValueType', 'RegistryValueData')

# Splunk_TA_microsoft_sysmon 5.0.1, transforms.conf [sysmon-registryvaluedata] and [sysmon-registryvaluetype].
ADD_ON = {
	'RegistryValueData': r"<Data Name='Details'>\w+\s\((.+)\)</Data>",
	'RegistryValueType': r"<Data Name='Details'>(\w+)\s\(.+\)</Data>",
}


def add_on_evals(fields):
	"""
	The add-on's props.conf EVAL-registry_value_data and EVAL-registry_value_type:
	case((EventCode="13" AND isnotnull(RegistryValueData)) OR (EventCode="14" AND EventType="RenameValue"),
	RegistryValueData, EventCode="13", Details) and case(EventCode="13" OR (EventCode="14" AND
	EventType="RenameValue"), "REG_"+RegistryValueType).
	"""
	code, rename = fields.get('EventCode'), fields.get('EventType') == 'RenameValue'
	data, kind = fields.get('RegistryValueData'), fields.get('RegistryValueType')
	out = {}
	if (code == '13' and data is not None) or (code == '14' and rename):
		out['registry_value_data'] = data
	elif code == '13':
		out['registry_value_data'] = fields.get('Details')
	if (code == '13' or (code == '14' and rename)) and kind is not None:
		out['registry_value_type'] = 'REG_' + kind
	return dict((k, v) for k, v in out.items() if v is not None)


def xml_event(code, details, event_type='SetValue'):
	data = [('RuleName', '-'), ('EventType', event_type), ('UtcTime', '2021-03-24 21:50:45.211'),
			('ProcessGuid', '{11111111-2222-3333-4444-555555555555}'), ('ProcessId', '2948'),
			('Image', 'C:\\Windows\\system32\\svchost.exe'),
			('TargetObject', 'HKLM\\System\\CurrentControlSet\\Services\\bam\\Start')]
	if details is not None:
		data.append(('Details', details))
	data.append(('User', 'NT AUTHORITY\\SYSTEM'))
	items = ''.join("<Data Name='%s'>%s</Data>" % (k, v) for k, v in data)
	return ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider "
			"Name='Microsoft-Windows-Sysmon' Guid='{5770385F-C22A-43E0-BF4C-06F5698FFBD9}'/><EventID>%s</EventID>"
			"<Computer>ws01</Computer></System><EventData>%s</EventData></Event>" % (code, items))


def raw_fields(xml):
	out = {'EventCode': re.search(r'<EventID>(\d+)</EventID>', xml).group(1)}
	out.update(re.findall(r"<Data Name='(.*?)'>(.*?)</Data>", xml))
	for name, regex in ADD_ON.items():
		m = re.search(regex, xml)
		if m:
			out[name] = m.group(1)
	return out


def labelled_event(xml):
	"""The labelled form as the Sysmon profile writes it: EventCode and every Data element, under its code where it has one."""
	code = dict((n, c) for c, n in labelled.codes().items())
	root = ET.fromstring(xml)
	pairs = [('EventCode', next(e.text for e in root.iter() if e.tag.endswith('EventID')))]
	pairs += [(e.get('Name'), e.text) for e in root.iter() if e.tag.endswith('Data') and e.text]
	return labelled.encode('Rg12Va34Lu', [(code.get(k, k), v) for k, v in pairs])


def rule_fields(text):
	return labelled.Rules(STANZA, cls=CLASS).fields(text)


def labelled_fields(xml):
	"""The fields the add-on's EVALs read on the labelled event: its pairs, then this rule's fields."""
	text = labelled_event(xml)
	pairs = labelled.Rules('XmlWinEventLog').fields(text)
	out = dict((k, v[0]) for k, v in pairs.items())
	out.update((k, v[0]) for k, v in rule_fields(text).items())
	return out


EVENTS = {
	'13 dword': xml_event('13', 'DWORD (0x00000001)'),
	'13 qword': xml_event('13', 'QWORD (0x00000000-0x00010932)'),
	'13 string with parentheses': xml_event('13', 'C:\\Program Files (x86)\\app\\run.exe'),
	'13 word and parentheses': xml_event('13', 'Hello (world (x))'),
	'13 binary': xml_event('13', 'Binary Data'),
	'13 empty string': xml_event('13', '(Empty)'),
	'14 rename': xml_event('14', None, event_type='RenameValue'),
	'12 create key': xml_event('12', None, event_type='CreateKey'),
}


class TestAgainstTheAddOn:
	@pytest.mark.parametrize('name', sorted(EVENTS))
	def test_a_labelled_event_gets_the_raw_events_values(self, name):
		raw, lab = raw_fields(EVENTS[name]), labelled_fields(EVENTS[name])
		assert dict((f, lab.get(f)) for f in FIELDS) == dict((f, raw.get(f)) for f in FIELDS)

	@pytest.mark.parametrize('name', sorted(EVENTS))
	def test_the_add_ons_evals_give_the_raw_events_values(self, name):
		assert add_on_evals(labelled_fields(EVENTS[name])) == add_on_evals(raw_fields(EVENTS[name]))

	@pytest.mark.parametrize('name', sorted(EVENTS))
	def test_each_field_has_one_value(self, name):
		assert all(len(v) == 1 for v in rule_fields(labelled_event(EVENTS[name])).values())

	@pytest.mark.parametrize('name', sorted(EVENTS))
	def test_a_marked_event_with_its_pairs_indexed_gets_what_the_unmarked_one_gets(self, name):
		text = labelled_event(EVENTS[name])
		marked = labelled.marked(text)
		cls = dict(labelled.conf('props.conf').items(STANZA))[CLASS]
		rules = dict((n, dict(labelled.conf('transforms.conf').items(n))) for n in [x.strip() for x in cls.split(',')])
		got = labelled.search_time({CLASS: list(rules)}, rules, marked, labelled.IndexedRules().fields(marked))
		assert dict((f, got.get(f)) for f in FIELDS) == dict((f, rule_fields(text).get(f)) for f in FIELDS)

	def test_the_cells_measured_on_the_trial(self):
		# 8_sysmon_ad: raw registry_value_data 0x00000001 and registry_value_type REG_DWORD, labelled "DWORD (0x00000001)".
		got = add_on_evals(labelled_fields(EVENTS['13 dword']))
		assert got == {'registry_value_data': '0x00000001', 'registry_value_type': 'REG_DWORD'}
		assert labelled_fields(EVENTS['13 qword'])['RegistryValueData'] == '0x00000000-0x00010932'


class TestOnlyLabelledEvents:
	@pytest.mark.parametrize('name', sorted(EVENTS))
	def test_a_raw_event_or_an_event_sent_whole_gets_nothing(self, name):
		assert rule_fields(EVENTS[name]) == {}

	def test_a_plain_compact_event_gets_nothing(self):
		assert rule_fields('~h1,1 Details="DWORD (0x00000001)"') == {}

	def test_a_value_that_reads_like_a_pair_is_not_one(self):
		text = labelled.encode('Rg12Va34Lu', [('C3', '13'), ('TargetObject', 'x CV="DWORD (0x1)"'), ('CV', 'Binary Data')])
		assert rule_fields(text) == {}

	def test_a_joined_key_that_holds_the_code_is_read(self):
		text = '~(Rg12Va34Lu C3|13 CV+Zz|"DWORD (0x00000002)"'
		assert rule_fields(text) == {'RegistryValueType': ['DWORD'], 'RegistryValueData': ['0x00000002']}


class TestTheRule:
	def test_the_class_sorts_before_the_add_ons_class(self):
		assert sorted([CLASS[len('REPORT-'):], 'sysmon'])[0] == CLASS[len('REPORT-'):]

	def test_details_has_a_code(self):
		assert 'Details' in labelled.codes().values()
