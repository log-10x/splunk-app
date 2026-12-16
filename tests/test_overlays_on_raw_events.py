"""
The search-time settings of the Windows Security, Sysmon and Splunk Stream stanzas in props.conf, as they meet a raw
event of those sources: each calculated field returns a raw event's own value, each extraction reads only fields that
a raw event gets later in Splunk's order or matches only a labelled event's text, and the settings left that can act on a raw event are the four aliases.
"""
import configparser
import os
import re

import pytest

APP = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'tenx-for-splunk'))
WINDOWS = 'source::XmlWinEventLog:Security'
CLASSIC = 'source::WinEventLog:Security'
STREAM = 'source::stream:*'
SYSMON = 'source::XmlWinEventLog:Microsoft-Windows-Sysmon/Operational'
OVERLAYS = (WINDOWS, CLASSIC, STREAM, SYSMON)

# The first extraction classes that apply to source WinEventLog:Security: Splunk Enterprise 10.2.2
# etc/system/default/props.conf [source::WinEventLog...] REPORT-MESSAGE, and Splunk_TA_windows 12.0.0
# default/props.conf, whose [source::(WMI:WinEventLog|WinEventLog)...] REPORT-0MESSAGE gives Caller_Domain,
# Client_Domain and Account_Domain, and whose REPORT-subject_fields gives Subject_Security_ID.
LATER_CLASSES = ('MESSAGE', '0MESSAGE', '0dest_for_windows_security', '0dest_for_windows_security_4798',
	'0group_change_groupname', '0privilege_for_windows_security_xml', 'Subject_Security_ID_as_src', 'subject_fields',
	'src_nt_domain_for_windows_security')
EXTRACTED_ON_RAW = {'Caller_Domain', 'Client_Domain', 'Account_Domain', 'Subject_Security_ID'}
# A raw event's text never starts with a labelled event's ~(, nor with a space. A rule that reads every pair of a
# labelled event starts each match where the last one ended (\G), which for the first match is the start of the text,
# and needs a space there.
LABELLED = '\\A~\\('
EACH_PAIR = re.compile(r'\(\?:\\A~\\\([^|]*\|\\G\)(?:\(\?> | )')

# The settings that act on a raw event of their source as on a compact one (README, Sources and Routes).
ALIASES = {(WINDOWS, 'FIELDALIAS-tenx_dest'), (CLASSIC, 'FIELDALIAS-tenx_dest'), (STREAM, 'FIELDALIAS-tenx_src_dest'),
	(SYSMON, 'FIELDALIAS-tenx_eventtype')}


def conf(name):
	parser = configparser.RawConfigParser(strict=True, interpolation=None)
	parser.optionxform = str
	with open(os.path.join(APP, 'default', name), encoding='utf-8') as f:
		parser.read_file(f)
	return parser


def reads_only_labelled(transforms, t):
	regex = transforms.get(t, 'REGEX')
	return transforms.get(t, 'SOURCE_KEY', fallback='_raw') == '_raw' and (
		regex.startswith(LABELLED) or EACH_PAIR.match(regex) is not None)


def settings(prefix):
	props = conf('props.conf')
	return [(stanza, key, value) for stanza in OVERLAYS for key, value in props.items(stanza) if key.startswith(prefix)]


class TestCalculatedFields:
	def test_each_returns_the_fields_own_value_without_tenx_sourcetype(self):
		evals = settings('EVAL-')
		assert evals
		for stanza, key, value in evals:
			field = key[len('EVAL-'):]
			assert value.startswith('if(isnull(tenx_sourcetype), %s, ' % field), (stanza, key)


class TestExtractions:
	def test_each_class_sorts_before_splunks_and_the_add_ons_first_extractions(self):
		transforms = conf('transforms.conf')
		reports = settings('REPORT-')
		assert reports
		for stanza, key, value in reports:
			if all(reads_only_labelled(transforms, t.strip()) for t in value.split(',')):
				continue
			cls = key[len('REPORT-'):]
			assert all(cls < later for later in LATER_CLASSES), cls

	def test_each_transform_reads_a_field_that_a_raw_event_gets_only_from_those_extractions(self):
		transforms = conf('transforms.conf')
		named = [t.strip() for _, _, value in settings('REPORT-') for t in value.split(',')]
		assert named
		for t in named:
			if reads_only_labelled(transforms, t):
				continue
			assert transforms.get(t, 'SOURCE_KEY', fallback='_raw') in EXTRACTED_ON_RAW, t

	def test_a_transform_that_reads_the_event_text_matches_only_a_labelled_event(self):
		transforms = conf('transforms.conf')
		named = [t.strip() for _, _, value in settings('REPORT-') for t in value.split(',')]
		text = [t for t in named if transforms.get(t, 'SOURCE_KEY', fallback='_raw') == '_raw']
		assert text and all(reads_only_labelled(transforms, t) for t in text)

	def test_no_inline_extraction_reads_the_event_text(self):
		assert settings('EXTRACT-') == []


class TestWhatActsOnARawEvent:
	def test_every_setting_is_a_guarded_calculated_field_an_early_extraction_or_one_of_the_aliases(self):
		props = conf('props.conf')
		other = [(stanza, key) for stanza in OVERLAYS for key in props.options(stanza)
				 if not key.startswith(('EVAL-', 'REPORT-')) and (stanza, key) not in ALIASES]
		assert other == []

	@pytest.mark.parametrize('stanza, key', sorted(ALIASES))
	def test_the_aliases_set_only_a_field_without_a_value(self, stanza, key):
		pairs = re.findall(r'(\S+)\s+(AS|ASNEW)\s+(\S+)', conf('props.conf').get(stanza, key))
		assert pairs and all(mode == 'ASNEW' for _, mode, _ in pairs)

	def test_the_readme_names_each_alias_as_acting_on_raw_events(self):
		with open(os.path.join(APP, 'README.md'), encoding='utf-8') as f:
			readme = f.read()
		section = readme[readme.index('### Sources and Routes'):]
		section = section[:section.index('\n### ', 1)]
		for stanza, key in ALIASES:
			assert re.search(r'^\| `%s` \| `%s' % (re.escape(stanza), re.escape(key)), section, re.M), (stanza, key)
