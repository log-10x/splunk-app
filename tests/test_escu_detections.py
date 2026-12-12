"""
The compile hook on Splunk's ESCU detections over Windows Security events (support/escu_detections.json:
the text each detection was sent to /tenx-alert as on Splunk Cloud 10.8, keyed by its number in that run).
The searches are those of Splunk's security_content repository (Apache License 2.0), each with its
source macro written out as an index and a sourcetype.

The grammar reads the shapes these detections are written in: an IN list spread over lines, with spaces
before its closing parenthesis, a trailing comma or no space before its opening one; an unquoted field
value holding a backslash; a quoted value holding escaped quotes; and a ``` comment among the terms.
"""
import json
import os

import pytest

import tenx_search_builder
import tenx_spl_parser
from tenx_alert_compiler import TenxAlertCompiler, AlertStrategy

from support.local_search_manager import LocalSearchManager, CsvTemplateStore

FIXTURE = os.path.join(os.path.dirname(__file__), 'support', 'escu_detections.json')
DETECTIONS = json.load(open(FIXTURE))

# The detections whose leading field filters are written in the shapes above.
FILTER_SHAPES = (28, 32, 34, 37, 39, 54, 55, 56, 57, 58, 61, 62, 66, 67, 72, 73, 82, 86, 87)


def config():
	return {
		'tenx_source_types': ['XmlWinEventLog'],
		'tenx_sources': [],
		'dml_source_type': 'tenx_dml_pure',
		'timestamp_placeholder': '__TENX_TS__',
		'variable_separator': '$',
		'tenx_extraction_name': 'REPORT-tenx',
		'tenx_extraction': 'tenx-hash-vars-extraction',
	}


def compiler():
	manager = LocalSearchManager(CsvTemplateStore([('h1', 'An account was changed $')]))
	builder = tenx_search_builder.TenxSearchBuilder(server_connection=None, tenx_config=config(), search_manager=manager)
	return TenxAlertCompiler(builder)


def sent(n):
	return DETECTIONS[str(n)]['sent']


def leading(n):
	"""The detection's first search command, as the grammar reads it."""
	import tenx_search_report
	return 'search ' + tenx_search_report.split_commands(sent(n))[0]


def children(text):
	tree = tenx_spl_parser.TenxSearchAstNodeFactory().build(tenx_spl_parser.spl_grammar.parse(text))
	return [(child.search_node_type.name, child.text) for child in tree.children]


class TestFilterShapesCompile:
	@pytest.mark.parametrize('n', FILTER_SHAPES)
	def test_compiles_native(self, n):
		result = compiler().compile(sent(n))
		assert result.strategy == AlertStrategy.NATIVE, (n, result.reason)
		assert '`tenx-inflate`' in result.compiled_search

	@pytest.mark.parametrize('n', FILTER_SHAPES)
	def test_every_field_condition_is_applied_after_expansion_as_written(self, n):
		# The field conditions go to the search after expansion as the detection wrote them, so they keep
		# Splunk's own meaning there.
		c = compiler()
		build = c.builder.build(sent(n))
		after = build.resolved.split('`tenx-inflate`', 1)[1]
		assert build.field_terms
		for term in build.field_terms:
			assert term in after


class TestConstructs:
	def test_in_list_closed_after_a_line_break(self):
		# 28 Windows AD User Suspicious UPN Change: `"%%1793"\n)`
		assert ('FIELD', 'NOT UserPrincipalName IN (\n    "-",\n    "",\n    "*@*",\n    "%%1793"\n)') in children(leading(28))

	def test_in_list_with_a_trailing_comma(self):
		# 37 Windows Non Browser Process Access Browser Cache Dir: `"*:\\Users\\*\\AppData\\Local\\*",\n)`
		texts = [text for _, text in children(leading(37))]
		assert any(text.endswith('"*:\\\\Users\\\\*\\\\AppData\\\\Local\\\\*",\n)') for text in texts)

	def test_in_list_with_no_space_before_its_parenthesis(self):
		# 62 Windows Unusual Intelliform Storage Registry Access: `ProcessName IN("C:\\Program Files...`
		kinds = children(leading(62))
		assert kinds[3][0] == 'FIELD' and kinds[3][1].startswith('NOT (ProcessName IN("C:\\\\Program Files')

	def test_unquoted_value_with_a_backslash(self):
		# 32 SAM Database File Access Attempt, 67 ConnectWise ScreenConnect, 86 Discord LevelDB
		assert ('FIELD', 'ProcessName!=*\\\\dllhost.exe') in children(leading(32))
		assert ('FIELD', 'ProcessName=*\\\\ScreenConnect.Service.exe') in children(leading(67))
		assert ('FIELD', 'process_name != *\\\\discord.exe') in children(leading(86))

	def test_unquoted_value_with_a_backslash_inside_an_in_list(self):
		# 66 Windows Query Registry Browser List Application: `*:\\Windows\\WinSxS\\*` among quoted values
		assert any(kind == 'FIELD' and '*:\\\\Windows\\\\WinSxS\\\\*,' in text for kind, text in children(leading(66)))

	def test_comment_among_the_terms(self):
		# 55 Network Share Discovery Via Dir Command: a ``` comment after the IN list
		result = compiler().compile(sent(55))
		assert result.strategy == AlertStrategy.NATIVE
		assert 'We select only read-related operations' not in result.compiled_search.split('| eval AccessMask_')[0]

	def test_escaped_quote_inside_a_quoted_value(self):
		assert children('search a="x\\"y" b') == [('FIELD', 'a="x\\"y"'), ('INDEX', 'b')]

	def test_tab_and_line_breaks_separate_terms(self):
		assert children('search a\tb\r\nc') == [('INDEX', 'a'), ('INDEX', 'b'), ('INDEX', 'c')]


class TestStillFlagged:
	def test_unquoted_keyword_with_a_backslash_is_not_compiled(self):
		# A keyword is cut into pieces for the prefilter; a backslash in an unquoted one is not read, so the
		# search is still passed through flagged rather than compiled.
		result = compiler().compile('index=m sourcetype=XmlWinEventLog C:\\\\Windows\\\\x.exe')
		assert result.strategy == AlertStrategy.PASSTHROUGH and result.needs_review

	def test_unclosed_in_list_is_not_compiled(self):
		result = compiler().compile('index=m sourcetype=XmlWinEventLog a IN ("x", "y"')
		assert result.strategy == AlertStrategy.PASSTHROUGH and result.needs_review


# The source macro as the measurement defined it on the stack (measure/run_dets.py source_definition), and as
# ESCU ships it (the `wineventlog_security` stanza of security_content's macros).
STACK_SOURCE = ('index=m_det_10x (eventtype="wineventlog_security" OR Channel="security" OR '
	'source="XmlWinEventLog:Security" OR source="WinEventLog:Security")')
ESCU_SOURCE = ('eventtype="wineventlog_security" OR Channel="security" OR source="XmlWinEventLog:Security" OR '
	'source="WinEventLog:Security"')


def compiler_with(macros, coverage=None, strict=False):
	c = compiler()
	manager = c.builder.search_manager
	manager.macros = macros
	manager.strict_macros = strict
	if coverage is not None:
		import tenx_util
		c.builder.tenx_config[tenx_util.REPLAY_COVERAGE] = coverage
	return c


def unquote(text):
	import re
	return re.sub(r'\\(.)', r'\1', text)


class TestNestedSearches:
	"""
	A detection that runs the source macro again in a subsearch (join) or a map search read compact events
	there unexpanded: 0 rows against 5 for #77, and the 4624 fields of #52, #70, #81 and #85 missing.
	"""

	def nested(self, n):
		return compiler_with({None: {'wineventlog_security': STACK_SOURCE}}).compile(sent(n))

	def test_join_subsearch_is_compiled(self):
		# 77 Windows Steal Authentication Certificates - ESC1 Authentication
		result = self.nested(77)
		join = result.compiled_search.split('| join user [', 1)[1]
		assert join.lstrip().startswith('search index=m_det_10x ((eventtype="wineventlog_security"')
		assert 'OR sourcetype=XmlWinEventLog)' in join.split('|', 1)[0]
		assert '`tenx-inflate`' in join
		assert '| search EventCode=4768 CertThumbprint=* (eventtype="wineventlog_security"' in join
		assert join.split(']', 1)[0].rstrip().endswith('| fields auth_src, auth_dest, user')

	@pytest.mark.parametrize('n', (52, 70, 81, 85))
	def test_map_search_is_compiled(self, n):
		result = self.nested(n)
		assert result.strategy == AlertStrategy.NATIVE
		inner = unquote(tenx_search_builder.MAP_SEARCH.search(result.compiled_search).group(1))
		assert inner.startswith('search index=m_det_10x ((eventtype="wineventlog_security"')
		assert '`tenx-inflate`' in inner and '| search EventCode=4624 TargetLogonId=$TargetLogonId$' in inner

	def test_map_search_text_is_escaped_once(self):
		inner = self.nested(52).compiled_search.split('map search="', 1)[1]
		assert 'tenx_passed=if(match(_raw, \\"^~\\")' in inner
		assert 'eval tenx_xml=if(match(_raw, \\"^\\\\s*<\\"), _raw, null())' in inner

	def test_nested_search_on_other_data_is_left_as_written(self):
		text = 'index=m sourcetype=XmlWinEventLog EventCode=1 | join user [ search index=hr sourcetype=csv | fields user ]'
		result = compiler().compile(text)
		assert result.compiled_search.endswith('| join user [ search index=hr sourcetype=csv | fields user ]')

	def test_nested_only_is_native(self):
		text = 'index=hr sourcetype=csv | join user [ search index=m sourcetype=XmlWinEventLog EventCode=4768 ]'
		result = compiler().compile(text)
		assert result.strategy == AlertStrategy.NATIVE
		assert result.compiled_search.startswith('index=hr sourcetype=csv | join user [ search index=m sourcetype=XmlWinEventLog |')

	def test_map_search_whose_prefilter_holds_a_dollar_is_rejected(self):
		c = compiler()
		c.builder.search_manager.store = CsvTemplateStore([('a$b', 'logon from $')])
		result = c.compile('index=m sourcetype=csv | map search="search index=m sourcetype=XmlWinEventLog logon"')
		assert result.strategy == AlertStrategy.REJECTED

	def test_nested_search_splunk_refuses_is_rejected(self):
		c = compiler_with({}, strict=True)
		result = c.compile('index=m sourcetype=XmlWinEventLog EventCode=1 | join user [ search `missing` EventCode=2 ]')
		assert result.strategy == AlertStrategy.REJECTED and "macro 'missing'" in result.reason


class TestSourceMacro:
	"""
	The detection as typed: its source macro is expanded by the parser in the app the detection lives in, and
	the written-out definition is compiled. The macros after the first command stay as written.
	"""

	def typed(self, n):
		return sent(n).replace('index=m_det_10x sourcetype=XmlWinEventLog', '`wineventlog_security`', 1)

	def test_escu_definition_compiles(self):
		c = compiler_with({'DA-ESS-ContentUpdate': {'wineventlog_security': ESCU_SOURCE,
			'security_content_ctime(firstTime)': 'convert ctime(firstTime)'}})
		result = c.compile(self.typed(28), app='DA-ESS-ContentUpdate')
		assert result.strategy == AlertStrategy.NATIVE
		base = result.compiled_search.split(' | ', 1)[0]
		assert base == '(eventtype="wineventlog_security" OR Channel="security" OR source="XmlWinEventLog:Security" ' \
			'OR source="WinEventLog:Security" OR sourcetype=XmlWinEventLog)'
		# applied again after expansion as written; OR binds tighter than the implicit AND
		after = result.compiled_search.split('`tenx-inflate`', 1)[1].split('| where')[0]
		assert after.rstrip().endswith('eventtype="wineventlog_security" OR Channel="security" OR '
			'source="XmlWinEventLog:Security" OR source="WinEventLog:Security"')
		# the commands after the first are kept as written
		assert '| `security_content_ctime(firstTime)`' in result.compiled_search
		assert result.compiled_search.endswith('| `windows_ad_user_suspicious_upn_change_filter`')

	def test_macro_is_read_in_the_detection_app(self):
		c = compiler_with({'DA-ESS-ContentUpdate': {'wineventlog_security': ESCU_SOURCE}}, strict=True)
		assert c.compile(self.typed(28), app='DA-ESS-ContentUpdate').strategy == AlertStrategy.NATIVE
		assert c.compile(self.typed(28), app='tenx-for-splunk').strategy == AlertStrategy.REJECTED

	def test_stack_definition_compiles(self):
		c = compiler_with({None: {'wineventlog_security': STACK_SOURCE}})
		result = c.compile(self.typed(32))
		assert result.compiled_search.startswith('index=m_det_10x ((eventtype="wineventlog_security" OR Channel="security" '
			'OR source="XmlWinEventLog:Security" OR source="WinEventLog:Security") OR sourcetype=XmlWinEventLog)')

	def test_definition_naming_the_sourcetype(self):
		# eventtype=wineventlog_security OR index=main sourcetype=XmlWinEventLog, as a macro writes it out
		c = compiler_with({None: {'src': 'eventtype=wineventlog_security OR index=main sourcetype=XmlWinEventLog'}})
		result = c.compile('`src` EventCode=4624')
		assert result.strategy == AlertStrategy.NATIVE
		assert result.compiled_search.startswith(
			'sourcetype=XmlWinEventLog (eventtype=wineventlog_security OR index=main OR sourcetype=XmlWinEventLog)')
		assert result.compiled_search.endswith('| search EventCode=4624 eventtype=wineventlog_security OR index=main')

	def test_event_type_with_nothing_to_replay_it_is_rejected(self):
		# With no compact event carrying its original sourcetype there is no replay step, and nothing gives an
		# expanded event its event types.
		c = compiler_with({None: {'wineventlog_security': ESCU_SOURCE}}, coverage={})
		assert c.compile(self.typed(28)).strategy == AlertStrategy.REJECTED

	def test_selector_on_other_sourcetypes_passes_through(self):
		result = compiler().compile('sourcetype=WinEventLog (eventtype=x OR Channel=security) EventCode=1')
		assert result.strategy == AlertStrategy.PASSTHROUGH and not result.needs_review

	def test_keyword_mixed_into_a_selector_is_still_flagged(self):
		result = compiler().compile('sourcetype=XmlWinEventLog (eventtype=x OR logon)')
		assert result.strategy == AlertStrategy.PASSTHROUGH and result.needs_review


class TestUnion:
	def test_or_of_named_and_unnamed_is_every_value_in_either_order(self):
		assert tenx_spl_parser.union([['a'], []]) is None
		assert tenx_spl_parser.union([[], ['a']]) is None
		assert sorted(tenx_spl_parser.union([['a'], ['b']])) == ['a', 'b']
		assert tenx_spl_parser.union([[], []]) == []


SET_87 = json.load(open(os.path.join(os.path.dirname(__file__), 'support', 'escu_windows_security_87.json')))['detections']
TSTATS = [d for d in SET_87 if d['search'].lstrip().startswith('| tstats')]


class TestDataModelSearches:
	"""A tstats search on a data model reads indexed fields and runs as typed, whatever commands follow it."""

	@pytest.mark.parametrize('n', (1, 6))
	def test_tstats_followed_by_a_search_command_passes_through(self, n):
		# 1 Detect Excessive User Account Lockouts, 6 Detect Excessive Account Lockouts From Endpoint:
		# `... WHERE All_Changes.result="*lock*" ... | search count > 5 | ...`
		search = next(d['search'] for d in SET_87 if d['n'] == n)
		assert '| search count > 5' in search
		result = compiler().compile(search)
		assert result.strategy == AlertStrategy.PASSTHROUGH and not result.needs_review, result.reason
		assert result.compiled_search == search.strip()

	@pytest.mark.parametrize('n', [d['n'] for d in TSTATS])
	def test_every_tstats_detection_of_the_set_passes_through(self, n):
		search = next(d['search'] for d in TSTATS if d['n'] == n)
		result = compiler().compile(search)
		assert result.strategy == AlertStrategy.PASSTHROUGH and not result.needs_review, result.reason

	def test_a_search_command_after_the_first_is_kept_as_written(self):
		build = compiler().builder.build('| tstats count FROM datamodel=Change WHERE x="*lock*" BY user | search count > 5')
		assert build.state == tenx_search_builder.ResolvedState.SUCCESS and not build.engaged
		assert build.resolved.rstrip().endswith('| search count > 5')
