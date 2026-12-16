"""
Tests for tenx_search_report: which saved searches, alerts and dashboard panels change when sources move to compact
events. Every search here is written for the test; none comes from a sample or a customer.
"""
import csv
import io
import json
import os
import re
import ssl
import urllib.error
import urllib.request

import pytest

import tenx_search_report as r

README_PATH = os.path.join(os.path.dirname(__file__), '..', 'tenx-for-splunk', 'README.md')
MOVE = r.Move(['XmlWinEventLog'], ['wineventlog'])


def verdict(search, move=MOVE, kind='report', expanded=None):
	return r.classify(search, move, kind, expanded)


def flat(text):
	return re.sub(r'\s+', ' ', text)


# -------------------------------------------------------------------------------------------
# The README sentences the reasons quote

class TestReadmeQuotes:
	@pytest.mark.parametrize('key', sorted(r.README))
	def test_each_quoted_sentence_is_in_the_readme(self, key):
		with open(README_PATH, encoding='utf-8') as f:
			text = flat(f.read())
		for piece in r.README[key].split(' [...] '):
			assert flat(piece) in text

	def test_reason_names_the_readme(self):
		res = verdict('index=wineventlog NOT Se*Privilege EventCode=4672 | stats count')
		assert 'README: "Outside `NOT`, a wildcard inside a word' in res.reason
		assert 'Under `NOT` through the `tx` macro, these two kinds of word can return fewer' in res.reason


# -------------------------------------------------------------------------------------------
# SPL text

class TestText:
	def test_commands_cut_at_top_level_pipes_only(self):
		parts = r.split_commands('index=a "x | y" [search b | head 1] | eval z=if(a=="|", 1, 0) | stats count')
		assert parts == ['index=a "x | y" [search b | head 1]', 'eval z=if(a=="|", 1, 0)', 'stats count']

	def test_leading_pipe_gives_an_empty_first_command(self):
		assert r.split_commands('| tstats count')[0] == ''

	def test_comments_removed_outside_quotes(self):
		assert r.strip_comments('a ```x | y``` b "```q```"') == 'a   b "```q```"'

	def test_unclosed_comment_runs_to_the_end(self):
		assert r.strip_comments('a ```b').strip() == 'a'

	def test_subsearches_top_level(self):
		assert r.subsearches('a [search b [search c]] "[d]" [| inputlookup e]') == ['search b [search c]', '| inputlookup e']

	def test_chunks_keep_groups_and_spaced_comparisons(self):
		assert r.chunks('index = w (a OR b) NOT c "d e" f= g `m(1)`') == [
			'index = w', '(a OR b)', 'NOT', 'c', '"d e"', 'f= g', '`m(1)`']

	def test_midword_wildcard(self):
		assert r.midword_wildcard('Se*Privilege')
		assert not r.midword_wildcard('*Privilege') and not r.midword_wildcard('Se*') and not r.midword_wildcard('*')
		assert r.midword_wildcard('S*P*e') and not r.midword_wildcard('10.0*14') and not r.midword_wildcard('foo.*.com')


# -------------------------------------------------------------------------------------------
# The edit

class TestEdit:
	def test_index_and_time_before_the_macro_the_rest_after(self):
		e = r.edit_with_macro('index=w sourcetype=X earliest=-24h EventCode=4625 | stats count')
		assert e == 'index=w earliest=-24h `tx` sourcetype=X EventCode=4625 | stats count'

	def test_host_and_source_before(self):
		assert r.edit_with_macro('host=a source="s:1" error') == 'host=a source="s:1" `tx` error'

	def test_index_terms_joined_by_or_go_before_and_a_negated_term_stays_after(self):
		e = r.edit_with_macro('index=a OR index=b NOT host=c x')
		assert e == 'index=a OR index=b `tx` NOT host=c x'

	def test_an_or_group_with_a_word_stays_after(self):
		assert r.edit_with_macro('index=w index=a OR error x') == 'index=w `tx` index=a OR error x'

	def test_search_keyword_kept(self):
		assert r.edit_with_macro('search index=w x') == 'search index=w `tx` x'

	def test_spaced_time_term_moves_whole(self):
		assert r.edit_with_macro('latest = now x') == 'latest = now `tx` x'

	def test_macro_call_stays_after(self):
		assert r.edit_with_macro('index=w `sec` EventCode=1') == 'index=w `tx` `sec` EventCode=1'

	def test_negated_index_stays_after(self):
		assert r.edit_with_macro('index!=w x') == '`tx` index!=w x'

	def test_generating_search_has_no_edit(self):
		assert r.edit_with_macro('| tstats count') is None

	def test_time_term_from_a_macro_moves_into_the_edit(self):
		res = verdict('`win` EventCode=4625 | stats count by user',
			expanded='index=wineventlog earliest=-1d EventCode=4625 | stats count by user')
		assert res.edit == 'search index=wineventlog earliest=-1d `tx` EventCode=4625 | stats count by user'


# -------------------------------------------------------------------------------------------
# Verdicts

class TestVerdicts:
	def test_field_search_needs_tx(self):
		res = verdict('index=wineventlog EventCode=4625 | stats count by user')
		assert res.verdict == r.NEEDS_TX
		assert res.edit == 'index=wineventlog `tx` EventCode=4625 | stats count by user'

	def test_original_sourcetype_needs_tx_and_says_so(self):
		res = verdict('index=wineventlog sourcetype=XmlWinEventLog | stats count')
		assert res.verdict == r.NEEDS_TX and 'tenx_sourcetype' in res.reason

	def test_words_only_need_tx(self):
		res = verdict('index=wineventlog "NULL SID" | stats count by host')
		assert res.verdict == r.NEEDS_TX
		assert res.edit == 'index=wineventlog `tx` "NULL SID" | stats count by host'

	def test_words_with_an_addon_field_later_need_tx(self):
		assert verdict('index=wineventlog Kerberos | stats count by user').verdict == r.NEEDS_TX

	def test_metadata_counts_are_unchanged(self):
		res = verdict('index=wineventlog | stats count by host source')
		assert res.verdict == r.UNCHANGED and res.edit == ''

	def test_events_of_metadata_only_search_need_tx(self):
		assert verdict('index=wineventlog host=dc1').verdict == r.NEEDS_TX

	def test_tag_and_eventtype_need_tx(self):
		assert verdict('index=wineventlog tag=authentication | stats count').verdict == r.NEEDS_TX
		assert verdict('index=wineventlog eventtype=x | stats count').verdict == r.NEEDS_TX

	def test_midword_wildcard_outside_not_needs_tx_under_not_is_a_limit(self):
		res = verdict('index=wineventlog Se*Privilege | stats count')
		assert res.verdict == r.NEEDS_TX and res.edit == 'index=wineventlog `tx` Se*Privilege | stats count'
		res = verdict('index=wineventlog EventCode=4672 NOT Se*Privilege | stats count')
		assert res.verdict == r.LIMIT and res.edit == 'index=wineventlog `tx` EventCode=4672 NOT Se*Privilege | stats count'
		assert 'fewer events' in res.reason
		assert verdict('index=wineventlog NOT (Se*Privilege OR x) | stats count').verdict == r.LIMIT

	def test_term_outside_not_needs_tx_with_a_minor_breaker_under_not_is_a_limit(self):
		assert verdict('index=wineventlog TERM(10.9.8.7) | stats count').verdict == r.NEEDS_TX
		res = verdict('index=wineventlog NOT TERM(10.9.8.7) | stats count')
		assert res.verdict == r.LIMIT and 'part of a longer term' in res.reason
		assert verdict('index=wineventlog NOT TERM(plain) | stats count').verdict == r.NEEDS_TX
		for q in ('index=wineventlog TERM(+0000) | stats count', 'index=wineventlog TERM("a b") | stats count',
				'index=wineventlog NOT TERM(x%20y) | stats count'):
			res = verdict(q)
			assert res.verdict == r.LIMIT and 'major breaker' in res.reason, q

	def test_case_is_not_a_limit(self):
		assert verdict('index=wineventlog CASE(Kerberos) | stats count').verdict == r.NEEDS_TX
		res = verdict('index=wineventlog NOT CASE(Kerberos) | stats count')
		assert res.verdict == r.LIMIT and '`NOT CASE()`' in res.reason

	def test_comma_is_a_limit(self):
		res = verdict('index=wineventlog 4625, 4624 | stats count')
		assert res.verdict == r.LIMIT and 'Remove the comma' in res.reason

	def test_punct_is_a_limit(self):
		assert verdict('index=wineventlog EventCode=1 | stats count by punct').verdict == r.LIMIT

	def test_xml_profile_fields_are_a_limit(self):
		res = verdict('index=wineventlog EventCode=4672 | stats count by vendor_privilege')
		assert res.verdict == r.LIMIT and 'xmlns' in res.reason

	def test_date_fields_not_classified(self):
		assert verdict('index=wineventlog EventCode=1 | stats count by date_hour').verdict == r.NOT_CLASSIFIED

	def test_data_model_is_a_limit(self):
		for s in ('| tstats count from datamodel=Authentication by Authentication.user',
				'| tstats summariesonly=t count FROM datamodel=Change.All_Changes',
				'| datamodel Authentication Failed_Authentication search | stats count',
				'| from datamodel:Authentication.Failed_Authentication | stats count',
				'| pivot Authentication Authentication count(Authentication) AS c'):
			res = verdict(s)
			assert res.verdict == r.LIMIT and r.README['data_models'] in res.reason, s

	def test_tstats_by_host_unchanged(self):
		assert verdict('| tstats count where index=wineventlog by host source').verdict == r.UNCHANGED
		assert verdict('| tstats prestats=t count where index=wineventlog by _time span=1h').verdict == r.UNCHANGED

	def test_tstats_on_sourcetype_is_a_limit_with_the_fix(self):
		res = verdict('| tstats count where index=wineventlog sourcetype=XmlWinEventLog')
		assert res.verdict == r.LIMIT and r.README['tstats_sourcetype'] in res.reason
		assert 'tenx_sourcetype=XmlWinEventLog' in res.reason
		assert verdict('| tstats count where index=wineventlog by sourcetype').verdict == r.LIMIT

	def test_tstats_on_other_fields_not_classified(self):
		assert verdict('| tstats count where index=wineventlog by EventCode').verdict == r.NOT_CLASSIFIED

	def test_tstats_on_other_index_not_affected(self):
		assert verdict('| tstats count where index=main by host').verdict == r.NOT_AFFECTED


# -------------------------------------------------------------------------------------------
# Sources whose compact events can carry another _time

FGT = r.Move(['fortigate_*', 'fgt_*'], ['fw'])
CT = r.Move(['aws:cloudtrail'], ['aws'])


class TestEventTime:
	@pytest.mark.parametrize('search', [
		'index=aws sourcetype=aws:cloudtrail | timechart count',
		'index=aws sourcetype=aws:cloudtrail eventName=ConsoleLogin',
		'index=aws sourcetype=aws:cloudtrail | stats min(_time) by sourceIPAddress',
		'index=aws sourcetype=aws:cloudtrail | stats latest(eventName) by sourceIPAddress',
		'index=aws earliest=-1d sourcetype=aws:cloudtrail | stats count',
		'index=aws sourcetype=aws:cloudtrail | head 10 | stats count by eventName',
		'| tstats count where index=aws by _time span=1h',
	])
	def test_cloudtrail_time_is_a_limit(self, search):
		res = verdict(search, CT)
		assert res.verdict == r.LIMIT and 'creationDate' in res.reason

	@pytest.mark.parametrize('search', [
		'index=fw sourcetype=fortigate_traffic | timechart count',
		'index=fw sourcetype=fortigate_traffic | stats min(_time) by srcip',
		'index=fw earliest=-1d sourcetype=fortigate_utm | stats count',
	])
	def test_fortigate_time_is_not_a_limit(self, search):
		# Receiver 1.1.181 gives a compact FortiGate event the line's own date= and time= (README).
		res = verdict(search, FGT)
		assert res.verdict != r.LIMIT and 'another day' not in res.reason

	def test_cloudtrail_counts_over_all_time_are_not(self):
		assert verdict('index=aws sourcetype=aws:cloudtrail | stats count by eventName', CT).verdict == r.NEEDS_TX
		assert verdict('| tstats count where index=aws by host', CT).verdict == r.UNCHANGED

	def test_a_time_range_is_a_limit(self):
		assert r.classify('index=aws sourcetype=aws:cloudtrail | stats count by eventName', CT, 'alert', None,
			'-24h').verdict == r.LIMIT
		assert r.classify('index=aws sourcetype=aws:cloudtrail | stats count by eventName', CT, 'alert', None,
			None).verdict == r.LIMIT
		assert r.classify('index=aws sourcetype=aws:cloudtrail | stats count by eventName', CT, 'alert', None,
			'0').verdict == r.NEEDS_TX

	def test_other_sourcetypes_of_the_index_are_not_time_limited(self):
		move = r.Move(['aws:cloudtrail', 'XmlWinEventLog'], ['aws'])
		assert verdict('index=aws sourcetype=XmlWinEventLog | timechart count', move).verdict == r.NEEDS_TX
		assert verdict('index=aws | timechart count', move).verdict == r.LIMIT

	def test_windows_has_no_time_limit(self):
		assert verdict('index=wineventlog EventCode=1 | timechart count').verdict == r.NEEDS_TX

	def test_dashboard_windows(self):
		xml = """<dashboard><label>t</label><search id="b"><query>index=aws sourcetype=aws:cloudtrail | fields eventName</query>
		  <earliest>0</earliest></search>
		  <row><panel><table><search base="b"><query>| stats count by eventName</query></search></table></panel>
		  <panel><table><search><query>index=aws sourcetype=aws:cloudtrail | stats count</query></search></table></panel>
		  <panel><table><search><query>index=aws sourcetype=aws:cloudtrail | stats count by eventSource</query>
		  <earliest>0</earliest></search></table></panel></row></dashboard>"""
		got = r.run(FakeSource([], r.dashboard_items('t', 'a', 'o', xml)), CT)
		verdicts = [i.result.verdict for i in got]
		assert verdicts == [r.NEEDS_TX, r.NEEDS_TX, r.LIMIT, r.NEEDS_TX]


# -------------------------------------------------------------------------------------------
# Not affected, not classified, already written for compact events

class TestOtherVerdicts:
	def test_other_sourcetype_or_index_not_affected(self):
		res = verdict('index=wineventlog sourcetype=WinEventLog:System error')
		assert res.verdict == r.NOT_AFFECTED and 'WinEventLog:System' in res.reason
		assert verdict('index=main error').verdict == r.NOT_AFFECTED

	def test_wildcards_match_both_ways(self):
		assert verdict('index=win* EventCode=1 | stats count').verdict == r.NEEDS_TX
		move = r.Move(['Xml*'], [])
		assert verdict('sourcetype=XmlWinEventLog EventCode=1 | stats count', move).verdict == r.NEEDS_TX

	def test_negated_sourcetype_does_not_name_it(self):
		# it still reads the moved index; through `tx` the events would all carry the compact sourcetype
		assert verdict('index=wineventlog NOT sourcetype=XmlWinEventLog x').verdict == r.NEEDS_TX
		assert verdict('index=wineventlog NOT sourcetype=a x').verdict == r.NEEDS_TX

	def test_sourcetype_in_list(self):
		assert verdict('index=wineventlog sourcetype IN (a, b) x').verdict == r.NOT_AFFECTED
		assert verdict('index=wineventlog sourcetype IN (a, XmlWinEventLog) x').verdict == r.NEEDS_TX

	def test_no_index_no_sourcetype_reads_the_moved_data(self):
		assert verdict('tag=authentication | stats count').verdict == r.NEEDS_TX

	def test_generating_commands_without_events(self):
		for s in ('| inputlookup x.csv', '| makeresults', '| rest /services/server/info'):
			assert verdict(s).verdict == r.NOT_AFFECTED, s

	def test_map_savedsearch_and_subsearch_terms_not_classified(self):
		assert verdict('index=wineventlog x | map search="search y=$y$"').verdict == r.NOT_CLASSIFIED
		assert verdict('| savedsearch "other"').verdict == r.NOT_CLASSIFIED
		assert verdict('| loadjob savedsearch="a:b:c"').verdict == r.NOT_CLASSIFIED
		assert verdict('index=wineventlog [| inputlookup u.csv | fields user] | stats count').verdict == r.NOT_CLASSIFIED

	def test_subsearch_reading_moved_data_not_classified(self):
		res = verdict('index=main x | append [search index=wineventlog y]')
		assert res.verdict == r.NOT_CLASSIFIED and 'subsearch' in res.reason

	def test_subsearch_of_other_data_does_not_count(self):
		assert verdict('index=wineventlog x | append [search index=main y]').verdict == r.NEEDS_TX

	def test_subsearch_starting_with_a_generating_command_without_a_pipe(self):
		assert verdict('index=main x | append [rest /services/server/info | fields a]').verdict == r.NOT_AFFECTED
		res = verdict('index=main x | append [savedsearch other]')
		assert res.verdict == r.NOT_CLASSIFIED and 'could not be classified' in res.reason

	def test_index_metadata_commands(self):
		assert verdict('| metadata type=hosts index=main').verdict == r.NOT_AFFECTED
		assert verdict('| metadata type=hosts index=wineventlog').verdict == r.NOT_CLASSIFIED

	def test_unknown_generating_command_not_classified(self):
		assert verdict('| mycommand x=1').verdict == r.NOT_CLASSIFIED

	def test_terms_that_do_not_parse_not_classified(self):
		res = verdict('index=wineventlog (a OR b')
		assert res.verdict == r.NOT_CLASSIFIED and 'could not be read' in res.reason

	def test_unexpanded_macros_not_classified(self):
		res = verdict('`x` y', expanded='!Macro `x` has no definition in what was read.')
		assert res.verdict == r.NOT_CLASSIFIED and 'no definition' in res.reason

	def test_app_macros_and_commands_with_limited_words(self):
		assert verdict('index=wineventlog `tx` NOT Se*Privilege').verdict == r.LIMIT
		res = verdict('| tx index=wineventlog sourcetype=tenx_encoded NOT Se*Privilege')
		assert res.verdict == r.LIMIT and 'exact opposite' in res.reason
		assert verdict('| tx index=wineventlog sourcetype=tenx_encoded Se*Privilege').verdict == r.UNCHANGED

	def test_app_macros_and_commands_unchanged(self):
		assert verdict('index=wineventlog `tx` EventCode=1').verdict == r.UNCHANGED
		assert verdict('| tx index=wineventlog sourcetype=tenx_encoded x').verdict == r.UNCHANGED

	def test_empty_search(self):
		assert verdict('   ').verdict == r.NOT_AFFECTED

	def test_comment_with_backticks_is_ignored(self):
		res = verdict('index=wineventlog EventCode=1 ```note: `x` | y``` | stats count')
		assert res.verdict == r.NEEDS_TX

	def test_worst_keeps_edit_and_reasons(self):
		res = r.worst([r.Result(r.NEEDS_TX, ['a'], 'e'), r.Result(r.LIMIT, ['b'])])
		assert res.verdict == r.LIMIT and res.reasons == ['b', 'a'] and res.edit == 'e'

	def test_move_needs_something(self):
		with pytest.raises(ValueError):
			r.Move([], [])


# -------------------------------------------------------------------------------------------
# Macros and conf files

class TestMacros:
	def macros(self):
		return r.Macros({
			'sec': {'definition': 'index=w (eventtype=a OR source="s")'},
			'ctime(1)': {'args': 'field', 'definition': 'convert ctime($field$)'},
			'pair(2)': {'args': 'a, b', 'definition': '$a$=$b$'},
			'outer': {'definition': '`sec` x'},
			'ev(1)': {'args': 'x', 'iseval': '1', 'definition': '"a" . $x$'},
		})

	def test_expand_text_for_text(self):
		assert self.macros().expand('`sec` EventCode=1 | `ctime(firstTime)`') == (
			'index=w (eventtype=a OR source="s") EventCode=1 | convert ctime(firstTime)', None)

	def test_arguments_and_nesting(self):
		m = self.macros()
		assert m.expand('`pair(user, "b,c")`')[0] == 'user=b,c'
		assert m.expand('`outer`')[0] == 'index=w (eventtype=a OR source="s") x'

	def test_backticks_inside_quotes_are_text(self):
		assert self.macros().expand('x="`sec`"')[0] == 'x="`sec`"'

	def test_unknown_eval_and_unpaired(self):
		m = self.macros()
		assert 'no definition' in m.expand('`nope`')[1]
		assert 'iseval' in m.expand('`ev(1)`')[1]
		assert 'no pair' in m.expand('`sec')[1]

	def test_recursion_stops(self):
		m = r.Macros({'a': {'definition': '`a`'}})
		assert 'deep' in m.expand('`a`')[1]

	def test_conf_with_continued_lines(self):
		text = '# c\n[s 1]\nsearch = index=w \\\n  | stats count\nenableSched = 1\n\n[s2]\nsearch=x\n'
		assert r.read_conf_text(text) == {'s 1': {'search': 'index=w \n| stats count', 'enableSched': '1'},
			's2': {'search': 'x'}}

	@pytest.mark.parametrize('settings,kind', [
		({'enableSched': '1', 'alert_type': 'number of events'}, 'alert'),
		({'is_scheduled': '1', 'actions': 'email'}, 'alert'),
		({'enableSched': '1', 'action.email': '1'}, 'alert'),
		({'enableSched': '1', 'alert.track': '1'}, 'alert'),
		({'enableSched': '1', 'counttype': 'number of events'}, 'alert'),
		({'enableSched': '1', 'alert_type': 'always'}, 'report'),
		({'alert_type': 'number of events'}, 'report'),
		({}, 'report'),
	])
	def test_alert_or_report(self, settings, kind):
		assert r.saved_search_kind(settings) == kind


# -------------------------------------------------------------------------------------------
# Dashboards

CLASSIC = '''<form version="1.1">
  <label>D</label>
  <search id="base"><query>index=wineventlog EventCode=4624 | fields user Logon_Type</query></search>
  <fieldset><input type="dropdown" token="code"><label>Code</label><default>4625</default>
    <search><query>index=wineventlog | stats count by EventCode</query></search></input></fieldset>
  <row><panel><title>By type</title><chart><search base="base"><query>| stats count by Logon_Type</query></search></chart></panel>
  <panel><title>Word</title><single><search><query>index=wineventlog Kerberos | stats count</query></search></single></panel></row>
  <row><panel><title>Code</title><table><search><query>index=wineventlog EventCode=$code$ | stats count</query></search></table></panel>
  <panel><title>User</title><table><search><query>index=wineventlog user=$who$ | stats count</query></search></table></panel>
  <panel><title>Free</title><table><search><query>index=wineventlog $filter$ | stats count</query></search></table></panel>
  <panel><title>Saved</title><table><search ref="s1"></search></table></panel>
  <panel><title>Lost</title><table><search base="nowhere"><query>| stats count</query></search></table></panel></row>
</form>'''

STUDIO = {
	'dataSources': {
		'b': {'type': 'ds.search', 'options': {'query': 'index=wineventlog EventCode=4663 | fields ObjectType'}},
		'c': {'type': 'ds.chain', 'options': {'extend': 'b', 'query': '| stats count by ObjectType'}},
		't': {'type': 'ds.search', 'name': 'term', 'options': {'query': 'index=wineventlog TERM(a.b) | stats count'}},
		's': {'type': 'ds.savedSearch', 'options': {'ref': 's1'}},
		'i': {'type': 'ds.search', 'options': {'query': 'index=wineventlog | stats count by host'}},
	},
	'visualizations': {'v': {'title': 'Types', 'dataSources': {'primary': 'c'}}},
	'inputs': {'in': {'options': {'token': 'x', 'defaultValue': '1'}, 'dataSources': {'primary': 'i'}}},
}


class FakeSource(object):
	def __init__(self, saved, dashboards):
		self.saved, self.dashboards = saved, dashboards

	def items(self):
		return self.saved, self.dashboards

	def expand(self, item, text):
		return None


def by_name(items):
	return dict((i.name, i) for i in items)


class TestDashboards:
	def test_classic(self):
		dash = r.dashboard_items('d', 'app', 'nobody', CLASSIC)
		saved = [r.Item('s1', 'app', 'nobody', 'alert', 'index=wineventlog EventCode=4625')]
		got = by_name(r.run(FakeSource(saved, dash), MOVE))
		assert got['d / search base'].kind == 'base search'
		assert got['d / search base'].result.verdict == r.NEEDS_TX
		assert got['d / Code'].kind == 'input' or got['d / Code'].search.endswith('stats count')
		assert got['d / By type'].result.verdict == r.NEEDS_TX
		assert got['d / Word'].result.verdict == r.NEEDS_TX
		assert 'EventCode=4625 |' in r._shown(got['d / Code'])
		assert r._shown(got['d / User']).startswith('index=wineventlog user=tenx_token_value')
		assert got['d / Free'].result.verdict == r.NOT_CLASSIFIED and '$filter$' in got['d / Free'].result.reason
		assert got['d / Saved'].result.verdict == r.NEEDS_TX and 's1' in got['d / Saved'].result.reason
		assert got['d / Lost'].result.verdict == r.NOT_CLASSIFIED

	def test_input_is_named_by_its_label(self):
		dash = r.dashboard_items('d', 'a', 'o', CLASSIC)
		assert 'input' in [i.kind for i in dash if i.name == 'd / Code']

	def test_base_search_gets_the_edit_of_its_posts(self):
		dash = r.dashboard_items('d', 'app', 'nobody', CLASSIC)
		got = by_name(r.run(FakeSource([], dash), MOVE))
		base = got['d / search base']
		assert base.result.verdict == r.NEEDS_TX
		assert base.result.edit == 'index=wineventlog `tx` EventCode=4624 | fields user Logon_Type'
		post = got['d / By type']
		assert post.result.edit.endswith('| fields user Logon_Type | stats count by Logon_Type')
		assert 'base search base' in post.result.reason
		assert got['d / Saved'].result.verdict == r.NOT_CLASSIFIED

	def test_studio(self):
		xml = '<dashboard version="2"><label>S</label><definition><![CDATA[%s]]></definition></dashboard>' % json.dumps(STUDIO)
		dash = r.dashboard_items('s', 'app', 'nobody', xml)
		saved = [r.Item('s1', 'app', 'nobody', 'report', '| tstats count from datamodel=Authentication')]
		got = by_name(r.run(FakeSource(saved, dash), MOVE))
		assert got['s / b'].kind == 'base search' and got['s / b'].result.verdict == r.NEEDS_TX
		assert got['s / Types'].result.verdict == r.NEEDS_TX
		assert got['s / term'].result.verdict == r.NEEDS_TX
		assert got['s / s'].result.verdict == r.LIMIT
		assert got['s / i'].kind == 'input' and got['s / i'].result.verdict == r.UNCHANGED

	def test_bad_xml_and_other_views(self):
		got = r.dashboard_items('d', 'a', 'o', '<dashboard><row>')
		assert r.run(FakeSource([], got), MOVE)[0].result.verdict == r.NOT_CLASSIFIED
		assert r.dashboard_items('v', 'a', 'o', '<view><module/></view>') == []

	def test_chained_post_process_and_a_loop(self):
		xml = """<dashboard><label>c</label>
		  <search id="a"><query>index=wineventlog EventCode=4624</query></search>
		  <row><panel><table><search id="b" base="a"><query>| fields user</query></search></table></panel>
		  <panel><table><search base="b"><query>| stats count by user</query></search></table></panel>
		  <panel><table><search id="x" base="y"><query>| head 1</query></search></table></panel>
		  <panel><table><search id="y" base="x"><query>| head 2</query></search></table></panel></row></dashboard>"""
		got = r.run(FakeSource([], r.dashboard_items('c', 'a', 'o', xml)), MOVE)
		res = dict((i.sid or i.name, i.result) for i in got)
		assert res['a'].verdict == r.NEEDS_TX and res['a'].edit == 'index=wineventlog `tx` EventCode=4624'
		assert res['b'].verdict == r.NEEDS_TX and res['b'].edit == ''
		last = [i for i in got if i.sid is None][0]
		assert last.result.edit == 'index=wineventlog `tx` EventCode=4624 | fields user | stats count by user'
		assert res['x'].verdict == r.NOT_CLASSIFIED and res['y'].verdict == r.NOT_CLASSIFIED

	def test_post_process_of_a_saved_search_base(self):
		xml = """<dashboard><label>c</label><search id="a" ref="s1"></search>
		  <row><panel><table><search base="a"><query>| stats count by user</query></search></table></panel></row></dashboard>"""
		saved = [r.Item('s1', 'app', 'nobody', 'report', 'index=wineventlog EventCode=4624')]
		got = r.run(FakeSource(saved, r.dashboard_items('c', 'app', 'o', xml)), MOVE)
		post = [i for i in got if i.base is not None][0]
		assert post.result.verdict == r.NEEDS_TX
		assert r._shown(post) == 'index=wineventlog EventCode=4624 | stats count by user'

	def test_post_process_of_a_base_with_a_missing_token_says_why(self):
		xml = """<dashboard><label>c</label><search id="a"><query>index=wineventlog $f$</query></search>
		  <row><panel><table><search base="a"><query>| stats count</query></search></table></panel></row></dashboard>"""
		got = r.run(FakeSource([], r.dashboard_items('c', 'app', 'o', xml)), MOVE)
		post = [i for i in got if i.base is not None][0]
		assert post.result.verdict == r.NOT_CLASSIFIED and '$f$' in post.result.reason

	def test_objects_of_this_app_are_unchanged(self):
		saved = [r.Item('Consume KV', 'tenx-for-splunk', 'nobody', 'alert', '| tstats count where index=* by sourcetype')]
		assert r.run(FakeSource(saved, []), MOVE)[0].result.verdict == r.UNCHANGED
		assert verdict('`tenx-events` | stats count', MOVE).verdict == r.UNCHANGED

	def test_tokens(self):
		assert r.substitute('index=w x=$a$ | stats count', {}) == 'index=w x=tenx_token_value | stats count'
		assert r.substitute('index=$i$ x', {}).startswith('!')
		assert r.substitute('index=$i$ x', {'i': 'w'}) == 'index=w x'
		assert r.substitute('x="$a|s$"', {}) == 'x="tenx_token_value"'


# -------------------------------------------------------------------------------------------
# Files and the command line

def write(path, text):
	os.makedirs(os.path.dirname(path), exist_ok=True)
	with open(path, 'w', encoding='utf-8') as f:
		f.write(text)


@pytest.fixture
def etc(tmp_path):
	root = str(tmp_path / 'etc')
	write(os.path.join(root, 'apps', 'sec', 'default', 'macros.conf'),
		'[win]\ndefinition = index=wineventlog sourcetype=XmlWinEventLog\n\n[ctime(1)]\nargs = f\ndefinition = convert ctime($f$)\n')
	write(os.path.join(root, 'apps', 'sec', 'default', 'savedsearches.conf'),
		'[default]\ndispatch.earliest_time = -24h\n\n[failed]\nsearch = `win` EventCode=4625 \\\n| stats count by user\n'
		'enableSched = 1\nalert_type = number of events\n\n[words]\nsearch = index=wineventlog Kerberos | stats count\n\n'
		'[dm]\nsearch = | tstats count from datamodel=Authentication\n\n[broken]\nsearch = `nope` x\n\n[nosearch]\nx = 1\n')
	write(os.path.join(root, 'apps', 'sec', 'local', 'savedsearches.conf'),
		'[words]\nsearch = index=main Kerberos | stats count\n')
	write(os.path.join(root, 'users', 'ann', 'sec', 'local', 'savedsearches.conf'),
		'[mine]\nsearch = index=wineventlog | stats count by host\n')
	write(os.path.join(root, 'apps', 'sec', 'default', 'data', 'ui', 'views', 'd.xml'), CLASSIC)
	write(os.path.join(root, 'apps', 'other', 'default', 'data', 'ui', 'views', 'studio.json'), json.dumps(STUDIO))
	write(os.path.join(root, 'apps', 'other', 'default', 'data', 'ui', 'views', 'nav.xml'), '<nav><view name="x"/></nav>')
	return root


class TestCommandLine:
	def test_dir_source(self, etc):
		src = r.DirSource(etc)
		saved = by_name(src.saved)
		assert set(saved) == {'failed', 'words', 'dm', 'broken', 'mine'}
		assert saved['words'].search == 'index=main Kerberos | stats count'
		assert (saved['mine'].app, saved['mine'].owner) == ('sec', 'ann')
		assert saved['failed'].kind == 'alert' and saved['failed'].search.startswith('`win` EventCode=4625 \n|')
		assert {i.app for i in src.dashboards} == {'sec', 'other'}

	def test_dir_source_app_filter(self, etc):
		src = r.DirSource(etc, ['other'])
		assert src.saved == [] and {i.app for i in src.dashboards} == {'other'}

	def test_main_prints_table_summary_and_csv(self, etc, tmp_path):
		out, path = io.StringIO(), str(tmp_path / 'r.csv')
		assert r.main(['--dir', etc, '--sourcetype', 'XmlWinEventLog', '--index', 'wineventlog', '--csv', path], out) == 0
		text = out.getvalue()
		assert text.splitlines()[0].split()[:6] == ['object', 'app', 'owner', 'kind', 'verdict', 'reason']
		summary = [l for l in text.splitlines() if ' objects: ' in l][0]
		assert re.match(r'^\d+ objects: \d+ unchanged, \d+ runs as typed, \d+ needs tx, \d+ check by hand, \d+ limit, '
			r'\d+ not classified, \d+ not affected$', summary)
		rows = list(csv.DictReader(open(path, encoding='utf-8')))
		assert list(rows[0]) == ['object', 'app', 'owner', 'kind', 'verdict', 'reason', 'search', 'edit']
		got = dict((x['object'], x) for x in rows)
		assert got['failed']['verdict'] == r.NEEDS_TX
		assert got['failed']['edit'].startswith('`tx` `win` EventCode=4625')
		assert got['words']['verdict'] == r.NOT_AFFECTED
		assert got['dm']['verdict'] == r.LIMIT
		assert got['broken']['verdict'] == r.NOT_CLASSIFIED and '`nope`' in got['broken']['reason']
		assert got['mine']['verdict'] == r.UNCHANGED
		assert sum(int(n) for n in re.findall(r'(\d+) (?:unchanged|runs|needs|check|limit|not)', summary)) == len(rows)

	@pytest.mark.parametrize('argv', [
		['--dir', '.'],
		['--dir', '/nonexistent/folder', '--sourcetype', 'a'],
	])
	def test_main_refuses(self, argv, capsys):
		assert r.main(argv, io.StringIO()) == 2

	def test_rest_needs_credentials(self, monkeypatch):
		monkeypatch.delenv('TENX_SPLUNKD_AUTH', raising=False)
		monkeypatch.delenv('TENX_SPLUNKD_TOKEN', raising=False)
		assert r.main(['--splunkd', 'https://127.0.0.1:1', '--sourcetype', 'a'], io.StringIO()) == 2


# -------------------------------------------------------------------------------------------
# REST

class FakeSplunkd(object):
	def __init__(self, parse=None, refuse=None):
		self.calls, self.parse, self.refuse = [], parse or {}, refuse

	def call(self, method, path, params=None):
		self.calls.append((method, path, params))
		if path.endswith('/saved/searches'):
			return {'entry': [
				{'name': 'a', 'acl': {'app': 'sec', 'owner': 'nobody'}, 'content': {'search': '`win` EventCode=1 | stats count',
					'is_scheduled': '1', 'alert_type': 'number of events'}},
				{'name': 'b', 'acl': {'app': 'other', 'owner': 'ann'}, 'content': {'search': 'index=main x'}}]}
		if path.endswith('/data/ui/views'):
			return {'entry': [
				{'name': 'd', 'acl': {'app': 'sec', 'owner': 'nobody'}, 'content': {'eai:data': CLASSIC}},
				{'name': 'h', 'acl': {'app': 'sec', 'owner': 'nobody'}, 'content': {'eai:data': '<x/>', 'isDashboard': '0'}}]}
		if path.endswith('/configs/conf-props'):
			return {'entry': [{'name': k, 'content': v} for k, v in getattr(self, 'props', {}).items()]}
		if path.endswith('/search/parser'):
			if self.refuse:
				raise urllib.error.HTTPError(path, 400, 'Bad Request', {}, io.BytesIO(json.dumps(
					{'messages': [{'type': 'FATAL', 'text': self.refuse}]}).encode()))
			return self.parse
		raise AssertionError(path)


class TestRest:
	PARSED = {'commands': [{'command': 'search', 'rawargs': 'index=wineventlog sourcetype=XmlWinEventLog EventCode=1 '},
		{'command': 'stats', 'rawargs': 'count'}]}

	def test_items_and_expansion(self):
		fake = FakeSplunkd(self.PARSED)
		items = by_name(r.run(r.RestSource(fake), MOVE))
		assert items['a'].kind == 'alert' and items['a'].result.verdict == r.NEEDS_TX
		assert items['a'].result.edit == '`tx` `win` EventCode=1 | stats count'
		assert items['b'].result.verdict == r.NOT_AFFECTED
		assert not any(i.startswith('h') for i in items)
		parser_calls = [c for c in fake.calls if c[1].endswith('/search/parser')]
		assert parser_calls[0][1] == '/servicesNS/nobody/sec/search/parser'
		assert parser_calls[0][2] == {'q': 'search `win` EventCode=1 | stats count', 'parse_only': 'true'}

	def test_expanded_generating_search(self):
		fake = FakeSplunkd({'commands': [{'command': 'tstats', 'rawargs': 'count from datamodel=Authentication'}]})
		src = r.RestSource(fake)
		assert src.expand(r.Item('x', 'a', 'o', 'report', ''), '| tstats `s` count from datamodel=Authentication') == \
			'| tstats count from datamodel=Authentication'

	def test_parser_refusal_is_not_classified(self):
		fake = FakeSplunkd(refuse='Error in macro: unknown')
		items = by_name(r.run(r.RestSource(fake), MOVE))
		assert items['a'].result.verdict == r.NOT_CLASSIFIED and 'Error in macro: unknown' in items['a'].result.reason

	def test_app_filter(self):
		items = r.run(r.RestSource(FakeSplunkd(self.PARSED), ['other']), MOVE)
		assert [i.name for i in items] == ['b']

	def test_no_macro_no_parser_call(self):
		fake = FakeSplunkd()
		assert r.RestSource(fake).expand(r.Item('x', 'a', 'o', 'report', ''), 'index=w x') is None
		assert fake.calls == []


class TestCertificateFailure:
	def test_a_certificate_that_does_not_verify_is_one_line(self, monkeypatch, capsys):
		def refuse(req, context=None, timeout=None):
			raise urllib.error.URLError(ssl.SSLCertVerificationError(1, '[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify '
				'failed: self-signed certificate in certificate chain (_ssl.c:1000)'))
		monkeypatch.setattr(urllib.request, 'urlopen', refuse)
		monkeypatch.setenv('TENX_SPLUNKD_TOKEN', 't')
		assert r.main(['--splunkd', 'https://splunk.example:8089', '--sourcetype', 'a'], io.StringIO()) == 1
		err = capsys.readouterr().err
		assert err.count('\n') == 1 and 'Traceback' not in err
		assert err.startswith('tenx_search_report: the certificate of https://splunk.example:8089 did not verify (')
		assert '; add --tls-ca-file with the PEM file of the authority that signed it, or, for an instance' in err
		assert err.rstrip().endswith('--tls-verify off')

	def test_other_failures_are_not_changed(self, monkeypatch):
		def down(req, context=None, timeout=None):
			raise urllib.error.URLError(ConnectionRefusedError(111, 'Connection refused'))
		monkeypatch.setattr(urllib.request, 'urlopen', down)
		with pytest.raises(urllib.error.URLError):
			r.Splunkd('https://splunk.example:8089').call('GET', '/services/server/info')


def _openssl(*args, cwd=None):
	import subprocess
	subprocess.run(['openssl'] + list(args), cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def tls_server(tmp_path):
	"""An HTTPS server on 127.0.0.1 with a certificate for 127.0.0.1 signed by a CA made here: (url, CA file,
	another CA file)."""
	import shutil
	import threading
	from http.server import BaseHTTPRequestHandler, HTTPServer
	if shutil.which('openssl') is None:
		pytest.skip('no openssl')
	d = str(tmp_path)
	for name in ('ca', 'other'):
		_openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', name + '.key', '-out', name + '.pem',
			'-days', '2', '-subj', '/CN=test %s' % name, '-addext', 'basicConstraints=critical,CA:TRUE',
			'-addext', 'keyUsage=critical,keyCertSign,cRLSign', cwd=d)
	(tmp_path / 'ext.cnf').write_text('subjectAltName = IP:127.0.0.1\nbasicConstraints = CA:FALSE\n'
		'keyUsage = critical,digitalSignature,keyEncipherment\nextendedKeyUsage = serverAuth\n'
		'authorityKeyIdentifier = keyid,issuer\nsubjectKeyIdentifier = hash\n', encoding='utf-8')
	_openssl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'srv.key', '-out', 'srv.csr', '-subj', '/CN=127.0.0.1',
		cwd=d)
	_openssl('x509', '-req', '-in', 'srv.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'srv.pem',
		'-days', '2', '-extfile', 'ext.cnf', cwd=d)

	class Handler(BaseHTTPRequestHandler):
		def do_GET(self):
			body = json.dumps({'entry': [{'name': 'server-info'}]}).encode('utf-8')
			self.send_response(200)
			self.send_header('Content-Type', 'application/json')
			self.send_header('Content-Length', str(len(body)))
			self.end_headers()
			self.wfile.write(body)

		def log_message(self, *a):
			pass

	server = HTTPServer(('127.0.0.1', 0), Handler)
	ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
	ctx.load_cert_chain(os.path.join(d, 'srv.pem'), os.path.join(d, 'srv.key'))
	server.socket = ctx.wrap_socket(server.socket, server_side=True)
	t = threading.Thread(target=server.serve_forever, daemon=True)
	t.start()
	try:
		yield 'https://127.0.0.1:%d' % server.server_address[1], os.path.join(d, 'ca.pem'), os.path.join(d, 'other.pem')
	finally:
		server.shutdown()
		server.server_close()


class TestCaFile:
	def test_a_certificate_signed_by_the_given_authority_verifies(self, tls_server):
		url, ca, _ = tls_server
		got = r.Splunkd(url, ca_file=ca).call('GET', '/services/server/info')
		assert got['entry'][0]['name'] == 'server-info'

	def test_without_it_the_same_certificate_does_not_verify(self, tls_server):
		url, _, _ = tls_server
		with pytest.raises(r.TlsVerifyError):
			r.Splunkd(url).call('GET', '/services/server/info')

	def test_another_authority_does_not_verify_it(self, tls_server):
		url, _, other = tls_server
		with pytest.raises(r.TlsVerifyError):
			r.Splunkd(url, ca_file=other).call('GET', '/services/server/info')

	def test_the_option_reaches_the_connection(self, tmp_path, monkeypatch):
		monkeypatch.setenv('TENX_SPLUNKD_TOKEN', 't')
		with pytest.raises((FileNotFoundError, ssl.SSLError, OSError)):
			r.main(['--splunkd', 'https://h:8089', '--sourcetype', 'a', '--tls-ca-file', str(tmp_path / 'missing.pem')],
				io.StringIO())


# -------------------------------------------------------------------------------------------
# The sourcetype compact events are indexed under

class TestIndexedAs:
	DM = ('| tstats count from datamodel=Authentication by Authentication.user',
		'| datamodel Authentication Failed_Authentication search | stats count')

	def move(self, indexed_as):
		return r.Move(['XmlWinEventLog'], ['wineventlog'], indexed_as=indexed_as)

	def test_data_models_by_mode(self):
		for s in self.DM:
			assert verdict(s, self.move(r.AS_COMPACT)).verdict == r.LIMIT
			res = verdict(s, self.move(r.AS_ORIGINAL))
			assert res.verdict == r.NOT_CLASSIFIED and r.README['data_models'] not in res.reason
			assert 'lists for their source count them' in res.reason
			res = verdict(s, self.move(r.AS_EITHER))
			assert res.verdict == r.NOT_CLASSIFIED and 'some sources or hosts only' in res.reason

	def test_tstats_by_sourcetype_by_mode(self):
		s = '| tstats count where index=wineventlog by sourcetype'
		assert verdict(s, self.move(r.AS_COMPACT)).verdict == r.LIMIT
		res = verdict(s, self.move(r.AS_ORIGINAL))
		assert res.verdict == r.UNCHANGED and r.README['original_tstats'] in res.reason
		assert verdict(s, self.move(r.AS_EITHER)).verdict == r.NOT_CLASSIFIED
		assert verdict('| tstats count where index=wineventlog by sourcetype, EventCode',
					   self.move(r.AS_ORIGINAL)).verdict == r.NOT_CLASSIFIED

	def test_the_props_line_read_from_the_configuration(self):
		line = {'TRANSFORMS-tenx_type': 'tenx-original-sourcetype'}
		assert r.indexed_as_of({}) is None
		assert r.indexed_as_of({'tenx_encoded': {'TRANSFORMS-x': 'tenx-dml-time'}}) is None
		assert r.indexed_as_of({'tenx_encoded': line}) == r.AS_ORIGINAL
		assert r.indexed_as_of({'tenx_encoded': {'TRANSFORMS-a': 'x, tenx-original-sourcetype'}}) == r.AS_ORIGINAL
		assert r.indexed_as_of({'source::/var/log/fw.log': line}) == r.AS_EITHER

	def test_dir_and_rest_read_props_and_the_option_wins(self, etc, tmp_path):
		write(os.path.join(etc, 'apps', 'tenx-for-splunk', 'local', 'props.conf'),
			'[tenx_encoded]\nTRANSFORMS-tenx_type = tenx-original-sourcetype\n')
		out = io.StringIO()
		path = str(tmp_path / 'r.csv')
		assert r.main(['--dir', etc, '--sourcetype', 'XmlWinEventLog', '--csv', path], out) == 0
		assert 'compact events read as indexed under: the original sourcetype' in out.getvalue()
		assert dict((x['object'], x) for x in csv.DictReader(open(path, encoding='utf-8')))['dm']['verdict'] == \
			r.NOT_CLASSIFIED
		out = io.StringIO()
		assert r.main(['--dir', etc, '--sourcetype', 'XmlWinEventLog', '--indexed-as', 'tenx_encoded', '--csv', path],
					  out) == 0
		assert dict((x['object'], x) for x in csv.DictReader(open(path, encoding='utf-8')))['dm']['verdict'] == r.LIMIT
		fake = FakeSplunkd()
		fake.props = {'tenx_encoded': {'TRANSFORMS-tenx_type': 'tenx-original-sourcetype'}}
		assert r.RestSource(fake).indexed_as() == r.AS_ORIGINAL
		assert r.RestSource(FakeSplunkd()).indexed_as() is None


# -------------------------------------------------------------------------------------------
# Searches on attached fields, with events indexed under their original sourcetype

WIN_PROPS = [('XmlWinEventLog', {'REPORT-EventCode_from_xml': 'EventID_as_EventCode',
	'EVAL-signature_id': 'EventCode', 'FIELDALIAS-dvc': 'host AS dvc_nt_host, Computer AS dvc',
	'LOOKUP-sig': 'signature_lookup signature_id OUTPUTNEW CategoryString,action AS vendor_action'}),
	('source::XmlWinEventLog:Security', {'FIELDALIAS-tenx_dest': 'Computer ASNEW dest'})]
WIN_FIELDS = {'XmlWinEventLog': {'EventCode', 'TargetUserName', 'LogonType', 'IpAddress', 'Computer', 'dvc', 'dest',
	'CategoryString', 'Keywords', 'Status'}}


def attached(indexed_as=r.AS_ORIGINAL, fields=WIN_FIELDS, props=WIN_PROPS, sourcetypes=('XmlWinEventLog',)):
	return r.Move(list(sourcetypes), ['wineventlog'], indexed_as=indexed_as, attached=fields, props=props)


AS_TYPED = attached()
BASE = 'index=wineventlog EventCode=4625 | stats count by TargetUserName'


class TestAttachedFields:
	@pytest.mark.parametrize('search', [
		BASE,
		'index=wineventlog sourcetype=XmlWinEventLog EventCode=4625 LogonType=3 | stats dc(IpAddress) as ips by '
			'TargetUserName | where ips > 5',
		'index=wineventlog EventCode IN (4625, 4771) NOT LogonType=5 | stats count by TargetUserName',
		'index=wineventlog EventCode=4625 | eval u=lower(TargetUserName) | stats count by u',
		'index=wineventlog EventCode=4625 | rename TargetUserName as u | stats count by u | sort - count | head 5',
		'index=wineventlog EventCode=4625 | top limit=5 TargetUserName',
		'index=wineventlog EventCode=4625 | fields - _raw | stats count by TargetUserName',
		'index=wineventlog EventCode=* | stats count(eval(LogonType==3)) as network by Computer',
		'index=wineventlog sourcetype=XmlWinEventLog | stats count',
		'index=wineventlog EventCode=4625 | stats count by TargetUserName | dedup count',
	])
	def test_runs_as_typed(self, search):
		res = verdict(search, AS_TYPED)
		assert res.verdict == r.RUNS_AS_TYPED, res
		assert r.README['original_fields'] in res.reason and res.edit == ''

	@pytest.mark.parametrize('search, why', [
		('index=wineventlog EventCode=4625 | stats count by user', '`user`, which the attached-field list does not give'),
		('index=wineventlog EventCode=4625 | stats count by signature_id', '`signature_id`'),
		('index=wineventlog EventCode=4625 | eval z=case(EventCode=1, "a", Logon_Type=3, "b") | stats count by z',
			'`Logon_Type`'),
		('index=wineventlog EventCode=4625 | eval x=10-Foo | stats count by x', '`Foo`'),
		('index=wineventlog EventCode=4625 | stats count by mode', '`mode`'),
		('index=wineventlog EventCode=4625 | where limit=5 | stats count', '`limit`'),
		('index=wineventlog EventCode=4625 | stats count(eval(LogonType=3 AND sep=2)) as n by TargetUserName', '`sep`'),
		('index=wineventlog EventCode=4625 | stats count by tag', '`tag`'),
		('index=wineventlog EventCode=4625 | lookup assets ip AS IpAddress OUTPUT owner | stats count by owner', '`owner`'),
		('index=wineventlog EventCode=4625 "Audit Failure" | stats count', 'A word that exists only in a template'),
		('index=wineventlog EventCode=4625 | search Kerberos | stats count', ''),
		('index=wineventlog EventCode=4625 | stats count by _raw', ''),
		('index=wineventlog EventCode=4625 | eval x=_raw | stats count by x', ''),
		('index=wineventlog EventCode=4625', 'a search with no keywords returns compact `~hash,...` rows'),
		('index=wineventlog EventCode=4625 | table TargetUserName _raw', ''),
	])
	def test_needs_tx(self, search, why):
		res = verdict(search, AS_TYPED)
		assert res.verdict == r.NEEDS_TX and why in res.reason, res
		assert '`tx`' in res.edit

	def test_needs_tx_for_a_sourcetype_with_no_listed_field(self):
		move = attached(fields={'XmlWinEventLog': {'EventCode'}}, sourcetypes=('XmlWinEventLog', 'WinEventLog:Security'))
		res = verdict('index=wineventlog EventCode=4625 | stats count', move)
		assert res.verdict == r.NEEDS_TX and 'WinEventLog:Security' in res.reason
		res = verdict('index=wineventlog sourcetype=XmlWinEventLog EventCode=4625 | stats count', move)
		assert res.verdict == r.RUNS_AS_TYPED

	@pytest.mark.parametrize('search, why', [
		('index=wineventlog EventCode=4625 | stats count by host', '`host`'),
		('index=wineventlog EventCode=4625 source=x | stats count', '`source`'),
		('index=wineventlog EventCode=4625 | stats count by _time', '`_time`'),
		('index=wineventlog EventCode=4625 | timechart count by TargetUserName', '`timechart` reads the events\' time'),
		('index=wineventlog EventCode=4625 | bin _time span=1h | stats count by _time', '`bin`'),
		('index=wineventlog EventCode=4625 | stats latest(IpAddress) by TargetUserName', '`stats` reads the events\''),
		('index=wineventlog EventCode=4625 | dedup TargetUserName | stats count', '`dedup`'),
		('index=wineventlog EventCode=4625 | iplocation IpAddress | stats count by IpAddress', '`iplocation` is not'),
		('index=wineventlog EventCode=4625 | join TargetUserName [| inputlookup admins.csv] | stats count', 'subsearch'),
		('index=wineventlog EventCode=4625 | stats count by Target*', 'wildcard'),
		('index=wineventlog EventCode=4625 | stats count by "TargetUserName"', 'quotes'),
		('index=wineventlog EventCode=4625 | eval {TargetUserName}=1 | stats count', 'braces'),
		('index=wineventlog EventCode::4625 | stats count', 'indexed field'),
		('index=wineventlog Keywords="Audit Failure" | stats count', 'not one word or number'),
		('index=wineventlog EventCode=46* | stats count', 'not one word or number'),
		('index=wineventlog IpAddress=10.1.2.3 | stats count', 'not one word or number'),
		('index=wineventlog sourcetype=XmlWin* EventCode=4625 | stats count', 'by a wildcard (XmlWin*)'),
		('index=wineventlog EventCode=4625 | stats count by dvc', 'props [XmlWinEventLog] FIELDALIAS-dvc'),
		('index=wineventlog EventCode=4625 | stats count by dest', 'props [source::XmlWinEventLog:Security]'),
		('index=wineventlog EventCode=4625 | stats count by CategoryString', 'LOOKUP-sig'),
	])
	def test_check_by_hand(self, search, why):
		res = verdict(search, AS_TYPED)
		assert res.verdict == r.CHECK_BY_HAND and why in res.reason, res
		assert r.AS_TYPED_TX in res.reason and '`tx`' in res.edit

	def test_props_unread_missing_or_naming_no_output(self):
		res = verdict(BASE, attached(props=None))
		assert res.verdict == r.CHECK_BY_HAND and 'props of the search head were not read' in res.reason
		res = verdict(BASE, attached(props=[('other', {})]))
		assert res.verdict == r.CHECK_BY_HAND and 'No props stanza for sourcetype XmlWinEventLog' in res.reason
		res = verdict(BASE, attached(props=WIN_PROPS + [('host::dc*', {'LOOKUP-x': 'assets ip AS IpAddress'})]))
		assert res.verdict == r.CHECK_BY_HAND and 'props [host::dc*] LOOKUP-x writes fields it does not name' in res.reason

	def test_index_only_move_needs_a_named_sourcetype(self):
		move = r.Move([], ['wineventlog'], indexed_as=r.AS_ORIGINAL, attached=WIN_FIELDS, props=WIN_PROPS)
		res = verdict(BASE, move)
		assert res.verdict == r.CHECK_BY_HAND and 'names no moved sourcetype' in res.reason
		assert verdict('index=wineventlog sourcetype=XmlWinEventLog EventCode=4625 | stats count by TargetUserName',
			move).verdict == r.RUNS_AS_TYPED

	def test_only_with_the_original_sourcetype_and_a_list(self):
		for move in (attached(r.AS_COMPACT), attached(r.AS_EITHER), attached(fields=None)):
			assert verdict(BASE, move).verdict == r.NEEDS_TX
		assert verdict(BASE, attached(fields={})).verdict == r.NEEDS_TX

	def test_other_verdicts_stay(self):
		assert verdict('index=wineventlog EventCode=4625 | map search="search x=$y$"', AS_TYPED).verdict == \
			r.NOT_CLASSIFIED
		assert verdict(BASE, AS_TYPED, expanded='!Macro `x` has no definition in what was read.').verdict == \
			r.NOT_CLASSIFIED
		assert verdict('index=wineventlog EventCode=4625 | stats count by punct', AS_TYPED).verdict == r.LIMIT
		assert verdict('index=wineventlog | stats count by host', AS_TYPED).verdict == r.UNCHANGED
		assert verdict('index=main EventCode=4625 | stats count', AS_TYPED).verdict == r.NOT_AFFECTED
		assert verdict('| tstats count where index=wineventlog by EventCode', AS_TYPED).verdict == r.NOT_CLASSIFIED

	def test_cloudtrail_time_is_still_a_limit(self):
		move = r.Move(['aws:cloudtrail'], ['aws'], indexed_as=r.AS_ORIGINAL, attached={'aws:cloudtrail': {'eventName'}},
			props=[('aws:cloudtrail', {})])
		res = r.classify('index=aws eventName=DeleteTrail | stats count', move, 'report', None, '-24h')
		assert res.verdict == r.LIMIT and r.README['ct_time'] in res.reason

	# Pieces that each read something the rule cannot vouch for; none appended to a search that runs as typed may
	# leave it so.
	UNSURE = ('Kerberos', '"Audit Failure"', 'TERM(x)', 'CASE(X)', 'user=bob', 'host=dc1', 'EventCode::1',
		'Keywords="a b"', '[| inputlookup x.csv | fields IpAddress]', 'tag=authentication', 'eventtype=x',
		'| search Kerberos', '| map search="search $x$"', '| lookup a b OUTPUT c', '| rex "(?<c>.)"', '| regex x',
		'| spath', '| xmlkv', '| timechart count', '| bin _time', '| streamstats count', '| transaction TargetUserName',
		'| table *', '| fields Target*', '| eval x=_raw', '| eval x=_time', '| where searchmatch("x")', '| where x=1',
		'| stats count by user', '| stats first(IpAddress)', '| append [search index=wineventlog]',
		'| join x [search index=wineventlog]', '| eval {x}=1', '| rename * as x_*', '| fillnull', '| dedup user',
		'| head 1', '| collect index=summary', '| outputlookup x.csv', '| sendemail to=a@b', '| `m`', '| unknowncmd',
		'| stats count by "x y"', '| eval y=10-z')

	@pytest.mark.parametrize('piece', UNSURE)
	def test_never_runs_as_typed_when_unsure(self, piece):
		first, rest = BASE.split(' | ', 1)
		search = BASE.replace(' | stats', ' ' + piece + ' | stats') if piece.startswith('|') else \
			first + ' ' + piece + ' | ' + rest
		assert verdict(search, AS_TYPED).verdict != r.RUNS_AS_TYPED, search

	def test_dashboard_tokens_are_checked_by_hand(self):
		xml = ('<form><label>F</label><fieldset><input type="text" token="who"><default>x</default></input></fieldset>'
			'<row><panel><title>T</title><table><search><query>index=wineventlog EventCode=4625 TargetUserName=$who$ | '
			'stats count by LogonType</query></search></table></panel>'
			'<panel><title>P</title><table><search><query>index=wineventlog EventCode=4625 | stats count by LogonType'
			'</query></search></table></panel></row></form>')
		got = by_name(r.run(FakeSource([], r.dashboard_items('f', 'a', 'o', xml)), AS_TYPED))
		assert got['f / T'].result.verdict == r.CHECK_BY_HAND and 'dashboard tokens' in got['f / T'].result.reason
		assert got['f / T'].result.edit.startswith('index=wineventlog `tx`')
		assert got['f / P'].result.verdict == r.RUNS_AS_TYPED

	def test_base_search_takes_the_worst_of_its_posts(self):
		xml = ('<dashboard><label>D</label><search id="b"><query>index=wineventlog EventCode=4625 | fields TargetUserName '
			'IpAddress</query></search><row><panel><title>A</title><table><search base="b"><query>| stats count by '
			'TargetUserName</query></search></table></panel><panel><title>H</title><table><search base="b"><query>| '
			'timechart count</query></search></table></panel></row></dashboard>')
		got = by_name(r.run(FakeSource([], r.dashboard_items('d', 'a', 'o', xml)), AS_TYPED))
		assert got['d / A'].result.verdict == r.RUNS_AS_TYPED
		assert got['d / H'].result.verdict == r.CHECK_BY_HAND
		base = got['d / search b']
		assert base.result.verdict == r.CHECK_BY_HAND and base.result.edit.startswith('index=wineventlog `tx`')


class TestAttachedFieldsOption:
	def test_values_and_file(self, tmp_path):
		path = tmp_path / 'fields.txt'
		path.write_text('# Windows\nXmlWinEventLog:EventCode\n\n  aws:cloudtrail:eventName  \n', encoding='utf-8')
		got = r.attached_fields(['XmlWinEventLog:TargetUserName'], ['XmlWinEventLog', 'aws:*'], str(path))
		assert got == {'XmlWinEventLog': {'EventCode', 'TargetUserName'}, 'aws:cloudtrail': {'eventName'}}
		assert r.attached_fields(['any:x'], []) == {'any': {'x'}}

	@pytest.mark.parametrize('value, why', [
		('EventCode', 'SOURCETYPE:FIELD'),
		(':EventCode', 'SOURCETYPE:FIELD'),
		('XmlWinEventLog:', 'SOURCETYPE:FIELD'),
		('Xml*:EventCode', 'no wildcard'),
		('XmlWinEventLog:Event*', 'no wildcard'),
		('XmlWinEventLog:_raw', 'a field Splunk sets'),
		('XmlWinEventLog:host', 'a field Splunk sets'),
		('XmlWinEventLog:tag', 'a field Splunk sets'),
		('XmlWinEventLog:date_hour', 'a field Splunk sets'),
		('WinEventLog:Security:EventCode', 'not a sourcetype given to --sourcetype'),
	])
	def test_refused(self, value, why):
		with pytest.raises(ValueError) as e:
			r.attached_fields([value], ['XmlWinEventLog'])
		assert why in str(e.value)

	def test_file_line_named(self, tmp_path):
		path = tmp_path / 'f.txt'
		path.write_text('XmlWinEventLog:EventCode\nnot a line\n', encoding='utf-8')
		with pytest.raises(ValueError) as e:
			r.attached_fields([], ['XmlWinEventLog'], str(path))
		assert '%s line 2' % path in str(e.value)
		with pytest.raises(ValueError):
			r.attached_fields([], [], str(tmp_path / 'missing.txt'))

	def test_main(self, etc, tmp_path, capsys):
		write(os.path.join(etc, 'apps', 'sec', 'default', 'props.conf'), '[XmlWinEventLog]\nEVAL-user = TargetUserName\n')
		write(os.path.join(etc, 'apps', 'sec', 'local', 'savedsearches.conf'),
			'[words]\nsearch = index=main Kerberos | stats count\n\n'
			'[typed]\nsearch = index=wineventlog EventCode=4625 | stats count by TargetUserName\n')
		fields = tmp_path / 'fields.txt'
		fields.write_text('XmlWinEventLog:TargetUserName\n', encoding='utf-8')
		path, out = str(tmp_path / 'r.csv'), io.StringIO()
		argv = ['--dir', etc, '--sourcetype', 'XmlWinEventLog', '--index', 'wineventlog', '--csv', path,
			'--attached-field', 'XmlWinEventLog:EventCode', '--attached-field', 'XmlWinEventLog:user',
			'--attached-fields-file', str(fields)]
		assert r.main(argv + ['--indexed-as', 'original'], out) == 0
		got = dict((x['object'], x) for x in csv.DictReader(open(path, encoding='utf-8')))
		assert got['typed']['verdict'] == r.RUNS_AS_TYPED and got['typed']['edit'] == ''
		assert got['failed']['verdict'] == r.CHECK_BY_HAND and 'EVAL-user' in got['failed']['reason']
		assert 'attached fields not used' not in out.getvalue()
		out = io.StringIO()
		assert r.main(argv, out) == 0
		assert 'attached fields not used' in out.getvalue()
		assert dict((x['object'], x) for x in csv.DictReader(open(path, encoding='utf-8')))['typed']['verdict'] == \
			r.NEEDS_TX
		assert r.main(argv[:-1] + [str(tmp_path / 'missing.txt')], io.StringIO()) == 2
		assert r.main(['--dir', etc, '--sourcetype', 'XmlWinEventLog', '--attached-field', 'other:x'], io.StringIO()) == 2

	def test_rest_props(self):
		fake = FakeSplunkd()
		fake.props = {'XmlWinEventLog': {'FIELDALIAS-a': 'Computer AS dvc'}}
		assert r.RestSource(fake).props_read() == [('XmlWinEventLog', {'FIELDALIAS-a': 'Computer AS dvc'})]

		class Down(FakeSplunkd):
			def call(self, method, path, params=None):
				if path.endswith('/configs/conf-props'):
					raise urllib.error.URLError('refused')
				return FakeSplunkd.call(self, method, path, params)
		src = r.RestSource(Down())
		assert src.props_read() is None and src.indexed_as() is None
