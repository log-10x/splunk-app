"""
tenx_hint: a calculated field on every event that carries tenx_sourcetype, in every app, saying how to read a
compact event. `tx` and the compiled searches remove it from the events they expand, and the field replay
leaves the rule out.
"""
import configparser
import os
import re

import tenx_replay_builder as b
import tenx_search_builder
from support.local_search_manager import CsvTemplateStore, LocalSearchManager
from support.spl_model import Model

APP = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'tenx-for-splunk'))
HINT = ('if(isnotnull(tenx_sourcetype), "compact event: add `tx` after the index and sourcetype to read and search '
		'the full text", null())')


def conf(name, folder='default'):
	c = configparser.RawConfigParser(strict=False, interpolation=None)
	c.optionxform = str
	c.read(os.path.join(APP, folder, name))
	return c


def last_step_with(text, pattern):
	return max(m.start() for m in re.finditer(pattern, text))


def test_the_hint_is_one_calculated_field_on_every_source():
	props = conf('props.conf')
	assert dict(props.items('source::...')) == {b.HINT_RULE: HINT}


def test_props_are_exported_to_every_app():
	meta = open(os.path.join(APP, 'metadata', 'default.meta')).read()
	assert re.search(r'^\[props\]\n(?:[^\[\n].*\n)*export = system$', meta, re.M)


def test_the_hint_is_on_events_that_carry_tenx_sourcetype_only():
	events = [{'_raw': '~h,1', 'tenx_sourcetype': 'WinEventLog'}, {'_raw': 'a raw line'}]
	# the model reads `...` as a macro call, so the quotes stand in for the backticks
	out = Model().run('eval tenx_hint=' + HINT.replace('`', "'"), events)
	assert out[0]['tenx_hint'].startswith("compact event: add 'tx' after the index")
	assert 'tenx_hint' not in out[1]


def test_tx_removes_it_after_its_last_extraction():
	tx = conf('macros.conf').get('tx', 'definition')
	drop = last_step_with(tx, r'\| fields - [^|]*\btenx_hint\b')
	assert drop > last_step_with(tx, r'`tenx-extract`|`tenx-replay`|`tenx-whole-restore`')
	step = re.search(r'fields - [^|]*\btenx_hint\b[^|]*', tx).group(0).strip()
	out = Model().run(step, [{'_raw': 'line', 'tenx_hint': 'compact event', 'user': 'bob'}])
	assert out == [{'_raw': 'line', 'user': 'bob'}]


def compiled(search, covered):
	config = {'tenx_source_types': ['tenx_encoded'], 'tenx_sources': [], 'timestamp_placeholder': '__TENX_TS__',
		'variable_separator': '$', 'tenx_extraction_name': 'REPORT-tenx', 'tenx_extraction': 'tenx-hash-vars-extraction',
		'tenx_replay': covered}
	builder = tenx_search_builder.TenxSearchBuilder(server_connection=None, tenx_config=config,
		search_manager=LocalSearchManager(CsvTemplateStore([('h_pay', 'payment declined for $')])))
	return builder.build(search).resolved


def test_a_compiled_search_removes_it_after_its_last_extraction_with_and_without_the_replay():
	for covered in ({}, {'WinEventLog': {'indexes': 'main'}}):
		text = compiled('index=main sourcetype=tenx_encoded payment status=500', covered)
		drop = last_step_with(text, r'\| fields - [^|]*\btenx_hint\b')
		assert drop > last_step_with(text, r'\| (extract|spath)\b|`tenx-replay')


def test_the_field_replay_leaves_the_hint_out():
	stanza = b.Stanza('source::...', {b.HINT_RULE: HINT, 'EVAL-other': 'x'})
	assert stanza.rules == {'EVAL-other': 'x'} and b.HINT_RULE not in stanza.settings
	alone = b.Stanza('source::...', {b.HINT_RULE: HINT})
	assert b.select_stanzas([alone], [('WinEventLog', 'src', 'host')]) == []
