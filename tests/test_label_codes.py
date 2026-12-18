"""
tools/label-codes.tsv, the code of each field name a labelled compact event writes, and the rules generated from it.

The engine and the config repository hold byte-identical copies; each checks the same SHA-256. Each code is an
uppercase letter followed by an uppercase letter or a digit, issued in the file's order from A0 upward, skipping AS,
which a lookup reads as a keyword, and every code that is a field name in any letter case.
"""
import glob
import hashlib
import json
import os
import re
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
CODES = os.path.join(ROOT, 'tools', 'label-codes.tsv')
SHA256 = '2a4c948ec4ad1d56c68c3d060ff93e15a09bf3811d28fb41192c05c66ed75414'
CODE = re.compile(r'^[A-Z][A-Z0-9]$')
KEY = re.compile(r'^[A-Za-z_][A-Za-z0-9_./-]*$')

sys.path.insert(0, os.path.join(ROOT, 'tools'))
import gen_label_rules as gen  # noqa: E402


def rows():
	with open(CODES, 'rb') as f:
		text = f.read().decode('utf-8')
	return [line.split('\t') for line in text.split('\n') if line]


def field_names():
	"""Field names of the shipped wide profiles, of this app's own rules, and of the detections in tests/support."""
	names = set()
	for path in glob.glob(os.path.join(ROOT, 'profiles', '*.yaml')):
		for line in open(path, encoding='utf-8'):
			m = re.match(r"^\s*-\s*'([^']+)'\s*$", line)
			if m:
				names.add(m.group(1).split('=')[-1])
	for name in ('props.conf', 'transforms.conf'):
		text = open(os.path.join(ROOT, 'tenx-for-splunk', 'default', name), encoding='utf-8').read()
		text = '\n'.join(gen.hand_written(text, gen.read_codes()))
		names.update(re.findall(r'^(?:EVAL|FIELDALIAS)-(\w+)', text, re.M))
		names.update(re.findall(r'FORMAT = (\w+)::', text))
		names.update(n for pair in re.findall(r'(\w+) ASNEW (\w+)', text) for n in pair)
	for path in glob.glob(os.path.join(ROOT, 'tests', 'support', 'escu_*.json')):
		for text in strings(json.load(open(path, encoding='utf-8'))):
			text = re.sub(r'"(?:[^"\\]|\\.)*"', '""', text)
			names.update(re.findall(r'([A-Za-z_][\w.]*)\s*(?:!=|=|<|>)', text))
			names.update(re.findall(r'([A-Za-z_][\w.]*) IN \(', text))
	return names


def strings(value):
	if isinstance(value, str):
		yield value
	elif isinstance(value, dict):
		for v in value.values():
			yield from strings(v)
	elif isinstance(value, list):
		for v in value:
			yield from strings(v)


class TestTheFile:
	def test_the_copy_is_the_shared_one(self):
		with open(CODES, 'rb') as f:
			assert hashlib.sha256(f.read()).hexdigest() == SHA256

	def test_lines_are_code_tab_name_sorted_by_code(self):
		with open(CODES, 'rb') as f:
			data = f.read()
		assert b'\r' not in data and data.endswith(b'\n')
		codes = [r[0] for r in rows()]
		assert all(len(r) == 2 for r in rows())
		assert len(codes) == 780 and codes == sorted(codes)

	def test_codes_are_unique_and_have_the_code_shape(self):
		codes = [r[0] for r in rows()]
		assert len(set(codes)) == len(codes)
		assert all(CODE.match(c) for c in codes)

	def test_no_two_codes_are_equal_in_any_letter_case(self):
		# Splunk indexes each term in lower case.
		codes = [r[0] for r in rows()]
		assert len(set(c.lower() for c in codes)) == len(codes)

	def test_no_code_is_the_lookup_keyword(self):
		assert 'as' not in [r[0].lower() for r in rows()]

	def test_names_are_unique_keys(self):
		names = [r[1] for r in rows()]
		assert len(set(names)) == len(names)
		assert all(KEY.match(n) and n != '_' for n in names)

	def test_no_code_is_a_field_name_in_any_letter_case(self):
		names = set(n.lower() for n in [r[1] for r in rows()] + list(field_names()))
		assert len(names) > 300
		assert [c for c, _ in rows() if c.lower() in names] == []

	def test_the_sourcetype_code_is_never_written(self):
		assert dict(rows())[gen.GATE] == 'tenx_sourcetype'
		assert gen.GATE not in [c for c, _ in gen.written(gen.read_codes())]


class TestTheGeneratedRules:
	@pytest.mark.parametrize('name', [n for n, _, _ in gen.WRITERS])
	def test_the_file_is_what_the_generator_writes(self, name):
		now, want = gen.expected()[name]
		assert now == want

	def test_the_generator_writes_what_it_reads(self):
		for name, _, write in gen.WRITERS:
			now, want = gen.expected()[name]
			assert write(want, gen.read_codes()) == want

	def test_the_codes_transforms_read_every_written_code_once_and_every_class_names_them(self):
		from support.labelled import conf
		transforms, props = conf('transforms.conf'), conf('props.conf')
		written = gen.written(gen.read_codes())
		rules = gen.codes_rules(gen.read_codes())
		assert rules[0] == 'tenxl' and rules[1:] == ['tenxl-%d' % n for n in range(2, len(rules) + 1)]
		read = []
		for rule in rules:
			read += transforms.get(rule, 'FORMAT').split()
		assert [f.split('::')[0] for f in read] == [name for _, name in written]
		compact_index = gen.codes_rules(gen.read_codes(), gen.COMPACT_INDEX_STANZA)
		read = []
		for rule in compact_index:
			read += transforms.get(rule, 'FORMAT').split()
		assert [f.split('::')[0] for f in read] == [name for _, name in written]
		for stanza in gen.STANZAS:
			want = compact_index + ['tenxlt-any'] if stanza == gen.COMPACT_INDEX_STANZA else rules + ['tenxl-any']
			assert [t.strip() for t in props.get(stanza, 'REPORT-000tenxl').split(',')] == want
			assert not [k for k in props.options(stanza) if re.match(r'^(?:EVAL|LOOKUP)-', k) and 'tenx' in k]

	def test_the_index_time_class_reads_every_written_code_once_on_marked_events(self):
		from support.labelled import conf
		transforms, props = conf('transforms.conf'), conf('props.conf')
		codes = gen.read_codes()
		written = gen.written(codes)
		rules = [n for n, _ in gen.ix_codes_parts(codes)]
		cleans = [n for n, _ in gen.clean_parts(codes)]
		requotes = [n for n, _ in gen.requote_parts(codes)]
		assert [t.strip() for t in props.get(gen.IX_STANZA, gen.IX_CLASS).split(',')] == (['tenxi-contract'] + rules +
			['tenxi-any', 'tenxi-quoted'])
		assert [t.strip() for t in props.get(gen.IX_STANZA, gen.IX_RULESET).split(',')] == (['tenxi-gate'] + cleans +
			['tenxi-quoted-gate'] + requotes)
		assert not [k for s in gen.STANZAS if s != gen.IX_STANZA for k in props.options(s) if k in (gen.IX_CLASS, gen.IX_RULESET)]
		read = []
		for rule in rules:
			assert transforms.get(rule, 'REGEX').startswith(gen.HEAD_MARKED)
			assert transforms.get(rule, 'WRITE_META') == 'true'
			read += transforms.get(rule, 'FORMAT').split()
		assert [f.split('::')[0] for f in read] == [name for _, name in written]
		for rule in ('tenxi-any', 'tenxi-quoted'):
			assert transforms.get(rule, 'REPEAT_MATCH') == transforms.get(rule, 'WRITE_META') == 'true'
		cleaned, requoted = [], []
		for name in cleans + requotes:
			expr = transforms.get(name, 'INGEST_EVAL')
			assert len(expr) <= gen.EVAL_MAX
			cleaned += re.findall(r"'([^']+)':=nullif\('\1', \"\"\)", expr)
			requoted += re.findall(r"'([^']+)':=if\(like\(tenx_q, \"% (\w\w) %\"\), \"\\\"\"\.'\1'\.\"\\\"\", '\1'\)", expr)
		assert cleaned == [name for _, name in written]
		assert requoted == [(name, code) for code, name in written]
		assert transforms.get(requotes[-1], 'INGEST_EVAL').endswith(', tenx_q:=null()')
		assert transforms.get('tenxi-gate', 'STOP_PROCESSING_IF') == 'NOT match(_raw, "^~[(][A-Za-z0-9]{10}!")'
		assert transforms.get('tenxi-quoted-gate', 'STOP_PROCESSING_IF') == 'isnull(tenx_q)'

	def test_the_contract_rule_removes_the_mark_unless_a_lookup_lists_the_original_sourcetype(self):
		import csv
		from support.labelled import conf
		transforms = conf('transforms.conf')
		key = 'json_object("sourcetype", coalesce(mvindex(tenx_sourcetype, 0), ""))'
		assert transforms.get('tenxi-contract', 'INGEST_EVAL') == (
			'_raw:=if(match(_raw, "^(~[(][A-Za-z0-9]{10})!") AND coalesce('
			'json_extract(lookup("tenx_indexed_sourcetypes_site", %s, json_array("indexed")), "indexed"), '
			'json_extract(lookup("tenx_indexed_sourcetypes", %s, json_array("indexed")), "indexed"), "0")!="1", '
			'replace(_raw, "^(~[(][A-Za-z0-9]{10})!", "\\1"), _raw)' % (key, key))
		assert transforms.get('tenx_indexed_sourcetypes', 'filename') == 'tenx_indexed_sourcetypes.csv'
		assert transforms.get('tenx_indexed_sourcetypes_site', 'filename') == 'tenx_indexed_sourcetypes.csv'
		with open(os.path.join(ROOT, 'tenx-for-splunk', 'lookups', 'tenx_indexed_sourcetypes.csv'), encoding='utf-8') as f:
			rows = list(csv.reader(f))
		assert rows == [['sourcetype', 'indexed']] + [[s, '1'] for s in ('_json', 'csv', 'psv', 'tsv', 'iis', 'exchange')]

	def test_only_the_ruleset_stops_processing_and_it_sorts_after_any_other_ruleset(self):
		from support.labelled import conf
		transforms, props = conf('transforms.conf'), conf('props.conf')
		stops = [s for s in transforms.sections() if transforms.has_option(s, 'STOP_PROCESSING_IF')]
		assert stops == ['tenxi-gate', 'tenxi-quoted-gate']
		assert not [k for s in props.sections() for k in props.options(s) if k.startswith('transforms-') and
			set(stops) & {t.strip() for t in props.get(s, k).split(',')}]
		assert gen.IX_RULESET.lower().startswith('ruleset-~')
		assert max('RULESET-' + c for c in ('zzzz', 'ZZZZ', '9999', '____')) < gen.IX_RULESET

	def test_the_label_check_reads_each_code_by_its_name(self):
		sys.path.insert(0, os.path.join(ROOT, 'tenx-for-splunk', 'bin'))
		import tenx_label_check
		assert tenx_label_check.names(tenx_label_check.default_transforms()) == dict(gen.written(gen.read_codes()))

	def test_the_class_sorts_before_every_other_report_class(self):
		from support.labelled import conf
		props = conf('props.conf')
		for stanza in gen.STANZAS:
			reports = sorted(k for k in props.options(stanza) if k.startswith('REPORT-'))
			assert reports[0] == 'REPORT-000tenxl'
