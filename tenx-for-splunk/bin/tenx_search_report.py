#!/usr/bin/env python3
"""
Which saved searches, alerts and dashboard panels change when a source moves to compact events
==============================================================================================

Reads the saved searches and dashboards of a search head, over its REST API or from files, and
says for each one what moving the named sourcetypes or indexes to compact events asks of it:

* unchanged        it runs as it is and returns what it returned on the raw events;
* needs tx         `tx` written in front of its search terms;
* limit            a shape the app's README lists as behaving differently on compact events; the
                   reason quotes the README;
* not classified   the tool cannot tell: a macro it cannot expand, `map`, a subsearch whose
                   results become search terms, a dashboard token without a value, a shape not
                   measured;
* not affected     it reads none of the moved data;
* runs as typed    with events indexed under their original sourcetype and --attached-field given:
                   it reads only fields listed as attached for each sourcetype it reads, and no word;
* check by hand    the same, except for a part the rule does not read; the reason names it.

Every verdict rests on a measured result or on a sentence of the README, and the reason says
which. A search over compact events finds an event only where its words are values, and not by its
original sourcetype; with `tx` in front it finds both. `stats` and `tstats` by index, host and
source count compact events as raw ones.

The edit printed for `tx` puts the index, host, source and time terms written at the top level of
the search before the macro and every other term after it, as the README's Usage section asks (time
modifiers before the macro, the original sourcetype after it).

Usage
-----
    tenx_search_report.py --splunkd https://<search head>:8089 --sourcetype XmlWinEventLog \\
        [--index wineventlog] [--app <app>] [--csv report.csv]
    tenx_search_report.py --dir <folder of savedsearches.conf, macros.conf and dashboard files> \\
        --sourcetype XmlWinEventLog [--csv report.csv]
    ... --indexed-as original --attached-field XmlWinEventLog:EventCode [--attached-fields-file fields.txt]

Over REST the tool reads saved searches and views, and expands each search's macros with Splunk's
search parser (search/parser with parse_only, which runs nothing); it starts no search job.
Credentials come from TENX_SPLUNKD_TOKEN (a Splunk authentication token) or TENX_SPLUNKD_AUTH
(user:password).

Standard library only.
"""

import argparse
import base64
import csv
import fnmatch
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

# The app's own modules sit beside this file; found also when Python runs isolated (-I) or from another folder.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tenx_prefilter_parser as pp  # noqa: E402

UNCHANGED = 'unchanged'
NEEDS_TX = 'needs tx'
LIMIT = 'limit'
NOT_CLASSIFIED = 'not classified'
NOT_AFFECTED = 'not affected'
RUNS_AS_TYPED = 'runs as typed'
CHECK_BY_HAND = 'check by hand'
# Worst first: the verdict of a search is the first of these that one of its findings gives.
VERDICTS = (NOT_CLASSIFIED, CHECK_BY_HAND, LIMIT, NEEDS_TX, RUNS_AS_TYPED, UNCHANGED, NOT_AFFECTED)
# The order of the summary line.
SUMMARY_ORDER = (UNCHANGED, RUNS_AS_TYPED, NEEDS_TX, CHECK_BY_HAND, LIMIT, NOT_CLASSIFIED, NOT_AFFECTED)

# Sentences of tenx-for-splunk/README.md as written there (line breaks aside; " [...] " stands for words left out);
# tests/test_tenx_search_report.py checks that each one is in the README.
README = {
	'words': 'A word that exists only in a template is not in the index, so a plain keyword search over compact '
		'data finds the events where the word is a value and misses the others.',
	'no_keywords': 'Without `tx`, a keyword search over compact data returns only the events where the word is a '
		'value, and a search with no keywords returns compact `~hash,...` rows.',
	'sourcetype': 'The sourcetype before `tx` is the compact sourcetype (`sourcetype=tenx_encoded`); each event\'s '
		'original sourcetype is in the field `tenx_sourcetype`, and `tx` gives it to each event as `sourcetype`.',
	'not_words': 'Outside `NOT`, a wildcard inside a word (`Se*Privilege`) and `TERM()` of part of a longer term '
		'(`TERM(10.2.236.94)` inside `client_ip=10.2.236.94`) match as on the original lines. Under `NOT` through '
		'the `tx` macro, these two kinds of word can return fewer events than on the original lines.',
	'pipe_not': 'Under `NOT` in `| tx`, the same words give the exact opposite of the word, which can be more events '
		'than Splunk\'s own `NOT` returns on the original lines.',
	'major_term': '`TERM()` of text that contains a major breaker, outside `NOT`, and `NOT CASE()` return every event '
		'they return on the original lines and can return more. Under `NOT` through the macro, such a `TERM()` can '
		'return fewer.',
	'comma': 'A search word after `tx` with a comma outside quotes, such as `4625,` in `4625, 4624`, is matched '
		'literally by Splunk, so the search stops with a message. Remove the comma, or put the text in quotes.',
	'punct': 'Splunk computes `linecount` from the compact text it indexes, and an event the Receiver sends has '
		'no `punct`, so on expanded events the two differ from the raw event\'s.',
	'xml_profile': 'three fields that depend on that indexing (`xmlns`, `vendor_privilege`, `privilege_id`) are '
		'not on expanded events.',
	'data_models': 'Data models and their accelerations read the original sourcetype\'s fields. A compact event '
		'does not carry them, so data models do not count it.',
	'tstats_sourcetype': '`tstats` reads the indexed sourcetype, which on a compact event stays the compact one. A '
		'`tstats` search by or on the original sourcetype therefore counts no compact events. The original '
		'sourcetype is in `tenx_sourcetype`, for example '
		'`where (sourcetype=XmlWinEventLog OR tenx_sourcetype=XmlWinEventLog)`.',
	'original_models': 'Compact events indexed under their original sourcetype [...] carry the attached fields and that '
		'sourcetype: the data models that [...] lists for their source count them',
	'original_tstats': 'Over the compact index, `| tstats count where index=<compact index> by sourcetype` counts the '
		'source\'s compact events under the original sourcetype',
	'original_fields': 'A search on the attached fields and a data-model search return what raw returns.',
	'ct_time': 'For AWS CloudTrail, the heavy-forwarder route gives each compact event the time the heavy forwarder '
		'gave the raw event with its add-ons. Without `tenx_time=sender`, `_time` is the first timestamp in the record, '
		'which in a CloudTrail record can be `userIdentity.sessionContext.attributes.creationDate`, before `eventTime`.',
}

TIME_FIELDS = pp.TIME_FIELDS | frozenset(('_index_earliest', '_index_latest'))
# Terms the edit puts before the macro: they select compact events as they select raw ones (README, Usage, Rules).
BEFORE_MACRO = frozenset(('index', 'host', 'source', 'splunk_server')) | TIME_FIELDS
# Fields compact events carry as the raw events do (measured: stats and tstats by host and source equal).
SAME_ON_COMPACT = frozenset(('index', 'host', 'source', 'splunk_server', '_time', '_indextime')) | TIME_FIELDS
METADATA = SAME_ON_COMPACT | frozenset(('sourcetype', 'eventtype', 'tag'))
MACROS_OF_THE_APP = re.compile(r'`(?:tx|tenx-inflate|tenx-inflate-debug|tenx-events)`')
APP_COMMANDS = frozenset(('tx', 'tenxsearch'))
DATA_MODEL_COMMANDS = frozenset(('datamodel', 'pivot'))
# Generating commands that read no indexed event.
NO_EVENTS = frozenset(('inputlookup', 'makeresults', 'rest', 'mstats', 'mcatalog', 'gentimes', 'inputcsv', 'history',
	'tenxreplay', 'tenxrecompile', 'tenxprefilter'))
# Generating commands that read what an index holds rather than its events.
INDEX_METADATA = frozenset(('metadata', 'eventcount', 'dbinspect', 'walklex', 'typeahead'))
OTHER_SEARCH = frozenset(('savedsearch', 'loadjob'))
SUBSEARCH_ONLY = frozenset(('multisearch', 'union', 'set'))
# Commands a subsearch may start with, written without the pipe.
GENERATING = NO_EVENTS | INDEX_METADATA | OTHER_SEARCH | SUBSEARCH_ONLY | DATA_MODEL_COMMANDS | frozenset((
	'tstats', 'from', 'tx', 'tenxsearch', 'inputintelligence', 'ldapsearch', 'dbxquery'))
TRANSFORMING = frozenset(('stats', 'chart', 'timechart', 'top', 'rare', 'contingency', 'xyseries', 'tstats', 'sistats',
	'sitimechart', 'sichart', 'sitop', 'sirare', 'geostats', 'pivot', 'associate', 'correlate', 'fieldsummary',
	'transpose', 'mstats'))
# Commands that read an event's text unless an option names another field: command -> that option.
TEXT_READERS = {'rex': 'field', 'regex': None, 'spath': 'input', 'xpath': 'field', 'xmlkv': None,
	'xmlunescape': None, 'kv': None, 'extract': None, 'multikv': None, 'erex': 'fromfield', 'cluster': 'field',
	'highlight': None, 'kvform': 'field'}
# Commands after which a `tx` search still reads only what tx gives (the text and the event's metadata).
TX_SAFE_COMMANDS = frozenset(('head', 'tail', 'reverse', 'stats', 'timechart', 'chart', 'table', 'fields', 'sort',
	'dedup', 'rex', 'top', 'rare', 'eventstats', 'streamstats', 'bin', 'bucket', 'where', 'eval', 'rename', 'search',
	'fillnull', 'sendemail', 'outputlookup', 'collect'))
# Words of those commands that are not field names.
SPL_WORDS = frozenset(('count', 'span', 'limit', 'by', 'as', 'over', 'and', 'or', 'not', 'in', 'like', 'true', 'false',
	'null', 'desc', 'asc', 'useother', 'usenull', 'showcount', 'showperc', 'percentfield', 'countfield', 'consecutive',
	'keepempty', 'sortby', 'mode', 'max_match', 'offset_field', 'outputnew', 'value', 'override', 'keeplast', 'bins',
	'start', 'end', 'aligntime', 'partial', 'cont', 'sep', 'format', 'append', 'allnum', 'delim', 'labelfield',
	'field', 'window', 'global', 'current', 'time_window', 'reset_before', 'reset_after', 'reset_on_change', 'sed'))
TSTATS_OPTIONS = re.compile(r'(?<![A-Za-z0-9_])(?:prestats|local|append|summariesonly|include_reduced_buckets|'
	r'allow_old_summaries|chunk_size|fillnull_value)\s*=\s*("(?:\\.|[^"\\])*"|\S+)')
LIMIT_FIELDS = (
	(re.compile(r'^date_\w+$'), 'date'),
	(re.compile(r'^(?:punct|linecount)$'), 'punct'),
	(re.compile(r'^(?:vendor_privilege|privilege_id)$'), 'privilege'),
	(re.compile(r'^xmlns$'), 'xmlns'),
)
# Sources whose compact events can carry another `_time` than their raw events (README): patterns of the original
# sourcetype and the README sentence. FortiGate is not one: on Receiver 1.1.181 a compact FortiGate event's `_time`
# is the line's own date= and time=.
TIME_SOURCES = ((('aws:cloudtrail',), 'ct_time'),)
# Commands and functions whose results depend on the events' times or their order.
TIME_COMMANDS = frozenset(('timechart', 'bin', 'bucket', 'transaction', 'streamstats', 'head', 'tail', 'dedup', 'reverse',
	'delta', 'autoregress', 'trendline', 'predict', 'timewrap', 'concurrency', 'localize', 'sitimechart', 'accum'))
TIME_FUNCTIONS = re.compile(r'(?<![A-Za-z0-9_])(?:earliest|latest|earliest_time|latest_time|first|last|rate|per_second|'
	r'per_minute|per_hour|per_day)\s*\(', re.I)
IDENT = re.compile(r'(?<![A-Za-z0-9_.:{}@$-])[A-Za-z_][A-Za-z0-9_.:{}@-]*')
OPERATOR_END = re.compile(r'(?:!=|<=|>=|=|<|>)$')
OPERATOR_START = re.compile(r'^(?:!=|<=|>=|=|<|>)')
TOKEN = re.compile(r'\$([^$\s|]+)(?:\|[a-z]+)?\$')
TOKEN_VALUE = 'tenx_token_value'


# The transform that indexes a compact event under its original sourcetype (README, Compact Events Under the
# Original Sourcetype), and the sourcetype it is set on for every compact event.
ORIGINAL_TRANSFORM = 'tenx-original-sourcetype'
COMPACT_SOURCETYPE = 'tenx_encoded'
# Move.indexed_as: compact events indexed as tenx_encoded (as the app ships), under their original sourcetype (the
# props line on [tenx_encoded]), or either (the line set for some sources or hosts only).
AS_COMPACT, AS_ORIGINAL, AS_EITHER = 'tenx_encoded', 'original', 'either'


def indexed_as_of(props):
	"""Move.indexed_as from props stanzas ({stanza: {key: value}}): None when no stanza sets the original sourcetype."""
	setting = [name for name, keys in props.items() if any(
		k.startswith('TRANSFORMS-') and ORIGINAL_TRANSFORM in [t.strip() for t in str(v).split(',')]
		for k, v in (keys or {}).items())]
	if not setting:
		return None
	return AS_ORIGINAL if COMPACT_SOURCETYPE in setting else AS_EITHER


class Move(object):
	"""What moves to compact events: sourcetypes and indexes (fnmatch patterns), and the sourcetype they are indexed as."""

	def __init__(self, sourcetypes=(), indexes=(), indexed_as=AS_COMPACT, attached=None, props=None):
		self.sourcetypes = [s for s in sourcetypes if s]
		self.indexes = [i for i in indexes if i]
		self.indexed_as = indexed_as
		# {sourcetype in lower case: fields the operator lists as attached to every compact event of it}; None when
		# none are listed, and then no search is read as on attached fields.
		self.attached = None if attached is None else dict((st.lower(), set(f)) for st, f in attached.items())
		# [(stanza, {key: value})] of every props.conf read, for the fields computed at search time; None when unread.
		self.props = props
		if not self.sourcetypes and not self.indexes:
			raise ValueError('name at least one --sourcetype or --index that moves')

	@property
	def reads_attached(self):
		return self.indexed_as == AS_ORIGINAL and self.attached is not None

	@staticmethod
	def match(value, patterns):
		v = value.lower()
		return any(fnmatch.fnmatchcase(v, p.lower()) or fnmatch.fnmatchcase(p.lower(), v) for p in patterns)

	def reads(self, sourcetypes, indexes):
		"""(whether a search naming these sourcetypes and indexes can read moved events, why not)."""
		if sourcetypes and self.sourcetypes and not any(self.match(s, self.sourcetypes) for s in sourcetypes):
			return False, 'It names sourcetype %s, which does not move.' % ', '.join(sourcetypes)
		if indexes and self.indexes and not any(self.match(i, self.indexes) for i in indexes):
			return False, 'It names index %s, which does not move.' % ', '.join(indexes)
		return True, None


class Result(object):
	def __init__(self, verdict, reasons, edit=''):
		self.verdict, self.reasons, self.edit = verdict, list(dict.fromkeys(r for r in reasons if r)), edit

	@property
	def reason(self):
		return ' '.join(self.reasons)

	def __repr__(self):
		return 'Result(%r, %r, %r)' % (self.verdict, self.reasons, self.edit)


def worst(results):
	"""One Result for several findings: the worst verdict, with the reasons of that verdict and of the worse ones."""
	results = [r for r in results if r is not None]
	verdict = min((r.verdict for r in results), key=VERDICTS.index)
	reasons = [x for r in results if VERDICTS.index(r.verdict) <= VERDICTS.index(verdict) for x in r.reasons]
	if verdict == LIMIT:
		reasons += [x for r in results if r.verdict == NEEDS_TX for x in r.reasons]
	edits = [r.edit for r in results if r.edit]
	return Result(verdict, reasons, edits[0] if edits else '')


def readme(key):
	return 'README: "%s"' % README[key]


# -------------------------------------------------------------------------------------------
# SPL text

def _walk(text, on_char):
	"""Calls on_char(i, c, depth) for every character outside double quotes and backtick macro calls; depth counts
	square brackets and parentheses."""
	i, n, depth, quoted, tick = 0, len(text), 0, False, False
	while i < n:
		c = text[i]
		if quoted:
			if c == '\\':
				i += 2
				continue
			if c == '"':
				quoted = False
		elif tick:
			if c == '`':
				tick = False
		elif c == '"':
			quoted = True
		elif c == '`':
			tick = True
		else:
			if c in '[(':
				depth += 1
			elif c in '])':
				depth -= 1
			on_char(i, c, depth)
		i += 1


def strip_comments(text):
	"""The search without its comments (text between two runs of three backticks, outside quotes)."""
	out, i, n, quoted = [], 0, len(text), False
	while i < n:
		c = text[i]
		if quoted:
			out.append(c)
			if c == '\\' and i + 1 < n:
				out.append(text[i + 1])
				i += 2
				continue
			quoted = c != '"'
			i += 1
			continue
		if c == '"':
			quoted = True
		elif text.startswith('```', i):
			j = text.find('```', i + 3)
			i = n if j < 0 else j + 3
			out.append(' ')
			continue
		out.append(c)
		i += 1
	return ''.join(out)


def split_commands(text):
	"""The commands of a search: its text cut at the pipes outside quotes, subsearches, parentheses and macro calls."""
	cuts = []
	_walk(text, lambda i, c, d: cuts.append(i) if c == '|' and d == 0 else None)
	parts, start = [], 0
	for i in cuts + [len(text)]:
		parts.append(text[start:i].strip())
		start = i + 1
	return parts


def subsearches(text):
	"""The text of each top-level [subsearch] of `text`."""
	found, i, n, quoted, depth, start = [], 0, len(text), False, 0, 0
	while i < n:
		c = text[i]
		if quoted:
			if c == '\\':
				i += 2
				continue
			if c == '"':
				quoted = False
		elif c == '"':
			quoted = True
		elif c == '[':
			if depth == 0:
				start = i + 1
			depth += 1
		elif c == ']' and depth > 0:
			depth -= 1
			if depth == 0:
				found.append(text[start:i].strip())
		i += 1
	return found


def command_name(segment):
	m = re.match(r'\s*([A-Za-z_][A-Za-z0-9_]*)', segment)
	return m.group(1).lower() if m else ''


def command_args(segment):
	m = re.match(r'\s*[A-Za-z_][A-Za-z0-9_]*', segment)
	return segment[m.end():].strip() if m else segment.strip()


def without_quotes(text):
	return re.sub(r'"(?:\\.|[^"\\])*"', ' ', text)


def identifiers(text):
	"""The names a stretch of SPL uses: identifiers outside quotes, not called as functions."""
	plain = without_quotes(text)
	return [m.group(0) for m in IDENT.finditer(plain) if plain[m.end():m.end() + 1] != '(']


def option(args, name):
	m = re.search(r'(?<![A-Za-z0-9_])%s\s*=\s*("(?:\\.|[^"\\])*"|\S+)' % re.escape(name), args)
	return pp.unquote(m.group(1)) if m else None


def parse_terms(text):
	"""(leaves, Parser) of a search command's terms; each leaf is (negated, node). Raises pp.Unparsed."""
	parser = pp.Parser(pp.tokenize(text))
	tree, out = parser.parse(), []

	def walk(n, negated):
		if n[0] in ('and', 'or'):
			for child in n[1]:
				walk(child, negated)
		elif n[0] == 'not':
			walk(n[1], not negated)
		elif n[0] != 'true':
			out.append((negated, n))
	walk(tree, False)
	return out, parser


def named(leaves, field):
	"""The values the terms select for `field` (=, ::, IN), not under NOT."""
	found = []
	for negated, n in leaves:
		if negated or n[0] not in ('field', 'in') or n[1].lower() != field:
			continue
		if n[0] == 'field' and n[2] in ('=', '::'):
			found.append(n[3])
		elif n[0] == 'in':
			found.extend(v for v in n[2] if v)
	return [v for v in dict.fromkeys(found) if v]


# Splunk's default breakers (segmenters.conf [indexing]), as the app's prefilter reads them.
MAJOR_CHARS = "[]<>(){}|!;,'\"\n\r \t&?+"
MAJOR_SEQUENCES = ("%2526", "%2520", "%21", "%26", "%3B", "%7C", "%20", "%2B", "%3D", "--", "%5D", "%5B", "%3A",
	"%0A", "%2C", "%28", "%29")
MINOR_CHARS = "/:=@.-$#%\\_"


def midword_wildcard(word):
	"""A word Splunk matches as its prefix after a pipe: a `*` after its first character and before its last, and no
	breaker of its own (Se*Privilege; not *Privilege, Se*, 10.0*14)."""
	if not word or word[0] == '*' or '*' not in word.rstrip('*'):
		return False
	return not any(c in MAJOR_CHARS or c in MINOR_CHARS or c.isspace() for c in word)


def term_text(node):
	"""The text inside TERM(...) of a parse node, or None."""
	m = re.match(r'^TERM\((.*)\)$', node[1], re.S | re.I) if node[0] == 'unknown' else None
	return m.group(1) if m else None


def major_breaker(text):
	return any(c in MAJOR_CHARS or c.isspace() for c in text) or any(q in text for q in MAJOR_SEQUENCES)


def minor_breaker(text):
	return any(c in MINOR_CHARS for c in text)


def word_limits(leaves, pipe_tx=False):
	"""The README's limits of the words a search gives `tx` (`| tx` with pipe_tx): Results."""
	found = []
	for negated, n in leaves:
		term = term_text(n)
		if term is not None and major_breaker(term):
			found.append(Result(LIMIT, [readme('major_term')]))
		elif negated and n[0] == 'unknown' and re.match(r'^CASE\(', n[1], re.I):
			found.append(Result(LIMIT, [readme('major_term')]))
		elif negated and ((n[0] == 'text' and midword_wildcard(n[1])) or (term is not None and minor_breaker(term))):
			found.append(Result(LIMIT, [readme('not_words')]))
			if pipe_tx:
				found.append(Result(LIMIT, [readme('pipe_not')]))
	return found


# -------------------------------------------------------------------------------------------
# The edit

def chunks(base):
	"""The top-level terms of a base search as written; a comparison written with spaces is one term."""
	out, buf, i, n, quoted, tick, depth = [], [], 0, len(base), False, False, 0
	while i < n:
		c = base[i]
		if quoted:
			buf.append(c)
			if c == '\\' and i + 1 < n:
				buf.append(base[i + 1])
				i += 2
				continue
			if c == '"':
				quoted = False
		elif tick:
			buf.append(c)
			if c == '`':
				tick = False
		elif c == '"':
			quoted = True
			buf.append(c)
		elif c == '`':
			tick = True
			buf.append(c)
		elif c in '([':
			depth += 1
			buf.append(c)
		elif c in ')]':
			depth -= 1
			buf.append(c)
		elif c.isspace() and depth <= 0:
			if buf:
				out.append(''.join(buf))
				buf = []
		else:
			buf.append(c)
		i += 1
	if buf:
		out.append(''.join(buf))
	merged = []
	for piece in out:
		if merged and merged[-1] not in ('AND', 'OR', 'NOT') and (OPERATOR_START.match(piece) or
				OPERATOR_END.search(merged[-1])):
			merged[-1] += ' ' + piece
		else:
			merged.append(piece)
	return merged


def _goes_before(term):
	m = re.match(r'^([A-Za-z_]+)\s*(?:=|::)\s*\S', term)
	return bool(m) and m.group(1).lower() in BEFORE_MACRO and '`' not in term


def edit_with_macro(search):
	"""
	`search` with `tx` written in front of its search terms: the top-level index, host, source and time terms
	before it, every other term after it, in their order. None when the search starts with a generating command.
	"""
	text = (search or '').strip()
	if not text or text.startswith('|'):
		return None
	parts = split_commands(text)
	first, lead = parts[0], ''
	m = re.match(r'^search\s+', first)
	if m:
		lead, first = first[:m.end()], first[m.end():]
	items = chunks(first)
	before, after = [], []
	k = 0
	while k < len(items):
		# a term with the terms joined to it by OR: before the macro when each of them goes before it
		end = k + 1
		while end + 1 < len(items) and items[end] == 'OR':
			end += 2
		group = items[k:end]
		negated = k > 0 and items[k - 1] == 'NOT'
		terms = group[::2]
		(before if not negated and all(_goes_before(t) for t in terms) and 'NOT' not in group else after).extend(group)
		k = end
	body = ' '.join(before + ['`tx`'] + after)
	return lead + body + ''.join(' | ' + p for p in parts[1:])


# -------------------------------------------------------------------------------------------
# One search

def classify(search, move, kind='report', expanded=None, window=''):
	"""
	The verdict for one search. `search` is the search as written; `expanded` the same with its macros expanded,
	None when it holds none, or a reason starting with "!" when they could not be expanded. `window` is the earliest
	time it runs over: '' or 0 for all time, None when it is not known (a dashboard's time picker).
	"""
	result = _classify(search, move, kind, expanded)
	if result.verdict in (NOT_AFFECTED, NOT_CLASSIFIED):
		return result
	text = strip_comments(expanded if expanded is not None and not expanded.startswith('!') else search or '')
	quote = _time_source(text, move)
	if quote and _reads_time(text, window, kind):
		result = worst([result, Result(LIMIT, [readme(quote)])])
	return result


def _time_source(text, move):
	"""The README sentence of a moved source whose compact events can carry another _time, when the search reads it."""
	first = split_commands(text)
	first = first[1] if not first[0] and len(first) > 1 else first[0]
	try:
		named_st = named(parse_terms(command_args(first) if re.match(r'^(?:search|tstats)\b', first) else first)[0],
			'sourcetype')
	except pp.Unparsed:
		named_st = []
	read = [s for s in named_st if Move.match(s, move.sourcetypes)] if move.sourcetypes else []
	read = read or move.sourcetypes
	for patterns, quote in TIME_SOURCES:
		if any(fnmatch.fnmatchcase(s.lower(), p) or fnmatch.fnmatchcase(p, s.lower()) for s in read for p in patterns):
			return quote
	return None


def _reads_time(text, window, kind):
	"""Whether a search's results depend on the events' _time: its time range, a time term, _time, a command or a
	function of time or order, or the events it returns."""
	if window is None or str(window).strip() not in ('', '0', '1'):
		return True
	plain = without_quotes(text)
	if re.search(r'(?<![A-Za-z0-9_])(?:%s)\s*=' % '|'.join(sorted(TIME_FIELDS)), plain) or '_time' in identifiers(text):
		return True
	parts = [p for p in split_commands(text) if p]
	if any(command_name(p) in TIME_COMMANDS for p in parts[1:]) or TIME_FUNCTIONS.search(plain):
		return True
	if text.lstrip().startswith('|'):
		return False
	return _pipeline(parts[1:])['returns_events']


def _classify(search, move, kind='report', expanded=None):
	search = strip_comments(search or '').strip()
	if expanded is not None and expanded.startswith('!'):
		return Result(NOT_CLASSIFIED, [expanded[1:]])
	text = strip_comments(expanded if expanded is not None else search).strip()
	if not text:
		return Result(NOT_AFFECTED, ['The search is empty.'])
	first_written = [p for p in split_commands(search) if p][:1]
	if MACROS_OF_THE_APP.search(search) or (first_written and command_name(first_written[0]) in APP_COMMANDS):
		return _already_compact(search, first_written[0] if first_written else '')
	parts = split_commands(text)
	generating = not parts[0]
	if generating:
		parts = parts[1:]
	names = [command_name(p) for p in parts]
	if 'map' in names:
		return Result(NOT_CLASSIFIED, ['It runs `map`, whose searches are built from results.'])
	for sub in subsearches(text):
		inner = classify(sub if sub.startswith('|') or command_name(sub) not in GENERATING else '| ' + sub, move, kind)
		if inner.verdict == NOT_CLASSIFIED:
			return Result(NOT_CLASSIFIED, ['A subsearch could not be classified (%s): [%s]' % (inner.reason.rstrip('.'),
				sub[:120])])
		if inner.verdict != NOT_AFFECTED:
			return Result(NOT_CLASSIFIED, ['A subsearch reads data that moves: [%s]' % sub[:120]])
	first = parts[0]
	if generating and names[0] != 'search':
		return _generating(names[0], command_args(first), move)
	base = command_args(first) if names[0] == 'search' and re.match(r'^search\b', first) else first
	return _search(base, parts[1:], move, search, expanded is not None)


def _already_compact(search, first):
	"""A search written for compact events: unchanged, or a limit the README states for the words it gives the app."""
	found = [Result(UNCHANGED, ['It already searches compact events with the app\'s macros or commands.'])]
	words = pp.text_after_macro(search)
	pipe_tx = words is None and command_name(first) == 'tx'
	if pipe_tx:
		words = command_args(first)
	if words is not None:
		try:
			found += word_limits(parse_terms(words)[0], pipe_tx)
		except pp.Unparsed:
			pass
	return worst(found)


def _generating(name, args, move):
	if name in NO_EVENTS:
		return Result(NOT_AFFECTED, ['`%s` reads no indexed events.' % name])
	if name in OTHER_SEARCH:
		return Result(NOT_CLASSIFIED, ['It runs another saved search or job (`%s`).' % name])
	if name in SUBSEARCH_ONLY:
		return Result(NOT_AFFECTED, ['Its subsearches read none of the moved data.'])
	if name in INDEX_METADATA:
		reads, why = move.reads(pp._specifiers(args, 'sourcetype'), pp._specifiers(args, 'index'))
		if not reads:
			return Result(NOT_AFFECTED, [why])
		return Result(NOT_CLASSIFIED, ['`%s` reads what the moved indexes hold: not measured.' % name])
	if (name in DATA_MODEL_COMMANDS or (name == 'from' and re.match(r'datamodel\b', args, re.I))
			or (name == 'tstats' and re.search(r'(?<![A-Za-z0-9_])datamodel\s*=', args, re.I))):
		if move.indexed_as == AS_ORIGINAL:
			return Result(NOT_CLASSIFIED, [readme('original_models'), 'Which source and field profile its events come '
				'from is not in what this tool reads.'])
		if move.indexed_as == AS_EITHER:
			return Result(NOT_CLASSIFIED, [EITHER])
		return Result(LIMIT, [readme('data_models')])
	if name == 'tstats':
		return _tstats(args, move)
	return Result(NOT_CLASSIFIED, ['Its first command, `%s`, is not one this tool reads.' % name])


EITHER = ('The props line `%s` is set for some sources or hosts only, so the sourcetype these events are indexed under '
	'is not in what this tool reads.' % ORIGINAL_TRANSFORM)


def _tstats(args, move):
	args = TSTATS_OPTIONS.sub(' ', args)
	m = re.search(r'(?<![A-Za-z0-9_])where(?![A-Za-z0-9_])', args)
	head, where = (args[:m.start()], args[m.end():]) if m else (args, '')
	b = re.search(r'(?<![A-Za-z0-9_])by(?![A-Za-z0-9_])', where or head)
	if where:
		where, by = (where[:b.start()], where[b.end():]) if b else (where, '')
	else:
		head, by = (head[:b.start()], head[b.end():]) if b else (head, '')
	try:
		leaves, _ = parse_terms(where)
	except pp.Unparsed as e:
		return Result(NOT_CLASSIFIED, ['Its `where` clause could not be read (%s).' % e])
	sts, idxs = named(leaves, 'sourcetype'), named(leaves, 'index')
	reads, why = move.reads(sts, idxs)
	if not reads:
		return Result(NOT_AFFECTED, [why])
	fields = set(n[1] for _, n in leaves if n[0] in ('field', 'in'))
	fields |= set(identifiers(re.sub(r'(?i)\b(?:as|span)\s*=?\s*\S+', ' ', by)))
	fields |= set(identifiers(re.sub(r'(?i)\bas\s+\S+', ' ', head))) - {'count'}
	fields = {f for f in fields if f.lower() not in ('as', 'span', 'count')}
	if any(n[0] in ('text', 'unknown') for _, n in leaves):
		return Result(NOT_CLASSIFIED, ['Its `where` clause holds words: not measured.'])
	if 'sourcetype' in fields and move.indexed_as == AS_EITHER:
		return Result(NOT_CLASSIFIED, [EITHER])
	if 'sourcetype' in fields and move.indexed_as == AS_COMPACT:
		return Result(LIMIT, [readme('tstats_sourcetype')])
	if 'sourcetype' in fields and fields <= SAME_ON_COMPACT | {'sourcetype'}:
		return Result(UNCHANGED, [readme('original_tstats') + '.'])
	fields.discard('sourcetype')
	if fields & {'punct', 'linecount'}:
		return Result(LIMIT, [readme('punct')])
	if fields <= SAME_ON_COMPACT:
		return Result(UNCHANGED, ['`tstats` by index, host and source counts compact events as raw ones (measured '
			'equal).'])
	return Result(NOT_CLASSIFIED, ['`tstats` on fields other than index, host, source and sourcetype (%s): not '
		'measured.' % ', '.join(sorted(fields - SAME_ON_COMPACT))])


def _pipeline(rest):
	"""What the commands after the first one read and return."""
	reads_text, transforming, keeps_raw, tx_safe = False, False, True, True
	names, produced = [], set()
	for seg in rest:
		name, args = command_name(seg), command_args(seg)
		if not name:
			continue
		tx_safe = tx_safe and name in TX_SAFE_COMMANDS
		listed = args.replace(',', ' ').split()
		if name in ('table', 'fields'):
			if '_raw' in listed and not args.startswith('-'):
				reads_text = True
		elif '_raw' in without_quotes(seg):
			reads_text = True
		if name in TEXT_READERS:
			target = option(args, TEXT_READERS[name]) if TEXT_READERS[name] else None
			if name == 'regex':
				m = re.match(r'\s*([A-Za-z_][A-Za-z0-9_.]*)\s*!?=', args)
				target = m.group(1) if m else None
			if target in (None, '_raw'):
				reads_text = True
		if name == 'search':
			try:
				leaves, _ = parse_terms(args)
				if any(n[0] in ('text', 'unknown') and n[1].strip('*') for _, n in leaves):
					reads_text = True
			except pp.Unparsed:
				reads_text = True
		if name == 'where' and re.search(r'searchmatch\s*\(', args):
			reads_text = True
		if name == 'transaction' and re.search(r'(?:startswith|endswith)\s*=\s*(?!eval\s*\()', args):
			reads_text = True
		if name in TRANSFORMING:
			transforming = True
		if name == 'table' or (name == 'fields' and not args.startswith('-') and not args.startswith('+ ')):
			keeps_raw = '_raw' in listed or '*' in listed
		elif name == 'fields' and args.startswith('-') and '_raw' in listed:
			keeps_raw = False
		produced.update(re.findall(r'\?<([A-Za-z_][A-Za-z0-9_]*)>', seg))
		produced.update(re.findall(r'(?i)\bas\s+"?([A-Za-z_][A-Za-z0-9_.]*)', seg))
		if name == 'eval':
			produced.update(re.findall(r'(?:^|,)\s*"?([A-Za-z_][A-Za-z0-9_.]*)"?\s*=(?!=)', args))
		if name == 'rename':
			produced.update(re.findall(r'(?i)\bas\s+"?([A-Za-z_][A-Za-z0-9_.]*)', args))
		names.extend(identifiers(args))
	return {'reads_text': reads_text, 'returns_events': not transforming and keeps_raw, 'names': names,
		'produced': produced, 'tx_safe': tx_safe}


def _limit_keys(names):
	found = set()
	for n in names:
		for pattern, key in LIMIT_FIELDS:
			if pattern.match(n):
				found.add(key)
	return found


def _search(base, rest, move, written, expanded):
	try:
		leaves, parser = parse_terms(base)
	except pp.Unparsed as e:
		return Result(NOT_CLASSIFIED, ['Its search terms could not be read (%s).' % e])
	sts, idxs = named(leaves, 'sourcetype'), named(leaves, 'index')
	reads, why = move.reads(sts, idxs)
	if not reads:
		return Result(NOT_AFFECTED, [why])
	if subsearches(base):
		return Result(NOT_CLASSIFIED, ['A subsearch writes some of its search terms.'])
	pipeline = _pipeline(rest)
	words = [n for _, n in leaves if n[0] in ('text', 'unknown') and n[1].strip('*')]
	field_names = [n[1].lower() for _, n in leaves if n[0] in ('field', 'in')]
	all_text = base + ' | ' + ' | '.join(rest)
	keys = _limit_keys(set(identifiers(all_text)) | set(field_names))
	findings = []

	def macro_limits():
		found = word_limits(leaves)
		if parser.unquoted_comma:
			found.append(Result(LIMIT, [readme('comma')]))
		if 'punct' in keys:
			found.append(Result(LIMIT, [readme('punct')]))
		return found

	other = [f for f in field_names if f not in SAME_ON_COMPACT]
	pipe_fields = [n for n in pipeline['names'] if n.lower() not in SPL_WORDS and n not in pipeline['produced']]
	reads_meta_only = (pipeline['tx_safe'] and not pipeline['reads_text']
		and all(n in SAME_ON_COMPACT or n == '_raw' for n in pipe_fields))
	if not words and not other and reads_meta_only and not pipeline['returns_events']:
		findings.append(Result(UNCHANGED, ['It reads only index, host, source and time, which compact events carry '
			'as raw ones do (measured: counts by host and source equal).']))
	elif not other and reads_meta_only:
		findings.append(Result(NEEDS_TX, [readme('words') if words else readme('no_keywords'),
			'It reads only the events\' text and metadata.']))
	else:
		reasons = [readme('words')] if words else ([] if field_names else [readme('no_keywords')])
		reasons.append('`tx` gives each expanded event the search-time fields of its original sourcetype.')
		if 'sourcetype' in field_names:
			reasons.append(readme('sourcetype'))
		findings.append(Result(NEEDS_TX, reasons))
	findings += macro_limits()
	if 'xmlns' in keys or 'privilege' in keys:
		findings.append(Result(LIMIT, [readme('xml_profile')]))
	if 'date' in keys:
		findings.append(Result(NOT_CLASSIFIED, ['It reads `date_*` fields: through `tx`, not measured.']))
	if (move.reads_attached and len(findings) == 1 and findings[0].verdict == NEEDS_TX and not words
			and not pipeline['reads_text'] and not pipeline['returns_events']):
		findings[0] = _as_typed(leaves, rest, move, findings[0])
	elif move.reads_attached and pipeline['returns_events'] and findings[0].verdict == NEEDS_TX:
		findings[0].reasons.append(readme('no_keywords'))
	result = worst(findings)
	if any(f.verdict in (NEEDS_TX, CHECK_BY_HAND) for f in findings):
		source = written
		if expanded and _time_in_macro(written, base):
			source = 'search ' + base.strip() + ''.join(' | ' + p for p in rest)
		result.edit = edit_with_macro(source) or ''
	return result


def _time_in_macro(written, base):
	"""Whether the expanded search terms hold a time term the written ones do not show (a macro's)."""
	first = split_commands(written)[0] if written else ''
	for field in TIME_FIELDS:
		pattern = r'(?<![A-Za-z0-9_])%s\s*=' % field
		if re.search(pattern, base) and not re.search(pattern, first):
			return True
	return False


# -------------------------------------------------------------------------------------------
# Searches on attached fields, with events indexed under their original sourcetype

# Commands whose field reads the rule reads; any other gives check by hand.
AS_TYPED_COMMANDS = frozenset(('stats', 'chart', 'eventstats', 'top', 'rare', 'table', 'fields', 'sort', 'where', 'eval',
	'rename', 'search', 'head', 'tail', 'reverse', 'dedup'))
# Of those, the commands whose results are rows, not events: the time and order commands after them read rows.
AS_TYPED_TRANSFORMING = frozenset(('stats', 'chart', 'top', 'rare'))
# Fields a compact event takes from its route or its time rather than from the attached list.
ROUTE_FIELDS = frozenset(('host', 'source', 'splunk_server', '_time', '_indextime'))
# Names Splunk sets or computes from the event, refused in the attached list.
SET_BY_SPLUNK = re.compile(r'^(?:_.*|host|source|sourcetype|index|splunk_server|eventtype|tag|tag::.*|punct|linecount|'
	r'date_\w+|timestartpos|timeendpos)$', re.I)
ATTACHED_NAME = re.compile(r'^[A-Za-z][A-Za-z0-9_.-]*$')
# A value of one word or number, or `*` alone: the shape of the values field searches as typed were measured with.
SINGLE_TERM = re.compile(r'^(?:[A-Za-z0-9_]+|\*)$')
# Options whose value is not a field name.
VALUE_OPTIONS = re.compile(r'(?<![A-Za-z0-9_.(])(?:limit|showcount|showperc|countfield|percentfield|useother|usenull|'
	r'otherstr|nullstr|allnum|delim|partial|sep|format|cont|span|bins|dedup_splitvals)\s*=\s*\S+', re.I)
# Keywords of those commands; every other name in their arguments is read as a field.
AS_TYPED_WORDS = frozenset(('by', 'as', 'over', 'and', 'or', 'not', 'xor', 'in', 'like', 'true', 'false', 'null', 'count',
	'asc', 'desc'))
AS_TYPED_TX = 'The edit column shows it with `tx`.'
ROUTE_REASON = 'It reads `%s`, which is not on the attached-field list; the report does not read the route the events take.'


def _sourcetypes_read(leaves, move):
	"""(the moved sourcetypes a search reads, None) or (None, why they are not known)."""
	named_st = named(leaves, 'sourcetype')
	if named_st:
		read = [s for s in named_st if not move.sourcetypes or Move.match(s, move.sourcetypes)]
	else:
		read = list(move.sourcetypes)
	if not read:
		return None, 'It names no moved sourcetype, and attached fields are listed by sourcetype.'
	wild = [s for s in read if any(c in s for c in '*?[')]
	if wild:
		return None, 'It reads sourcetypes by a wildcard (%s), and attached fields are listed by sourcetype.' % ', '.join(wild)
	return read, None


def _as_typed(leaves, rest, move, needs):
	"""
	The verdict of a search with no word and no event returned, over events indexed under their original sourcetype:
	runs as typed when every field it reads is listed as attached for each moved sourcetype it reads and every part of
	it is one this rule reads; needs tx when a field it reads is not listed; check by hand otherwise.
	"""
	hand, reads = [], []

	def term_fields(term_leaves, in_index):
		for _, n in term_leaves:
			if n[0] not in ('field', 'in'):
				continue
			name, lname = n[1], n[1].lower()
			if lname in ('index', 'sourcetype') or lname in TIME_FIELDS:
				continue
			if lname in ROUTE_FIELDS:
				hand.append(ROUTE_REASON % name)
				continue
			if not ATTACHED_NAME.match(name):
				hand.append('It reads the field `%s`, a name this rule does not read.' % name)
				continue
			reads.append(name)
			if not in_index:
				continue
			if n[0] == 'field' and n[2] == '::':
				hand.append('`%s::%s` matches an indexed field; whether the raw events index it is not in what the '
					'report reads.' % (name, n[3]))
			values = [n[3]] if n[0] == 'field' else n[2]
			odd = [v for v in values if v is None or not SINGLE_TERM.match(v)]
			if odd:
				hand.append('The value `%s` of `%s` is not one word or number, the shape searches on attached fields '
					'were measured with.' % (odd[0], name))

	term_fields(leaves, True)
	produced, transformed = set(), False
	for seg in rest:
		name, args = command_name(seg), command_args(seg)
		if not name:
			hand.append('`%s` is not a command this rule reads.' % (seg[:60] or '|'))
			continue
		if subsearches(seg):
			hand.append('It has a subsearch: [%s]' % subsearches(seg)[0][:120])
			continue
		if (name in TIME_COMMANDS and not transformed) or TIME_FUNCTIONS.search(without_quotes(args)):
			hand.append('`%s` reads the events\' time or order, which on compact events depends on the route (README, '
				'Event Time by Source).' % name)
			continue
		if name not in AS_TYPED_COMMANDS:
			hand.append('`%s` is not a command this rule reads.' % name)
			continue
		transformed = transformed or name in AS_TYPED_TRANSFORMING
		if name == 'search':
			try:
				term_fields(parse_terms(args)[0], False)
			except pp.Unparsed as e:
				hand.append('Its `search` command could not be read (%s).' % e)
			continue
		expression = name in ('eval', 'where')
		if re.search(r'[{}]' if expression else r'[{}*?"\']', without_quotes(args) if expression else args):
			hand.append('`%s` names fields by a wildcard, quotes or braces.' % name)
			continue
		if name == 'fields' and args.startswith('-'):
			continue
		text = args if expression else _without_options(args)
		outputs = set(re.findall(r'(?i)\bas\s+([A-Za-z_][A-Za-z0-9_.]*)', without_quotes(text)))
		if name == 'eval':
			outputs |= _eval_targets(without_quotes(text))
		for n in _names(text):
			if n.lower() in AS_TYPED_WORDS or n in outputs or n in produced:
				continue
			if n.lower() in ROUTE_FIELDS:
				hand.append(ROUTE_REASON % n)
				continue
			reads.append(n)
		produced |= outputs

	reads = list(dict.fromkeys(reads))
	sourcetypes, why = _sourcetypes_read(leaves, move)
	if why:
		return Result(CHECK_BY_HAND, hand + [why, AS_TYPED_TX])
	missing = [f for f in reads if any(f not in move.attached.get(s.lower(), ()) for s in sourcetypes)]
	unlisted = [s for s in sourcetypes if s.lower() not in move.attached]
	if missing or unlisted:
		said = ('It reads %s, which the attached-field list does not give for %s.' % (
			', '.join('`%s`' % f for f in missing), ', '.join(sourcetypes)) if missing else
			'The attached-field list names no field for %s.' % ', '.join(unlisted))
		return Result(NEEDS_TX, [said] + needs.reasons)
	hand += _computed(reads, sourcetypes, move)
	if hand:
		return Result(CHECK_BY_HAND, hand + [AS_TYPED_TX])
	return Result(RUNS_AS_TYPED, [readme('original_fields'), 'Every field it reads (%s) is listed as attached for %s, '
		'and it has no word.' % (', '.join(reads) or 'none past index and sourcetype', ', '.join(sourcetypes))])


# A name in a command's arguments: any run of these characters that starts with a letter or underscore.
NAME_RUN = re.compile(r'(?<![A-Za-z0-9_.:@])[A-Za-z_][A-Za-z0-9_.:@]*')


def _names(text):
	"""The names a command's arguments read, outside quotes and not called as functions; an operator between two names
	splits them."""
	plain = without_quotes(text)
	return [m.group(0) for m in NAME_RUN.finditer(plain) if plain[m.end():m.end() + 1] != '(']


def _without_options(args):
	"""A command's arguments without the options of VALUE_OPTIONS written outside parentheses."""
	depth, out, last = 0, [], 0
	marks = []
	for i, c in enumerate(args):
		depth += 1 if c == '(' else -1 if c == ')' else 0
		marks.append(depth)
	for m in VALUE_OPTIONS.finditer(args):
		if m.start() == 0 or marks[m.start() - 1] == 0:
			out.append(args[last:m.start()] + ' ')
			last = m.end()
	return ''.join(out) + args[last:]


def _eval_targets(args):
	"""The names an eval assigns: the name before the `=` of each assignment, cut at commas outside parentheses."""
	pieces, depth, start = [], 0, 0
	for i, c in enumerate(args + ','):
		depth += 1 if c == '(' else -1 if c == ')' else 0
		if c == ',' and depth == 0:
			pieces.append(args[start:i])
			start = i + 1
	return set(m.group(1) for m in (re.match(r'\s*([A-Za-z_][A-Za-z0-9_.]*)\s*=(?!=)', p) for p in pieces) if m)


def _props_outputs(key, value):
	"""The fields a props key computes at search time: a set, empty for a key that computes none, or None for a lookup
	whose outputs it does not name."""
	k = key.upper()
	if k.startswith('EVAL-'):
		return {key[5:].strip()}
	if k.startswith('FIELDALIAS-'):
		return set(re.findall(r'(?i)\bAS(?:NEW)?\s+"?([^\s",]+)', str(value)))
	if k.startswith('LOOKUP-'):
		m = re.search(r'(?i)\bOUTPUT(?:NEW)?\b(.*)$', str(value), re.S)
		if not m:
			return None
		return set(t.strip('"') for t in re.findall(r'"[^"]*"|[^\s,]+', m.group(1)) if t.lower() != 'as')
	return set()


def _computed(reads, sourcetypes, move):
	"""Reasons a field read is computed or aliased at search time by the props read, or cannot be known to be not."""
	if not reads:
		return []
	if move.props is None:
		return ['The props of the search head were not read, so the fields it computes at search time are not known.']
	found, own = [], set(s.lower() for s in sourcetypes)
	seen = set()
	for stanza, keys in move.props:
		s = stanza.lower()
		if s in own:
			seen.add(s)
		elif not (s == 'default' or s.startswith('source::') or s.startswith('host::')):
			continue
		for key, value in (keys or {}).items():
			outputs = _props_outputs(key, value)
			if outputs is None:
				found.append('props [%s] %s writes fields it does not name.' % (stanza, key))
			else:
				found += ['`%s` is computed or aliased at search time by props [%s] %s.' % (f, stanza, key)
					for f in reads if f in outputs]
	found += ['No props stanza for sourcetype %s was read, so the fields its add-on computes at search time are not '
		'known.' % s for s in sourcetypes if s.lower() not in seen]
	return found


# -------------------------------------------------------------------------------------------
# Macros, conf files, dashboards

def read_conf_text(text):
	"""Stanzas of a .conf file: name -> {key: value}; a line ending in a backslash continues on the next."""
	stanzas, current, lines, i = {}, None, text.splitlines(), 0
	while i < len(lines):
		line = lines[i]
		i += 1
		stripped = line.strip()
		if not stripped or stripped.startswith('#'):
			continue
		if stripped.startswith('[') and stripped.endswith(']'):
			current = stripped[1:-1]
			stanzas.setdefault(current, {})
			continue
		if '=' not in line or current is None:
			continue
		key, value = line.split('=', 1)
		value = value.strip()
		while value.endswith('\\') and i < len(lines):
			value = value[:-1] + '\n' + lines[i].strip()
			i += 1
		stanzas[current][key.strip()] = value
	return stanzas


class Macros(object):
	"""Macro definitions from macros.conf files; expand() writes them into a search as Splunk does, text for text."""

	def __init__(self, stanzas=None):
		self.defs = dict(stanzas or {})

	def add(self, stanzas):
		self.defs.update(stanzas)

	def expand(self, text, depth=0):
		"""(expanded text, None) or (None, reason)."""
		if depth > 20:
			return None, 'Its macros nest more than 20 deep.'
		out, i, n, quoted, changed = [], 0, len(text), False, False
		while i < n:
			c = text[i]
			if quoted:
				out.append(c)
				if c == '\\' and i + 1 < n:
					out.append(text[i + 1])
					i += 2
					continue
				quoted = c != '"'
				i += 1
				continue
			if c == '"':
				quoted = True
			elif c == '`':
				j = text.find('`', i + 1)
				if j < 0:
					return None, 'A backtick has no pair.'
				body, why = self._one(text[i + 1:j])
				if body is None:
					return None, why
				out.append(body)
				changed, i = True, j + 1
				continue
			out.append(c)
			i += 1
		result = ''.join(out)
		return self.expand(result, depth + 1) if changed else (result, None)

	def _one(self, call):
		m = re.match(r'^\s*([^(\s]+)\s*(?:\((.*)\))?\s*$', call, re.S)
		if not m:
			return None, 'Macro call `%s` was not read.' % call
		name, arg_text = m.group(1), m.group(2)
		args = _macro_args(arg_text) if arg_text is not None and arg_text.strip() else []
		stanza = self.defs.get('%s(%d)' % (name, len(args)) if args else name)
		if stanza is None:
			return None, 'Macro `%s` has no definition in what was read.' % call
		if str(stanza.get('iseval', '0')).strip().lower() in ('1', 'true', 't', 'yes'):
			return None, 'Macro `%s` is computed with eval (iseval).' % name
		body = stanza.get('definition', '')
		for k, v in zip([a.strip() for a in stanza.get('args', '').split(',') if a.strip()], args):
			body = body.replace('$%s$' % k, v)
		return body, None


def _macro_args(text):
	args, buf, quoted, depth, i = [], [], False, 0, 0
	while i < len(text):
		c = text[i]
		if quoted:
			buf.append(c)
			if c == '\\' and i + 1 < len(text):
				buf.append(text[i + 1])
				i += 2
				continue
			quoted = c != '"'
		elif c == '"':
			quoted = True
			buf.append(c)
		elif c == ',' and depth == 0:
			args.append(''.join(buf).strip())
			buf = []
		else:
			depth += 1 if c == '(' else -1 if c == ')' else 0
			buf.append(c)
		i += 1
	args.append(''.join(buf).strip())
	return [pp.unquote(a) for a in args]


def saved_search_kind(settings):
	"""alert or report, as Splunk Web lists them."""
	def on(key):
		return str(settings.get(key, '')).strip().lower() in ('1', 'true', 't', 'yes')
	scheduled = on('is_scheduled') or on('enableSched')
	alert_type = str(settings.get('alert_type', '') or '').strip().lower()
	actions = str(settings.get('actions', '') or '').strip() or any(
		k.startswith('action.') and k.count('.') == 1 and on(k) for k in settings)
	realtime = str(settings.get('dispatch.earliest_time', '')).startswith('rt')
	condition = alert_type not in ('', 'always') or bool(str(settings.get('counttype', '') or '').strip())
	if scheduled and (condition or on('alert.track') or actions or realtime):
		return 'alert'
	return 'report'


class Item(object):
	"""One object of the report: a saved search, or one search of a dashboard."""

	def __init__(self, name, app, owner, kind, search, ref=None, base_id=None, sid=None, window='', tokens=False):
		self.name, self.app, self.owner, self.kind, self.search = name, app, owner, kind, search
		self.ref, self.base_id, self.sid, self.window = ref, base_id, sid, window
		# Whether the dashboard search as written takes tokens, whose values a viewer can change.
		self.tokens = tokens
		self.base, self.post, self.result = None, [], None


def dashboard_items(name, app, owner, xml_text):
	"""The searches of one dashboard (Simple XML or Dashboard Studio) as Items, post-processes linked to their bases."""
	try:
		root = ET.fromstring(xml_text.encode('utf-8') if isinstance(xml_text, str) else xml_text)
	except ET.ParseError as e:
		return [Item(name, app, owner, 'panel', None, ref='!The dashboard XML could not be read (%s).' % e)]
	if root.find('definition') is not None:
		try:
			definition = json.loads(root.find('definition').text or '{}')
		except ValueError as e:
			return [Item(name, app, owner, 'panel', None, ref='!The dashboard definition is not JSON (%s).' % e)]
		return studio_items(name, app, owner, definition)
	if root.tag not in ('dashboard', 'form'):
		return []
	defaults = {}
	for inp in root.iter('input'):
		for tag in ('default', 'initialValue'):
			el = inp.find(tag)
			if inp.get('token') and el is not None and el.text is not None:
				defaults.setdefault(inp.get('token'), el.text.strip())
	for setter in root.iter('set'):
		if setter.get('token') and setter.text is not None:
			defaults.setdefault(setter.get('token'), setter.text.strip())
	parents = dict((c, p) for p in root.iter() for c in p)
	items, number = [], 0
	for el in root.iter():
		window = None
		if el.tag == 'search':
			q, e = el.find('query'), el.find('earliest')
			query, ref, base_id, sid = (q.text if q is not None else None), el.get('ref'), el.get('base'), el.get('id')
			window = substitute(e.text, defaults) if e is not None and e.text is not None else None
		elif el.tag in ('searchString', 'searchTemplate'):
			query, ref, base_id, sid = el.text, None, None, None
		elif el.tag == 'searchName':
			query, ref, base_id, sid = None, (el.text or '').strip(), None, None
		else:
			continue
		number += 1
		kind, title, p = 'panel', None, parents.get(el)
		while p is not None:
			if p.tag == 'input':
				kind = 'input'
			t = p.find('label' if p.tag == 'input' else 'title')
			if title is None and t is not None and t.text and p.tag not in ('dashboard', 'form'):
				title = t.text.strip()
			p = parents.get(p)
		label = '%s / %s' % (name, title or ('search %s' % sid if sid else 'search %d' % number))
		items.append(Item(label, app, owner, kind, substitute(query, defaults), ref=ref, base_id=base_id, sid=sid,
			window=window, tokens=bool(query and TOKEN.search(query))))
	return _link_bases(items)


def studio_items(name, app, owner, definition):
	sources, inputs = definition.get('dataSources') or {}, (definition.get('inputs') or {}).values()
	defaults, titles, input_ds = {}, {}, set()
	for inp in inputs:
		opts = inp.get('options') or {}
		if opts.get('token') and 'defaultValue' in opts and not isinstance(opts['defaultValue'], (dict, list)):
			defaults[opts['token']] = str(opts['defaultValue'])
		ds = (inp.get('dataSources') or {}).get('primary')
		if ds:
			input_ds.add(ds)
	for viz in (definition.get('visualizations') or {}).values():
		ds = (viz.get('dataSources') or {}).get('primary')
		if ds and viz.get('title'):
			titles.setdefault(ds, viz['title'])
	items = []
	for ds_id, ds in sources.items():
		opts = ds.get('options') or {}
		label = '%s / %s' % (name, titles.get(ds_id) or ds.get('name') or ds_id)
		kind = 'input' if ds_id in input_ds else 'panel'
		window = (opts.get('queryParameters') or {}).get('earliest')
		window = substitute(str(window), defaults) if window is not None else None
		if ds.get('type') == 'ds.search':
			items.append(Item(label, app, owner, kind, substitute(opts.get('query'), defaults), sid=ds_id, window=window,
				tokens=bool(TOKEN.search(str(opts.get('query') or '')))))
		elif ds.get('type') == 'ds.chain':
			items.append(Item(label, app, owner, kind, substitute(opts.get('query'), defaults), base_id=opts.get('extend'),
				sid=ds_id, window=window, tokens=bool(TOKEN.search(str(opts.get('query') or '')))))
		elif ds.get('type') == 'ds.savedSearch':
			items.append(Item(label, app, owner, kind, None, ref=opts.get('ref'), sid=ds_id))
	return _link_bases(items)


def _link_bases(items):
	by_id = dict((i.sid, i) for i in items if i.sid)
	for item in items:
		if item.base_id:
			item.base = by_id.get(item.base_id)
			if item.base is None:
				item.ref = '!It post-processes base search %s, which the dashboard does not define.' % item.base_id
			else:
				item.base.post.append(item)
	for item in items:
		if item.post and item.base is None:
			item.kind = 'base search'
	return items


def substitute(query, defaults):
	"""A dashboard search with its tokens replaced by their default values. A token without one is replaced by a
	placeholder where it is a field's value, and otherwise makes the text a reason, starting with '!'."""
	if query is None:
		return None
	missing = []

	def one(m):
		if m.group(1) in defaults:
			return defaults[m.group(1)]
		before = query[:m.start()]
		if re.search(r'(?:!=|<=|>=|=|<|>)\s*"?$', before) and not re.search(
				r'(?<![A-Za-z0-9_])(?:index|sourcetype)\s*(?:=|::)\s*"?$', before):
			return TOKEN_VALUE
		missing.append(m.group(1))
		return m.group(0)
	text = TOKEN.sub(one, query)
	return '!Dashboard token $%s$ has no default value.' % missing[0] if missing else text


# -------------------------------------------------------------------------------------------
# Sources: files and REST

def _path_scope(path, root):
	"""(app, owner) of a file under .../apps/<app>/... or .../users/<owner>/<app>/..."""
	parts = os.path.relpath(path, root).split(os.sep)
	for k, p in enumerate(parts[:-1]):
		if p == 'users' and k + 2 < len(parts) - 1:
			return parts[k + 2], parts[k + 1]
		if p == 'apps' and k + 1 < len(parts) - 1:
			return parts[k + 1], 'nobody'
	for k, p in enumerate(parts[:-1]):
		if p in ('default', 'local') and k > 0:
			return parts[k - 1], 'nobody'
	return '-', '-'


def _read(path):
	with open(path, encoding='utf-8', errors='replace') as f:
		return f.read()


class DirSource(object):
	"""savedsearches.conf, macros.conf and dashboard files under a folder (default/ read before local/)."""

	def __init__(self, root, apps=()):
		paths = []
		for dirpath, dirnames, filenames in os.walk(root):
			dirnames.sort()
			paths += [os.path.join(dirpath, f) for f in sorted(filenames)]
		paths.sort(key=lambda p: (os.sep + 'local' + os.sep in p, p))
		self.macros, saved, self.dashboards, self.props, self.props_entries = Macros(), {}, [], {}, []
		for path in paths:
			if os.path.basename(path) == 'macros.conf':
				self.macros.add(read_conf_text(_read(path)))
			elif os.path.basename(path) == 'props.conf':
				for stanza, settings in read_conf_text(_read(path)).items():
					self.props.setdefault(stanza, {}).update(settings)
					self.props_entries.append((stanza, settings))
		for path in paths:
			base = os.path.basename(path)
			app, owner = _path_scope(path, root)
			if apps and app not in apps:
				continue
			if base == 'savedsearches.conf':
				for stanza, settings in read_conf_text(_read(path)).items():
					if stanza != 'default':
						saved.setdefault((app, owner, stanza), {}).update(settings)
			elif base.endswith('.xml'):
				text = _read(path)
				if re.search(r'<(?:dashboard|form)\b', text[:4000]):
					self.dashboards += dashboard_items(os.path.splitext(base)[0], app, owner, text)
			elif base.endswith('.json'):
				try:
					definition = json.loads(_read(path))
				except ValueError:
					continue
				if isinstance(definition, dict) and 'dataSources' in definition:
					self.dashboards += studio_items(os.path.splitext(base)[0], app, owner, definition)
		self.saved = [Item(stanza, app, owner, saved_search_kind(s), s.get('search', ''),
			window=s.get('dispatch.earliest_time', '')) for (app, owner, stanza), s in sorted(saved.items()) if 'search' in s]

	def items(self):
		return self.saved, self.dashboards

	def indexed_as(self):
		return indexed_as_of(self.props)

	def props_read(self):
		"""[(stanza, {key: value})] of every props.conf read, one entry per file."""
		return self.props_entries

	def expand(self, item, text):
		text = strip_comments(text)
		if '`' not in text:
			return None
		expanded, why = self.macros.expand(text)
		return expanded if expanded is not None else '!' + why


class TlsVerifyError(Exception):
	"""The certificate of the management port did not verify; str() is one line for the person running the tool."""

	def __init__(self, url, detail):
		Exception.__init__(self, 'the certificate of %s did not verify (%s); add --tls-ca-file with the PEM file of the '
			'authority that signed it, or, for an instance with Splunk\'s default self-signed certificate, --tls-verify off'
			% (url, detail))


def _certificate_failure(e):
	"""The verification message of an exception urlopen raised for a certificate that did not verify, or None."""
	reason = getattr(e, 'reason', e)
	if isinstance(reason, ssl.SSLCertVerificationError):
		return getattr(reason, 'verify_message', None) or str(reason)
	if isinstance(reason, ssl.SSLError) and 'CERTIFICATE_VERIFY_FAILED' in str(reason):
		return 'CERTIFICATE_VERIFY_FAILED'
	return None


class Splunkd(object):
	"""The search head's management port (REST, JSON)."""

	def __init__(self, url, auth=None, token=None, tls_verify=True, ca_file=None):
		self.url = url.rstrip('/')
		self.headers = {}
		if token:
			self.headers['Authorization'] = 'Splunk %s' % token
		elif auth:
			self.headers['Authorization'] = 'Basic ' + base64.b64encode(auth.encode('utf-8')).decode('ascii')
		self.ctx = None
		if not tls_verify:
			self.ctx = ssl.create_default_context()
			self.ctx.check_hostname = False
			self.ctx.verify_mode = ssl.CERT_NONE
		elif ca_file:
			# Certificates are checked against these authorities only, host name included.
			self.ctx = ssl.create_default_context(cafile=ca_file)

	def call(self, method, path, params=None):
		params = dict(params or {}, output_mode='json')
		url, data = self.url + path, None
		if method == 'GET':
			url += '?' + urllib.parse.urlencode(params)
		else:
			data = urllib.parse.urlencode(params).encode('ascii')
		req = urllib.request.Request(url, data=data, method=method, headers=self.headers)
		try:
			res = urllib.request.urlopen(req, context=self.ctx, timeout=120)
		except (urllib.error.URLError, ssl.SSLError) as e:
			detail = _certificate_failure(e)
			if detail is None:
				raise
			parts = urllib.parse.urlsplit(req.full_url)
			raise TlsVerifyError('%s://%s' % (parts.scheme, parts.netloc), detail)
		with res:
			body = res.read()
		return json.loads(body) if body.strip() else {}


class RestSource(object):
	"""Saved searches and views over the management port; macros expanded by Splunk's search parser."""

	def __init__(self, splunkd, apps=()):
		self.splunkd, self.apps = splunkd, set(apps)

	def _entries(self, path):
		res = self.splunkd.call('GET', path, {'count': 0})
		return [e for e in res.get('entry', []) if not self.apps or e.get('acl', {}).get('app') in self.apps]

	def items(self):
		saved, dashboards = [], []
		for e in self._entries('/servicesNS/-/-/saved/searches'):
			c, acl = e.get('content', {}), e.get('acl', {})
			saved.append(Item(e.get('name'), acl.get('app', '-'), acl.get('owner', '-'), saved_search_kind(c),
				c.get('search', ''), window=c.get('dispatch.earliest_time', '')))
		for e in self._entries('/servicesNS/-/-/data/ui/views'):
			c, acl = e.get('content', {}), e.get('acl', {})
			if str(c.get('isDashboard', '1')).strip().lower() in ('0', 'false'):
				continue
			dashboards += dashboard_items(e.get('name'), acl.get('app', '-'), acl.get('owner', '-'), c.get('eai:data') or '')
		return saved, dashboards

	def props_read(self):
		"""[(stanza, {key: value})] of the props on this search head, one entry per app; None when unreadable."""
		if not hasattr(self, '_props'):
			try:
				entries = self.splunkd.call('GET', '/servicesNS/-/-/configs/conf-props', {'count': 0}).get('entry', [])
				self._props = [(e.get('name'), e.get('content') or {}) for e in entries]
			except (urllib.error.URLError, ValueError):
				self._props = None
		return self._props

	def indexed_as(self):
		"""indexed_as_of the props this search head holds; None when they cannot be read."""
		entries = self.props_read()
		if entries is None:
			return None
		props = {}
		for name, content in entries:
			props.setdefault(name, {}).update(content)
		return indexed_as_of(props)

	def expand(self, item, text):
		"""The search with Splunk's own expansion of its macros, None when it has none, or '!<reason>'."""
		text = strip_comments(text)
		if '`' not in text:
			return None
		q = text.strip()
		generating = q.startswith('|')
		if not generating and not re.match(r'^search\b', q):
			q = 'search ' + q
		owner = item.owner if item.owner not in ('-', '', None) else 'nobody'
		app = item.app if item.app not in ('-', '', None) else 'search'
		path = '/servicesNS/%s/%s/search/parser' % (urllib.parse.quote(owner, safe=''), urllib.parse.quote(app, safe=''))
		try:
			res = self.splunkd.call('POST', path, {'q': q, 'parse_only': 'true'})
		except urllib.error.HTTPError as e:
			return '!Splunk\'s search parser refused it (%s).' % _http_message(e)
		commands = res.get('commands') or []
		if not commands:
			return '!Splunk\'s search parser returned no commands.'
		pieces = []
		for k, c in enumerate(commands):
			raw = (c.get('rawargs') or '').strip()
			pieces.append(raw if k == 0 and not generating and c.get('command') == 'search' else
				('%s %s' % (c.get('command'), raw)).strip())
		return ('| ' if generating else '') + ' | '.join(pieces)


def _http_message(e):
	try:
		body = json.loads(e.read().decode('utf-8', 'replace'))
		return '; '.join(m.get('text', '') for m in body.get('messages', [])) or str(e)
	except Exception:
		return str(e)


# -------------------------------------------------------------------------------------------
# The report

def _window(item):
	"""The earliest time a search runs over: its own, else its base search's (a post-process runs on its base's events)."""
	seen = set()
	while item is not None and id(item) not in seen:
		seen.add(id(item))
		if item.base is None or item.window not in (None, ''):
			return item.window
		item = item.base
	return None


def full_search(item, seen=None):
	"""A dashboard search with the base searches it post-processes in front of it."""
	if item.base is None:
		return item.search
	seen = set() if seen is None else seen
	if id(item) in seen:
		return '!Its base searches form a loop.'
	seen.add(id(item))
	base = full_search(item.base, seen)
	if base is not None and base.startswith('!'):
		return '!It post-processes base search %s: %s' % (item.base.sid or item.base.name, base[1:])
	if item.search is not None and item.search.startswith('!'):
		return item.search
	if base is None or item.search is None:
		return '!It post-processes a base search that has no search text.'
	post = item.search.strip()
	post = post[1:].strip() if post.startswith('|') else post
	return base.rstrip() + (' | ' + post if post else '')


POST_PROCESS = 'It post-processes base search %s'
APP = 'tenx-for-splunk'


def _takes_tokens(item):
	seen = set()
	while item is not None and id(item) not in seen:
		seen.add(id(item))
		if item.tokens:
			return True
		item = item.base
	return False


def classify_item(source, item, move):
	if item.app == APP:
		return Result(UNCHANGED, ['It is a search of this app, written for compact events.'])
	text = full_search(item)
	if text is None:
		return Result(NOT_CLASSIFIED, ['It has no search text.'])
	if text.startswith('!'):
		return Result(NOT_CLASSIFIED, [text[1:]])
	result = classify(text, move, item.kind, source.expand(item, text), _window(item))
	if result.verdict == RUNS_AS_TYPED and _takes_tokens(item):
		result = Result(CHECK_BY_HAND, ['Its search takes dashboard tokens, whose values a viewer can change to any text.',
			AS_TYPED_TX], edit_with_macro(text) or '')
	if item.base is not None:
		where = ('; the edit goes in the base search, and the edit column shows the two together' if result.edit else '')
		result.reasons.insert(0, '%s%s.' % (POST_PROCESS % (item.base.sid or item.base.name), where))
	return result


def run(source, move):
	saved, dashboards = source.items()
	by_name = {}
	for item in saved:
		item.result = classify_item(source, item, move)
		by_name.setdefault(item.name, item)
	for item in dashboards:
		if item.ref is not None:
			if item.ref.startswith('!'):
				item.result = Result(NOT_CLASSIFIED, [item.ref[1:]])
			elif item.ref in by_name:
				r = by_name[item.ref].result
				item.result = Result(r.verdict, ['It runs saved search "%s": %s' % (item.ref, r.reason)], r.edit)
				item.search, item.window = by_name[item.ref].search, by_name[item.ref].window
				if item.post:
					item.result = None
			else:
				item.result = Result(NOT_CLASSIFIED, ['It runs saved search "%s", which was not read.' % item.ref])
	for item in dashboards:
		_base_result(source, item, move)
	return saved + dashboards


def _base_result(source, item, move):
	"""The result of a dashboard search, its post-processes first: a base search takes the worst of theirs."""
	if item.result is not None:
		return item.result
	if not item.post:
		item.result = classify_item(source, item, move)
		return item.result
	item.result = Result(NOT_CLASSIFIED, ['Its post-process searches form a loop.'])
	found = [_base_result(source, p, move) for p in item.post] + ([classify_item(source, item, move)] if item.base else [])
	result = worst(found)
	result.reasons = [x for x in result.reasons if not x.startswith(POST_PROCESS % '')]
	result.reasons.insert(0, 'It is the base search of %d post-process search%s; the verdict is the worst of theirs.' % (
		len(item.post), '' if len(item.post) == 1 else 'es'))
	needs = [p.result.verdict for p in item.post]
	if item.base is None and any(v in (NEEDS_TX, LIMIT, CHECK_BY_HAND) for v in needs):
		result.edit = edit_with_macro(item.search) or ''
	elif item.base is not None:
		result.edit = ''
	item.result = result
	return result


def summary(items):
	counts = dict((v, 0) for v in VERDICTS)
	for item in items:
		counts[item.result.verdict] += 1
	return '%d objects: %s' % (len(items), ', '.join('%d %s' % (counts[v], v) for v in SUMMARY_ORDER))


COLUMNS = ('object', 'app', 'owner', 'kind', 'verdict', 'reason')


def rows(items):
	return [(i.name, i.app, i.owner, i.kind, i.result.verdict, i.result.reason, _shown(i), i.result.edit or '')
		for i in items]


def _shown(item):
	text = full_search(item) if item.base is not None else item.search
	return '' if text is None or text.startswith('!') else text


def print_table(items, out):
	data = [r[:6] for r in rows(items)]
	widths = [min(max([len(COLUMNS[k])] + [len(str(r[k])) for r in data]), 60) for k in range(5)]

	def line(r):
		return '  '.join(str(r[k])[:widths[k]].ljust(widths[k]) for k in range(5)) + '  ' + str(r[5])
	out.write(line(COLUMNS) + '\n')
	for r in data:
		out.write(line(r) + '\n')


def write_csv(items, path):
	with open(path, 'w', newline='', encoding='utf-8') as f:
		w = csv.writer(f)
		w.writerow(COLUMNS + ('search', 'edit'))
		w.writerows(rows(items))


def build_parser():
	ap = argparse.ArgumentParser(description='Which saved searches, alerts and dashboard panels change when sources move '
		'to compact events.')
	src = ap.add_mutually_exclusive_group(required=True)
	src.add_argument('--splunkd', help='management URL of the search head, e.g. https://127.0.0.1:8089')
	src.add_argument('--dir', help='a folder holding savedsearches.conf, macros.conf and dashboard XML or JSON files, '
		'read in place of a search head (for example a copy of its etc/apps and etc/users)')
	ap.add_argument('--sourcetype', action='append', default=[],
		help='an original sourcetype that moves to compact events (repeatable; wildcards allowed)')
	ap.add_argument('--index', action='append', default=[],
		help='an index whose events move to compact events (repeatable; wildcards allowed)')
	ap.add_argument('--indexed-as', choices=(AS_COMPACT, AS_ORIGINAL),
		help='the sourcetype the moved events are indexed under: tenx_encoded, as the app ships, or original, with the '
			'props line of the README\'s Compact Events Under the Original Sourcetype. Without it the tool reads the props '
			'it can see, and takes tenx_encoded when none sets that line')
	ap.add_argument('--attached-field', action='append', default=[], metavar='SOURCETYPE:FIELD',
		help='with events indexed under their original sourcetype: a field the Receiver attaches to every compact event '
			'of that sourcetype (repeatable; the sourcetype ends at the last colon). A search that reads only such fields '
			'and no word is given runs as typed')
	ap.add_argument('--attached-fields-file', metavar='FILE',
		help='a file of SOURCETYPE:FIELD lines, read as --attached-field; blank lines and lines starting with # are '
			'skipped')
	ap.add_argument('--app', action='append', default=[], help='report only the objects of this app (repeatable)')
	ap.add_argument('--csv', help='also write the report to this CSV file, with each search and its edit')
	ap.add_argument('--splunkd-auth-env', default='TENX_SPLUNKD_AUTH',
		help='environment variable holding user:password (default TENX_SPLUNKD_AUTH)')
	ap.add_argument('--splunkd-token-env', default='TENX_SPLUNKD_TOKEN',
		help='environment variable holding a Splunk authentication token, used instead of user:password '
			'(default TENX_SPLUNKD_TOKEN)')
	ap.add_argument('--tls-verify', choices=('on', 'off'), default='on',
		help='off: accept the search head\'s certificate without checking it (Splunk\'s default self-signed one)')
	ap.add_argument('--tls-ca-file', help='PEM file of the authority that signed the search head\'s certificate')
	return ap


def attached_fields(values, sourcetypes, path=None):
	"""{sourcetype: fields} of SOURCETYPE:FIELD values and of the lines of the file at `path`; ValueError names the
	first that is not one, or that names a sourcetype --sourcetype does not."""
	entries = [('--attached-field %s' % v, v) for v in values]
	if path:
		try:
			lines = _read(path).splitlines()
		except OSError as e:
			raise ValueError('--attached-fields-file %s: %s' % (path, e.strerror or e))
		entries += [('%s line %d' % (path, k + 1), line) for k, line in enumerate(lines)
			if line.strip() and not line.strip().startswith('#')]
	found = {}
	for where, value in entries:
		st, sep, field = value.strip().rpartition(':')
		st, field = st.strip(), field.strip()
		if sep and SET_BY_SPLUNK.match(field):
			raise ValueError('%s: %s is a field Splunk sets, not one the Receiver attaches' % (where, field))
		if not sep or not st or any(c in st for c in '*?[') or not ATTACHED_NAME.match(field):
			raise ValueError('%s: write it as SOURCETYPE:FIELD, with no wildcard' % where)
		if sourcetypes and not Move.match(st, sourcetypes):
			raise ValueError('%s: %s is not a sourcetype given to --sourcetype' % (where, st))
		found.setdefault(st, set()).add(field)
	return found


def main(argv=None, out=None):
	out = out or sys.stdout
	args = build_parser().parse_args(argv)
	try:
		attached = None
		if args.attached_field or args.attached_fields_file:
			attached = attached_fields(args.attached_field, args.sourcetype, args.attached_fields_file)
		move = Move(args.sourcetype, args.index, attached=attached)
	except ValueError as e:
		sys.stderr.write('tenx_search_report: %s\n' % e)
		return 2
	if args.dir:
		if not os.path.isdir(args.dir):
			sys.stderr.write('tenx_search_report: --dir %s is not a folder\n' % args.dir)
			return 2
		source = DirSource(args.dir, args.app)
		move.indexed_as = args.indexed_as or source.indexed_as() or AS_COMPACT
		move.props = source.props_read()
		items = run(source, move)
	else:
		auth, token = os.environ.get(args.splunkd_auth_env), os.environ.get(args.splunkd_token_env)
		if not auth and not token:
			sys.stderr.write('tenx_search_report: set %s or %s\n' % (args.splunkd_token_env, args.splunkd_auth_env))
			return 2
		splunkd = Splunkd(args.splunkd, auth=auth, token=token, tls_verify=args.tls_verify == 'on',
			ca_file=args.tls_ca_file)
		try:
			source = RestSource(splunkd, args.app)
			move.indexed_as = args.indexed_as or source.indexed_as() or AS_COMPACT
			move.props = source.props_read()
			items = run(source, move)
		except TlsVerifyError as e:
			sys.stderr.write('tenx_search_report: %s\n' % e)
			return 1
		except urllib.error.URLError as e:
			sys.stderr.write('tenx_search_report: %s: %s\n' % (args.splunkd, getattr(e, 'reason', e)))
			return 1
	print_table(items, out)
	out.write(summary(items) + '\n')
	out.write('compact events read as indexed under: %s\n' % (
		COMPACT_SOURCETYPE if move.indexed_as == AS_COMPACT else 'the original sourcetype' if move.indexed_as == AS_ORIGINAL
		else 'tenx_encoded or the original sourcetype, by source or host'))
	if move.attached is not None and not move.reads_attached:
		out.write('attached fields not used: they apply to compact events indexed under the original sourcetype\n')
	if args.csv:
		write_csv(items, args.csv)
		out.write('wrote %s\n' % args.csv)
	return 0


if __name__ == '__main__':
	sys.exit(main())
