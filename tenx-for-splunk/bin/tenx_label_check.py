"""
The labelled field check, run by `| tenxlabelcheck` and the "Labelled Field Check" saved search.

For each sourcetype with labelled events over five minutes ending ten minutes ago:

(a) fast mode gives each event the value of every pair in its text, once, unless a calculated field, a lookup with
    OUTPUT or an alias of the sourcetype or source sets that name, or Splunk sets it on every event (eventtype, tag,
    host, ...);
(b) every field verbose mode gives counts the same at fast mode, and none is named for a code or `_`;
(c) `tx` refuses none of the events;
(d) every id they name has a labelled template in tenx_dml;
(e) every code in their keys is one this app knows.

A failure names the field. (a) reads at most SAMPLE events per sourcetype. The TEMPLATE_RECORDS row fails on labelled
template records Consume KV refused (template-id or hash-conflict). The FIELD_REPLAY row checks (f): over the last
REPLAY_DAYS days, every compact event that carries an original sourcetype is in an index the tenx-events macro names,
when it names any, and the field replay covers that sourcetype.

Every search of events names index=*, which the macro narrows to its own indexes: with no index term, a search reads only the
default indexes of the user who runs it.
"""
import configparser
import os
import re

SAMPLE = 2000
LABELLED = r'^~\([A-Za-z0-9]{10}!?(?: |$)'
BASE = 'search index=* `tenx-events` | regex _raw="%s"' % LABELLED
# A key as the text holds it: a name written in full, or codes joined with + (one field per code).
KEY = r'[A-Za-z_][A-Za-z0-9_./+-]*'
HEADER = re.compile(r'^~\([A-Za-z0-9]{10}!?(?: [0-9][0-9.]*)?')
# The character between a key and its value, and the one between a field name and its value in a NAME=VALUE pair, whose
# value is bare.
SEP = '|'
NAME_SEP = '='
NAME = r'[A-Za-z_][A-Za-z0-9_.]*'
PAIR = re.compile(r' (?:(%s)%s|(%s)%s(?!"))' % (KEY, re.escape(SEP), NAME, NAME_SEP))
CLOSE = re.compile(r'"(?= (?:%s%s|%s%s[^ \t\n\v\f\r"|]+(?: |$))|$)' % (KEY, re.escape(SEP), NAME, NAME_SEP))
# Fields every event has, which no labelled rule gives.
OWN = re.compile(r'^(_.*|date_.*|tenx_.*|index|source|sourcetype|host|splunk_server|splunk_server_group|linecount|punct|'
	r'eventtype|tag|tag::.*|timestartpos|timeendpos)$')

PASS, FAIL = 'pass', 'fail'
# Every key of two characters is a code.
CODE = re.compile(r'^[A-Za-z][A-Za-z0-9]$')


def window(now):
	"""(earliest, latest) epoch seconds of the five whole minutes ending ten minutes before now, fixed for all searches."""
	m = int(now) // 60 * 60
	return str(m - 900), str(m - 600)


# In the REGEX of a codes transform ([tenxl], [tenxl-2] and so on), codes are grouped by first character,
# A(?:(?=[..., and each code's second character is followed by a condition on the group that holds its value,
# 0(?(2)|...; FORMAT names that group's field.
FIRST = re.compile(r'([A-Za-z])\(\?:\(\?=\[|([A-Za-z0-9])\(\?\((\d+)\)\|')
CODES_RULE = re.compile(r'^tenxl(?:-[0-9]+)?$')


def names(transforms_path):
	"""{code: name} of the app's codes transforms."""
	conf = configparser.RawConfigParser(strict=False, interpolation=None)
	conf.optionxform = str
	conf.read(transforms_path, encoding='utf-8')
	out = {}
	for rule in [s for s in conf.sections() if CODES_RULE.match(s)]:
		by_group = dict((int(g), n) for n, g in re.findall(r'(\S+)::\$(\d+)', conf.get(rule, 'FORMAT')))
		first = None
		for m in FIRST.finditer(conf.get(rule, 'REGEX')):
			if m.group(1):
				first = m.group(1)
			else:
				out[first + m.group(2)] = by_group[int(m.group(3))]
	return out


def default_transforms():
	return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'default', 'transforms.conf')


def pairs(text):
	"""[(keys, value)] of a labelled event's text, keys the codes or the name of the pair; None when the text does not read as one."""
	m = HEADER.match(text)
	if not m:
		return None
	pos, out = m.end(), []
	while pos < len(text):
		k = PAIR.match(text, pos)
		if not k:
			return None
		pos = k.end()
		if text.startswith('"', pos):
			c = CLOSE.search(text, pos + 1)
			if not c:
				return None
			value, pos = text[pos + 1:c.start()], c.end()
		else:
			end = text.find(' ', pos)
			end = len(text) if end < 0 else end
			value, pos = text[pos:end], end
		out.append(([k.group(2)] if k.group(2) else k.group(1).split('+'), value))
	return out


def expected(text, codes):
	"""{name: value} the rules should give an event: a pair with a value, each code of a joined key, `_` pairs left out."""
	found = pairs(text)
	if found is None:
		return None
	return dict((codes.get(k, k), v) for keys, v in found if keys != ['_'] and v != '' for k in keys)


def unknown_codes(text, codes):
	"""The codes the keys of an event's text hold that are not in codes."""
	known = set(codes) | set(codes.values())
	return set(k for keys, _ in pairs(text) or [] for k in keys if CODE.match(k) and k not in known)


def quote(name):
	return '"%s"' % name.replace('\\', '\\\\').replace('"', '\\"')


def sample_search(sourcetype, fields=None):
	tail = ' | fields _raw, sourcetype, source' + ''.join(', ' + quote(f) for f in fields or [])
	return '%s | search sourcetype=%s | head %d%s' % (BASE, quote(sourcetype), SAMPLE, tail)


def count_search(sourcetype, fields):
	counts = ', '.join('count(%s) as tenx_c%d' % (quote(f), i) for i, f in enumerate(fields))
	return '%s | search sourcetype=%s | stats count as tenx_events%s' % (BASE, quote(sourcetype), ', ' + counts if counts else '')


def summary_search(sourcetype):
	return '%s | search sourcetype=%s | fieldsummary | fields field, count' % (BASE, quote(sourcetype))


SOURCETYPES = BASE + ' | stats count by sourcetype'
PROPS = '| rest /servicesNS/-/-/configs/conf-props count=0 splunk_server=local | fields title, EVAL-*, LOOKUP-*, FIELDALIAS-*'
REFUSED = 'search index=* `tx` | where isnotnull(tenx_expand_refused) | regex _raw="%s" | stats count by sourcetype, tenx_expand_refused' % LABELLED
NO_TEMPLATE = (BASE + r' | eval tenx_id=substr(replace(_raw, "^~\(", ""), 1, 10)'
	' | lookup tenx-dml-lookup _key AS tenx_id OUTPUT template_encoding AS tenx_held | where isnull(tenx_held)'
	' | stats count, dc(tenx_id) as ids, values(tenx_id) as some by sourcetype')
REFUSED_TEMPLATES = ('| inputlookup tenx-dml-refused-lookup'
	' | where reason="template-id" OR (reason="hash-conflict" AND like(pattern, "{\\"templateHash\\": %\\"templateEncoding\\": \\"labelled\\"%"))'
	' | stats count, dc(template_key) as ids, values(template_key) as some, values(reason) as reasons')
TEMPLATE_RECORDS = '(template records)'
# (f): every original sourcetype of the compact events any index holds, those in the indexes the tenx-events macro names
# (every index when it names none), and those the field replay covers (a stanza of tenx_replay.conf, which tenxreplay
# writes).
REPLAY_DAYS = 7
REPLAY_SEEN = '| tstats count where index=* tenx_sourcetype::* earliest=-%dd latest=now by tenx_sourcetype' % REPLAY_DAYS
REPLAY_READ = '| tstats count where index=* `tenx-events` earliest=-%dd latest=now by tenx_sourcetype' % REPLAY_DAYS
REPLAY_BUILT = '| rest /servicesNS/nobody/tenx-for-splunk/configs/conf-tenx_replay count=0 splunk_server=local | fields title'
FIELD_REPLAY = '(field replay)'
INDEX_FIX = 'add those indexes to the tenx-events macro, then run | tenxreplay'
REPLAY_FIX = 'run | tenxreplay'
SOME = 5


def values(v):
	return v if isinstance(v, list) else [] if v is None else [v]


def source_matches(pattern, source):
	"""A props.conf [source::<pattern>]: ... matches anything, * anything but a path separator."""
	out, i = '', 0
	while i < len(pattern):
		if pattern.startswith('...', i):
			out, i = out + '.*', i + 3
			continue
		c = pattern[i]
		out += '[^/\\\\]*' if c == '*' else c if c in '(|)' else re.escape(c)
		i += 1
	return re.fullmatch(out, source or '') is not None


def lookup_outputs(value):
	"""The fields a LOOKUP- setting overwrites: those after OUTPUT, each under its AS name; OUTPUTNEW keeps a value."""
	m = re.search(r'\bOUTPUT\s+(.+)$', value, re.I)
	tokens = [t.strip('"') for t in re.split(r'[\s,]+', m.group(1)) if t] if m else []
	out, i = [], 0
	while i < len(tokens):
		if i + 2 < len(tokens) and tokens[i + 1].upper() == 'AS':
			out.append(tokens[i + 2])
			i += 3
		else:
			out.append(tokens[i])
			i += 1
	return out


def recalculated(props, sourcetype, sources):
	"""Names the search-time settings of the sourcetype, or of a source among sources, set over an extracted value."""
	out = set()
	for row in props:
		title = row.get('title') or ''
		if title != sourcetype and not (title.startswith('source::') and any(source_matches(title[8:], s) for s in sources)):
			continue
		for key, value in row.items():
			if not value or not isinstance(value, str):
				continue
			if key.startswith('EVAL-'):
				out.add(key[len('EVAL-'):])
			elif key.startswith('LOOKUP-'):
				out.update(lookup_outputs(value))
			elif key.startswith('FIELDALIAS-'):
				out.update(m.group(1) for m in re.finditer(r'\S+\s+AS\s+(\S+)', value, re.I))
	return out


def check_sample(rows, codes):
	"""(a) over the rows of sample_search: {name: [events holding the pair, events given its value once]}."""
	out = {}
	for row in rows:
		want = expected(row.get('_raw') or '', codes)
		if want is None:
			continue
		for name, value in want.items():
			held = out.setdefault(name, [0, 0])
			held[0] += 1
			if values(row.get(name)) == [value]:
				held[1] += 1
	return out


def some(row):
	"""The first SOME ids of a row of NO_TEMPLATE or REFUSED_TEMPLATES, as text."""
	return ' '.join(sorted(values(row.get('some')))[:SOME])


def check(run, codes):
	"""
	Rows, one per sourcetype with labelled events, from run(search, level) -> result rows. codes: {code: name}.
	"""
	rows = []
	refused = {}
	for r in run(REFUSED, 'fast'):
		refused.setdefault(r.get('sourcetype'), []).append('%s: %s' % (r.get('tenx_expand_refused'), r.get('count')))
	no_template = dict((r.get('sourcetype'), r) for r in run(NO_TEMPLATE, 'fast'))
	props = run(PROPS, 'fast')
	for st in sorted(r.get('sourcetype') for r in run(SOURCETYPES, 'fast')):
		problems = []
		first = run(sample_search(st), 'fast')
		listed = sorted(set(n for row in first for n in (expected(row.get('_raw') or '', codes) or {})))
		held = check_sample(run(sample_search(st, listed), 'fast'), codes)
		redefined = recalculated(props, st, set(r.get('source') for r in first))
		unknown = {}
		for row in first:
			for c in unknown_codes(row.get('_raw') or '', codes):
				unknown[c] = unknown.get(c, 0) + 1
		for name, (n, ok) in sorted(held.items()):
			if ok != n and name not in redefined and name not in unknown and not OWN.match(name):
				problems.append('(a) %s: %d of %d events' % (name, ok, n))
		summary = dict((r.get('field'), int(r.get('count') or 0)) for r in run(summary_search(st), 'verbose'))
		fields = sorted(f for f in summary if f and not OWN.match(f))
		for f in sorted(f for f in set(summary) & (set(codes) | set(unknown) | {'_'}) if summary[f]):
			problems.append('(b) %s: a field named for a code' % f)
		# count(<field>) counts the values of a multivalue field and fieldsummary counts events, so both modes count
		# with the same search.
		fast = run(count_search(st, fields), 'fast')
		fast = fast[0] if fast else {}
		slow = run(count_search(st, fields), 'verbose') if fields else []
		slow = slow[0] if slow else {}
		for i, f in enumerate(fields):
			got, want = int(fast.get('tenx_c%d' % i) or 0), int(slow.get('tenx_c%d' % i) or 0)
			if got != want:
				problems.append('(b) %s: %d at fast mode, %d at verbose' % (f, got, want))
		for c, n in sorted(unknown.items()):
			problems.append('(e) %s: a code this app does not know, in %d of %d sampled events' % (c, n, len(first)))
		for r in refused.get(st, []):
			problems.append('(c) tx refused %s' % r)
		if st in no_template:
			r = no_template[st]
			problems.append('(d) %s events name %s ids with no labelled template: %s' % (r.get('count'), r.get('ids'), some(r)))
		rows.append({'sourcetype': st, 'status': FAIL if problems else PASS, 'events': fast.get('tenx_events', 0),
			'names': len(held), 'fields': len(fields), 'problems': problems})
	for r in run(REFUSED_TEMPLATES, 'fast'):
		if int(r.get('count') or 0):
			rows.append({'sourcetype': TEMPLATE_RECORDS, 'status': FAIL, 'events': 0, 'names': 0, 'fields': 0, 'problems': [
				'%s labelled template records refused (%s): %s' % (r.get('count'), ', '.join(sorted(values(r.get('reasons')))), some(r))]})
	replay = replay_problems(run)
	if replay:
		rows.append({'sourcetype': FIELD_REPLAY, 'status': FAIL, 'events': 0, 'names': 0, 'fields': 0, 'problems': replay})
	return rows


def replay_problems(run):
	"""(f): one problem per original sourcetype whose compact events `tx` gives only the fields in their text, then the fix."""
	def counts(search):
		out = {}
		for r in run(search, 'fast'):
			st = r.get('tenx_sourcetype')
			if st:
				out[st] = out.get(st, 0) + int(r.get('count') or 0)
		return out
	seen = counts(REPLAY_SEEN)
	if not seen:
		return []
	read = counts(REPLAY_READ)
	built = set(r.get('title') for r in run(REPLAY_BUILT, 'fast'))
	problems, unnamed = [], False
	for st, n in sorted(seen.items()):
		missing = []
		if read.get(st, 0) < n:
			unnamed = True
			missing.append('%d of %d compact events in indexes the tenx-events macro does not name' % (n - read.get(st, 0), n))
		if st not in built:
			missing.append('no field replay')
		if missing:
			problems.append('(f) %s: %s, so tx gives them only the fields in their text' % (st, ' and '.join(missing)))
	return problems + [INDEX_FIX if unnamed else REPLAY_FIX] if problems else []
