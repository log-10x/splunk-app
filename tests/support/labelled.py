"""
A reference for labelled compact events, for tests: the writer's pair rule, a reader of the text by the grammar,
the rebuild from a labelled template, its id, and a model of how Splunk applies the generated search-time rules.

    ~(ID[ TS]( KEY|VALUE| NAME=VALUE)*

A KEY is a name written in full, or codes joined with + (CODE+CODE|value), one field per code with the value. A NAME is
a name of the codes file that the writer's list holds.

A value is bare when it is not empty and holds no white space, ", | or =, else in double quotes with no escape; a listed
field is written NAME=VALUE when its value is bare and its code stands alone, else by its code. The closing quote of a
value is the first " followed by the end of the text, by a space, a key and |, or by a space and NAME=VALUE with a bare
value. The writer refuses a value that holds a line break, or a " followed by a space and either a key and | or a name
and =.
"""
import base64
import configparser
import hashlib
import json
import os
import re

APP = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', 'tenx-for-splunk'))
KEY = r'[A-Za-z_][A-Za-z0-9_./+-]*'
SEP = '|'
NAME_SEP = '='
NAME = r'[A-Za-z_][A-Za-z0-9_.]*'
KEY_AT = re.compile(r' (?:%s%s|%s%s)' % (KEY, re.escape(SEP), NAME, NAME_SEP))
PAIR_AT = re.compile(r' (?:(%s)%s|(%s)%s(?!"))' % (KEY, re.escape(SEP), NAME, NAME_SEP))
CLOSE = re.compile(r'"(?= (?:%s%s|%s%s[^ \t\n\v\f\r"|]+(?: |$))|$)' % (KEY, re.escape(SEP), NAME, NAME_SEP))
# The fields the Receiver writes as NAME=VALUE by default.
LISTED = ('EventCode', 'LogonType', 'Logon_Type', 'Status', 'SubStatus', 'AccessMask', 'TicketEncryptionType', 'TicketOptions')
HEADER = re.compile(r'^~\(([A-Za-z0-9]{10})(?: ([0-9][0-9.]*))?')
BASE62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
TS = -1
# Values that read like pairs or quotes: a reader that splits on " KEY|" or on quotes gets them wrong. The ones with =
# are values like any other.
ADVERSARIAL = ['set A|1', 'set A|1 B|2', 'A|1', ' A|1', 'x A|', 'a" A|1', 'a "A|1"', 'a\\" A|1', 'a" A0|1 b', '"A|1', 'x"',
	'x" ', '" A|1"', 'cmd /c "set A|1" && B|2', 'q|"x" A0|"y"', 'end"', 'a\\', 'a\\" B|" c', 'a|b', '|',
	'set A=1', 'A=1', 'x A=', 'a" A=1', 'q="x" A0="y"', 'a=b=c']


def codes(path=None):
	"""{code: name} of the codes file."""
	path = path or os.path.join(os.path.dirname(APP), 'tools', 'label-codes.tsv')
	with open(path, encoding='utf-8') as f:
		return dict(line.rstrip('\n').split('\t') for line in f if line.strip())


CODE_NAMES = codes()
NAME_CODES = dict((n, c) for c, n in CODE_NAMES.items())
# Every field a list can hold: the names of the codes file with the shape of a NAME.
LISTABLE = tuple(n for n in NAME_CODES if re.fullmatch(NAME, n) and n != 'tenx_sourcetype')


def pair(key, value, listed=LISTED):
	"""' key|value' or ' name=value' as the writer writes it, or None when the writer sends the event whole instead."""
	if '\r' in value or '\n' in value:
		return None
	if any(c == '"' and KEY_AT.match(value, i + 1) for i, c in enumerate(value)):
		return None
	bare = value != '' and not any(c.isspace() or c in '"' + SEP + NAME_SEP for c in value)
	name = CODE_NAMES.get(key, key)
	if bare and name in listed:
		return ' %s%s%s' % (name, NAME_SEP, value)
	return ' %s%s%s' % (NAME_CODES.get(key, key), SEP, value if bare else '"%s"' % value)


def encode(template_id, pairs, ts=None, listed=LISTED):
	"""The event text; None when a pair is refused."""
	out = ['~(%s' % template_id]
	if ts is not None:
		out.append(' ' + ts)
	for key, value in pairs:
		text = pair(key, value, listed)
		if text is None:
			return None
		out.append(text)
	return ''.join(out)


def split_listed(pairs, template, listed=LISTED):
	"""
	(pairs, template) with each listed field of a joined key as a pair of its own before that key, and the template's
	references, which count the pairs, moved with them. Whatever its value, so every event of a template has the same pairs.
	"""
	out, at = [], {}
	for i, (key, value) in enumerate(pairs):
		own = [c for c in key.split('+') if '+' in key and CODE_NAMES.get(c) in listed]
		out += [(c, value) for c in own]
		rest = [c for c in key.split('+') if c not in own]
		if rest:
			out.append(('+'.join(rest), value))
		at[i] = len(out) - 1
	return out, [part if i % 2 == 0 or part == TS else at[part] for i, part in enumerate(template)]


def with_names(fixture, listed=LISTED):
	"""The fixture as the writer writes it with the list."""
	_, ts, pairs = parse(fixture['event'])
	pairs, template = split_listed(pairs, fixture['labelledTemplate'], listed)
	new_id = template_id(template, fixture.get('timestampFormat'))
	return dict(fixture, id=new_id, labelledTemplate=template,
		event=encode(new_id, pairs, ts, listed))


def fixtures_as_written(listed=LISTED):
	"""The events of labelled/events.json, each as the writer writes it with the list."""
	with open(os.path.join(os.path.dirname(__file__), 'labelled', 'events.json'), encoding='utf-8') as f:
		return [with_names(fixture, listed) for fixture in json.load(f)]


def fixtures():
	"""The events of labelled/events.json as written with an empty list, with the default one and with every name listed."""
	out = []
	for listed, label in (((), 'no name listed'), (LISTED, 'default list'), (LISTABLE, 'every name listed')):
		texts = set(f['event'] for f in out)
		out += [dict(f, name='%s, %s' % (f['name'], label)) for f in fixtures_as_written(listed) if f['event'] not in texts]
	return out


def parse(text):
	"""(id, timestamp or None, [(key, value)]) of a labelled event; None when the text is not one."""
	m = HEADER.match(text)
	if not m:
		return None
	pos, pairs = m.end(), []
	while pos < len(text):
		k = PAIR_AT.match(text, pos)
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
		pairs.append((k.group(1) or k.group(2), value))
	return m.group(1), m.group(2), pairs


def template_text(template):
	return json.dumps(template, separators=(',', ':'), ensure_ascii=False)


def template_id(template, timestamp_format=None):
	"""
	The first 10 base62 digits, least significant first, of the SHA-256 of the template's JSON text, followed by a
	line feed and the timestamp format when the template has one.
	"""
	text = template_text(template) + ('' if timestamp_format is None else '\n' + timestamp_format)
	value = int.from_bytes(hashlib.sha256(text.encode('utf-8')).digest(), 'big')
	out = ''
	for _ in range(10):
		value, digit = divmod(value, 62)
		out += BASE62[digit]
	return out


def rebuild(template, values, ts_text=None):
	"""The text a labelled template gives with the event's pair values: literals joined with values[ref], -1 the timestamp."""
	out = []
	for i, part in enumerate(template):
		if i % 2 == 0:
			out.append(part)
		else:
			out.append(ts_text if part == TS else values[part])
	return ''.join(out)


def conf(name, app=APP):
	parser = configparser.RawConfigParser(strict=False, interpolation=None)
	parser.optionxform = str
	parser.read(os.path.join(app, 'default', name), encoding='utf-8')
	return parser


def python_regex(regex):
	"""
	A search-time REGEX for Python's re: named groups written the Python way, and a trailing (?(DEFINE)...) block
	removed, each call (?N) of one of its groups replaced by the group's text.
	"""
	regex = regex.replace('(?<', '(?P<').replace('(?P<=', '(?<=').replace('(?P<!', '(?<!')
	if '(?(DEFINE)' not in regex:
		return regex
	regex, block = regex.split('(?(DEFINE)', 1)
	first = re.compile(re.sub(r'\(\?\d+\)', '', regex).replace('|\\G)', '|)')).groups + 1
	bodies, depth, start = [], 0, None
	for i, ch in enumerate(block[:-1]):
		if ch == '(' and block[i - 1] != '\\':
			depth += 1
			if depth == 1:
				start = i + 1
		elif ch == ')' and block[i - 1] != '\\':
			depth -= 1
			if depth == 0:
				bodies.append(block[start:i])
	for n, body in enumerate(bodies, first):
		regex = regex.replace('(?%d)' % n, '(?:%s)' % body)
	return regex


class Rules(object):
	"""
	A REPORT class of a props stanza, applied as Splunk applies search-time transforms: each in the order the class
	names it, FORMAT name::$N from group N of the first match when the group took part in it, FORMAT $1::$2 from every
	match, each match starting where the last one ended (\\G); a name given a second value holds both.
	"""

	def __init__(self, stanza='tenx_encoded', app=APP, cls='REPORT-000tenxl'):
		transforms, props = conf('transforms.conf', app), conf('props.conf', app)
		self.rules = []
		for name in [n.strip() for n in props.get(stanza, cls).split(',')]:
			regex, fmt = transforms.get(name, 'REGEX'), transforms.get(name, 'FORMAT')
			if fmt == '$1::$2':
				head, cont = regex.split('|\\G)', 1)
				first = re.compile(python_regex(head[3:] + cont))
				more = re.compile(python_regex(cont))
				self.rules.append((None, first, more))
			else:
				names = tuple((n, int(g)) for n, g in re.findall(r'(\S+)::\$(\d+)', fmt))
				self.rules.append((names, re.compile(python_regex(regex)), None))

	def fields(self, text):
		out = {}
		for name, first, more in self.rules:
			if name is not None:
				m = first.search(text)
				for n, g in name if m else ():
					if m.group(g) is not None:
						out.setdefault(n, []).append(m.group(g))
				continue
			m = first.match(text)
			while m and m.end() > m.start():
				out.setdefault(m.group(1), []).append(m.group(2))
				m = more.match(text, m.end())
		return out


IX_STANZA = 'tenx_encoded'
IX_CLASS = 'TRANSFORMS-tenxl'
IX_RULESET = 'RULESET-~tenxl'


def marked(text):
	"""A labelled event's text with the mark after its id."""
	return text[:12] + '!' + text[12:]


class IndexedRules(object):
	"""
	The index-time label class and ruleset of the compact sourcetype, applied as Splunk applies index-time transforms
	while it parses a compact event: the class, then the ruleset, each transform in the order they name it. The contract
	rule keeps the mark of an event whose original sourcetype it lists (listed) and removes it from any other.
	STOP_PROCESSING_IF ends the class for an
	event when true: the gate for a text that is not a marked labelled event, the quote gate when no tenx_q was
	written. FORMAT name::$N writes group N of the first match, an empty value where the group took no part in it, and
	a value that starts and ends with a quote without those two quotes. With REPEAT_MATCH a transform writes every
	match, each starting where the last one ended (\\G), FORMAT $1::$2 under the name in group 1. The cleaning
	INGEST_EVAL removes an empty field, and the requote INGEST_EVAL quotes again a field whose code tenx_q holds. A
	name given a second value holds both.
	"""

	def __init__(self, app=APP, listed=True):
		transforms, props = conf('transforms.conf', app), conf('props.conf', app)
		self.rules = []
		for name in [n.strip() for c in (IX_CLASS, IX_RULESET) for n in props.get(IX_STANZA, c).split(',')]:
			if name == 'tenxi-contract':
				if not listed:
					self.rules.append(('unmark', re.compile(r'^(~\([A-Za-z0-9]{10})!'), None))
				continue
			if transforms.has_option(name, 'STOP_PROCESSING_IF'):
				stop = transforms.get(name, 'STOP_PROCESSING_IF')
				m = re.match(r'NOT match\(_raw, "(.*)"\)$', stop)
				self.rules.append(('gate', re.compile(m.group(1)), None) if m else ('quoted-gate', None, None))
				continue
			if transforms.has_option(name, 'INGEST_EVAL'):
				expr = transforms.get(name, 'INGEST_EVAL')
				cleaned = re.findall(r"'([^']+)':=nullif\('\1', \"\"\)", expr)
				requoted = re.findall(r"'([^']+)':=if\(like\(tenx_q, \"% (\w\w) %\"\)", expr)
				self.rules.append(('clean', cleaned, requoted))
				continue
			regex, fmt = transforms.get(name, 'REGEX'), transforms.get(name, 'FORMAT')
			if transforms.get(name, 'REPEAT_MATCH', fallback='false') == 'true':
				head, cont = regex.split('|\\G)', 1)
				first = re.compile(python_regex(head[3:] + cont))
				more = re.compile(python_regex(cont))
				self.rules.append(('repeat', fmt, (first, more)))
			else:
				names = tuple((n, int(g)) for n, g in re.findall(r'(\S+)::\$(\d+)', fmt))
				self.rules.append(('codes', names, re.compile(python_regex(regex))))

	@staticmethod
	def stored(value):
		return value[1:-1] if len(value) > 1 and value[0] == value[-1] == '"' else value

	def fields(self, text):
		out = {}
		for kind, a, b in self.rules:
			if kind == 'unmark':
				text = a.sub(r'\1', text)
			elif kind == 'gate':
				if not a.search(text):
					break
			elif kind == 'quoted-gate':
				if 'tenx_q' not in out:
					break
			elif kind == 'clean':
				quoted = set(' '.join(out.get('tenx_q', ())).replace('+', ' ').split())
				for n in a:
					if out.get(n) == ['']:
						del out[n]
				for n, code in b:
					if n in out and code in quoted:
						out[n] = ['"%s"' % v for v in out[n]]
			elif kind == 'codes':
				m = b.search(text)
				for n, g in a if m else ():
					out.setdefault(n, []).append(self.stored(m.group(g) or ''))
			else:
				first, more = b
				m = first.match(text)
				while m and m.end() > m.start():
					if a == '$1::$2':
						out.setdefault(m.group(1), []).append(self.stored(m.group(2)))
					else:
						out.setdefault(a.split('::')[0], []).append(m.group(1))
					m = more.match(text, m.end())
		out.pop('tenx_q', None)
		return out


def search_time(classes, transforms, text, fields=None):
	"""
	REPORT classes applied as Splunk applies them at search time: classes in ASCII order of their names, and the
	transforms of a class in the order it names them. A transform reads its SOURCE_KEY (a field's values joined by line
	feeds), else the text, with the dotall and multi-line modifiers. Each match continues where the last one ended
	(\\G), and gives FORMAT name::value, with $N the value of group N when that group took part in the match, or else the
	regex's named groups. A name taken from a group is cleaned unless CLEAN_KEYS is false: each character other than a
	letter, digit or _ becomes _, and leading _ and digits are dropped. A value is trimmed, and an empty one gives no field. A field keeps its first value unless the
	transform sets MV_ADD, which adds each further value.

	classes: {class name: [transform names]}; transforms: {name: {setting: value}}. Returns {field: [values]}.
	"""
	fields = {} if fields is None else fields
	for cls in sorted(classes):
		for name in classes[cls]:
			t = transforms[name]
			key = t.get('SOURCE_KEY', '_raw')
			source = text if key == '_raw' else '\n'.join(fields[key]) if key in fields else None
			if source is None:
				continue
			mv_add = t.get('MV_ADD', '').lower() == 'true'
			regex = python_regex(t['REGEX'])
			if '|\\G)' in regex:
				head, cont = regex.split('|\\G)', 1)
				first, more = re.compile(head[3:] + cont, re.M | re.S), re.compile(cont, re.M | re.S)
				matches, m = [], first.match(source)
				while m and m.end() > m.start():
					matches.append(m)
					m = more.match(source, m.end())
			else:
				matches = list(re.finditer(regex, source, re.M | re.S))
			for m in matches:
				if 'FORMAT' in t:
					for out, value in re.findall(r'(\S+?)::("[^"]*"|\S+)', t['FORMAT']):
						groups = [int(g) for g in re.findall(r'\$(\d+)', out + value)]
						if groups and all(m.group(g) is None for g in groups):
							continue
						named = out
						out, value = [re.sub(r'\$(\d+)', lambda g: m.group(int(g.group(1))) or '', s) for s in (out, value.strip('"'))]
						if '$' in named and t.get('CLEAN_KEYS', 'true').lower() != 'false':
							out = re.sub(r'^[_0-9]+', '', re.sub(r'[^A-Za-z0-9_]', '_', out))
						add(fields, out, value, mv_add)
				else:
					for out, value in m.groupdict().items():
						if value is not None:
							add(fields, out, value, mv_add)
	return fields


def add(fields, name, value, mv_add):
	value = value.strip()
	if not value:
		return
	if name not in fields:
		fields[name] = [value]
	elif mv_add:
		fields[name].append(value)


def b64(text):
	return base64.b64encode(text.encode('utf-8')).decode('ascii')
