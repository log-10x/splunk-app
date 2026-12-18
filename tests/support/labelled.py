"""
A reference for labelled compact events, for tests: the writer's pair rule, a reader of the text by the grammar,
the rebuild from a labelled template, its id, and a model of how Splunk applies the generated search-time rules.

    ~(ID[ TS]( KEY|VALUE)*

A KEY is a name written in full, or codes joined with + (CODE+CODE|value), one field per code with the value.

A value is bare when it is not empty and holds no white space, " or |, else in double quotes with no escape; the
closing quote is the first " followed by the end of the text or by a space, a key and |. The writer refuses a value
that holds a line break, or a " followed by a space, a key and |.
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
KEY_AT = re.compile(r' %s%s' % (KEY, re.escape(SEP)))
CLOSE = re.compile(r'"(?= %s%s|$)' % (KEY, re.escape(SEP)))
HEADER = re.compile(r'^~\(([A-Za-z0-9]{10})(?: ([0-9][0-9.]*))?')
BASE62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
TS = -1
# Values that read like pairs or quotes: a reader that splits on " KEY|" or on quotes gets them wrong. The ones with =
# are values like any other.
ADVERSARIAL = ['set A|1', 'set A|1 B|2', 'A|1', ' A|1', 'x A|', 'a" A|1', 'a "A|1"', 'a\\" A|1', 'a" A0|1 b', '"A|1', 'x"',
	'x" ', '" A|1"', 'cmd /c "set A|1" && B|2', 'q|"x" A0|"y"', 'end"', 'a\\', 'a\\" B|" c', 'a|b', '|',
	'set A=1', 'A=1', 'x A=', 'a" A=1', 'q="x" A0="y"', 'a=b=c']


def pair(key, value):
	"""' key|value' as the writer writes it, or None when the writer sends the event whole instead."""
	if '\r' in value or '\n' in value:
		return None
	if any(c == '"' and KEY_AT.match(value, i + 1) for i, c in enumerate(value)):
		return None
	bare = value != '' and not any(c.isspace() or c in '"' + SEP for c in value)
	return ' %s%s%s' % (key, SEP, value if bare else '"%s"' % value)


def encode(template_id, pairs, ts=None):
	"""The event text; None when a pair is refused."""
	out = ['~(%s' % template_id]
	if ts is not None:
		out.append(' ' + ts)
	for key, value in pairs:
		text = pair(key, value)
		if text is None:
			return None
		out.append(text)
	return ''.join(out)


def parse(text):
	"""(id, timestamp or None, [(key, value)]) of a labelled event; None when the text is not one."""
	m = HEADER.match(text)
	if not m:
		return None
	pos, pairs = m.end(), []
	while pos < len(text):
		k = re.compile(r' (%s)%s' % (KEY, re.escape(SEP))).match(text, pos)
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
		pairs.append((k.group(1), value))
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


def marked(text):
	"""A labelled event's text with the mark after its id."""
	return text[:12] + '!' + text[12:]


def eval_string(text):
	"""The value of an eval string, without its quotes."""
	return re.sub(r'\\([\\"])', r'\1', text[1:-1])


def eval_replacements(expr):
	"""[(regex, replacement)] of each replace(..., "regex", [urldecode("%0A") . ]"replacement") in expr, innermost first."""
	string = r'"(?:[^"\\]|\\.)*"'
	found = re.findall(r', (%s), (urldecode\("%%0A"\) \. )?(%s)\)' % (string, string), expr)
	return [(eval_string(regex), ('\n' if nl else '') + eval_string(rep)) for regex, nl, rep in found]


def expand(replacement, m):
	"""The replacement for match m: \\N group N (empty if it took no part), \\\\ a backslash."""
	return re.sub(r'\\([\\\d])', lambda g: '\\' if g.group(1) == '\\' else m.group(int(g.group(1))) or '', replacement)


def pcre_replace(regex, replacement, text):
	"""Splunk's replace(): every match in turn, \\G where the last one ended."""
	out, pos = [], 0
	if '|\\G)' in regex:
		head, rest = regex.split('|\\G)', 1)
		first, more = re.compile(head + '|)' + rest), re.compile('(?:)' + rest)
		m = first.match(text)
		while m and m.end() > m.start():
			out.append(text[pos:m.start()] + expand(replacement, m))
			pos = m.end()
			m = more.match(text, pos)
		return ''.join(out) + text[pos:]
	return re.sub(regex, lambda m: expand(replacement, m), text)


def meta_fields(meta):
	"""{name: [values]} of _meta tokens name::"value" (\\" and \\\\ escaped) or name::value."""
	out = {}
	for name, quoted, bare in re.findall(r'(?:^| )([^ "]+)::(?:"((?:[^"\\]|\\.)*)"|([^ ]*))', meta):
		out.setdefault(name, []).append(re.sub(r'\\(.)', r'\1', quoted) if quoted or not bare else bare)
	return out


class IndexedRules(object):
	"""
	The index-time label class of the compact sourcetype, applied as Splunk applies index-time transforms while it parses
	a compact event, each transform in the order the class names it. The contract rule keeps the mark of an event whose
	original sourcetype the lookups list (listed) and removes it from any other; on a marked event it writes the pairs
	key by its replacements. A codes transform reads that key and writes FORMAT, $0 the key's value before it, $N group N
	of the match or nothing, to its DEST_KEY. The write rule, a REPEAT_MATCH transform on that key, writes each
	name::"value" there to _meta, each match starting where the last one ended. The REPEAT_MATCH transform on _raw
	writes every match, each starting where the last one ended (\\G), FORMAT $1::$2 under the name in group 1. A name
	given a second value holds both.
	"""

	def __init__(self, app=APP, listed=True):
		transforms, props = conf('transforms.conf', app), conf('props.conf', app)
		self.listed = listed
		self.rules = []
		for name in [n.strip() for n in props.get(IX_STANZA, IX_CLASS).split(',')]:
			if transforms.has_option(name, 'INGEST_EVAL'):
				expr = transforms.get(name, 'INGEST_EVAL')
				head, key, pairs = re.match(r'_raw:=if\(match\(_raw, "(.*?)"\).*, \$pd:(\w+)\$=if\(match\(_raw, "\1"\), (.*), null\(\)\)$', expr).groups()
				end = '\n' if pairs.endswith(' . urldecode("%0A")') else ''
				self.rules.append(('contract', (re.compile(eval_string('"%s"' % head)), key, end), eval_replacements(pairs)))
				continue
			regex, fmt = transforms.get(name, 'REGEX'), transforms.get(name, 'FORMAT')
			if transforms.get(name, 'REPEAT_MATCH', fallback='false') == 'true' and transforms.has_option(name, 'SOURCE_KEY'):
				self.rules.append(('write', transforms.get(name, 'SOURCE_KEY'), (re.compile(regex), fmt)))
			elif transforms.get(name, 'REPEAT_MATCH', fallback='false') == 'true':
				head, cont = regex.split('|\\G)', 1)
				first = re.compile(python_regex(head[3:] + cont))
				more = re.compile(python_regex(cont))
				self.rules.append(('repeat', fmt, (first, more)))
			else:
				names = tuple((n, int(g)) for n, g in re.findall(r'(\S+)::\$(\d+)', fmt))
				keys = (transforms.get(name, 'SOURCE_KEY'), transforms.get(name, 'DEST_KEY'))
				self.rules.append(('codes', names, (re.compile(regex), keys)))

	def pairs(self, text):
		"""The text the contract rule writes to the pairs key, None for an event it leaves unmarked."""
		kind, (head, _, end), replacements = self.rules[0]
		assert kind == 'contract'
		if not self.listed:
			text = head.sub(r'\1', text)
		if not head.search(text):
			return None
		for regex, replacement in replacements:
			text = pcre_replace(regex, replacement, text)
		return text + end

	def fields(self, text):
		out, keys, meta = {}, {}, ''
		for kind, a, b in self.rules:
			if kind == 'contract':
				pairs = self.pairs(text)
				if not self.listed:
					text = a[0].sub(r'\1', text)
				if pairs is not None:
					keys[a[1]] = pairs
			elif kind == 'codes':
				regex, (source, dest) = b
				m = regex.search(keys[source]) if source in keys else None
				if m:
					keys[dest] = keys.get(dest, '') + ' ' + ' '.join('%s::%s' % (n, m.group(g) or '') for n, g in a)
			elif kind == 'write':
				regex, fmt = b
				for m in regex.finditer(keys.get(a, '')):
					meta += ' ' + re.sub(r'\$(\d)', lambda g: m.group(int(g.group(1))), fmt)
			else:
				first, more = b
				m = first.match(text)
				while m and m.end() > m.start():
					meta += ' %s::%s' % (m.group(1), m.group(2))
					m = more.match(text, m.end())
		for name, values in meta_fields(meta).items():
			out.setdefault(name, []).extend(values)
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


def codes(path=None):
	"""{code: name} of the codes file."""
	path = path or os.path.join(os.path.dirname(APP), 'tools', 'label-codes.tsv')
	with open(path, encoding='utf-8') as f:
		return dict(line.rstrip('\n').split('\t') for line in f if line.strip())


def b64(text):
	return base64.b64encode(text.encode('utf-8')).decode('ascii')
