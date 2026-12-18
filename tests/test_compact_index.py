"""
The compact index: compact events in an index of their own, under the sourcetype tenx_compact_index, indexed without words
(SEGMENTATION = none) and with one index entry, the template id (tenx_tid). The prefilter of `tx` reads, in a
branch of its own, the compact index events its words can match, and `tx` applies the words to the expanded text as for
every compact event.
"""
import configparser
import os
import random
import re

import pytest

import tenx_prefilter_parser as p

APP = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'tenx-for-splunk'))


def conf(name):
	c = configparser.RawConfigParser(strict=False, interpolation=None)
	c.optionxform = str
	c.read(os.path.join(APP, 'default', name))
	return c


def meta():
	c = configparser.RawConfigParser(strict=False, interpolation=None)
	c.optionxform = str
	with open(os.path.join(APP, 'metadata', 'default.meta')) as f:
		c.read_string(f.read().replace('\n[]\n', '\n[__all__]\n'))
	return c


# The search language compact_index_branch() writes, evaluated on one event (a dict of field values).
TOKEN = re.compile(r'\s*(\(|\)|,|NOT\b|OR\b|IN\b|[A-Za-z_][A-Za-z0-9_]*="[^"]*"|[A-Za-z_][A-Za-z0-9_]*=\*|[A-Za-z0-9_]+)')


def tokens(text):
	out, i = [], 0
	while i < len(text):
		m = TOKEN.match(text, i)
		assert m, text[i:]
		out.append(m.group(1))
		i = m.end()
		while i < len(text) and text[i].isspace():
			i += 1
	return out


def evaluate(text, event):
	toks = tokens(text)
	pos = [0]

	def peek():
		return toks[pos[0]] if pos[0] < len(toks) else None

	def take():
		pos[0] += 1
		return toks[pos[0] - 1]

	def conj():
		value = disj()
		while peek() not in (None, ')'):
			value = disj() and value
		return value

	def disj():
		value = neg()
		while peek() == 'OR':
			take()
			value = neg() or value
		return value

	def neg():
		if peek() == 'NOT':
			take()
			return not neg()
		return atom()

	def atom():
		tok = take()
		if tok == '(':
			value = conj()
			assert take() == ')'
			return value
		if peek() == 'IN':
			take()
			assert take() == '('
			values = []
			while peek() != ')':
				item = take()
				if item != ',':
					values.append(item.lower())
			take()
			return str(event.get(tok, '')).lower() in values and tok in event
		name, value = tok.split('=', 1)
		if value == '*':
			return name in event
		pattern = value.strip('"')
		assert pattern.startswith('*') and pattern.endswith('*') and '*' not in pattern[1:-1], pattern
		return name in event and pattern[1:-1].lower() in event[name].lower()

	result = conj()
	assert pos[0] == len(toks), text
	return result


def compact_index_event(tid, text):
	return {'tenx_tid': tid, '_raw': text}


class TestTheStanza:
	def test_indexed_without_words_with_time_and_template_id_only(self):
		props = conf('props.conf')
		stanza = dict(props.items('tenx_compact_index'))
		assert stanza['SEGMENTATION'] == 'none'
		assert stanza['ANNOTATE_PUNCT'] == 'false'
		index_time = sorted(k for k in stanza if k.startswith(('TRANSFORMS-', 'RULESET-', 'INGEST_EVAL', 'SEDCMD-')))
		assert index_time == ['TRANSFORMS-tenx_compact_index']
		assert stanza['TRANSFORMS-tenx_compact_index'] == 'tenx-compact-index-ingest'
		assert not any(k.startswith(('INDEXED_EXTRACTIONS', 'TRANSFORMS-tenxl', 'RULESET')) for k in stanza)

	def test_fields_read_at_search_time_as_compact_events(self):
		props = conf('props.conf')
		transforms = conf('transforms.conf')
		compact_index = [t.strip() for t in props.get('tenx_compact_index', 'REPORT-000tenxl').split(',')]
		compact = [t.strip() for t in props.get('tenx_encoded', 'REPORT-000tenxl').split(',')]
		assert compact_index == [t.replace('tenxl', 'tenxlt', 1) for t in compact]
		for t, c in zip(compact_index, compact):
			# the same rule, read after a head that takes the mark: the compact indexes no pair of a marked event
			assert transforms.get(t, 'FORMAT') == transforms.get(c, 'FORMAT')
			assert transforms.get(t, 'REGEX').replace(r'\A~\([A-Za-z0-9]{10}!?', r'\A~\([A-Za-z0-9]{10}', 1) == transforms.get(c, 'REGEX')
		assert props.get('tenx_compact_index', 'TRUNCATE') == props.get('tenx_encoded', 'TRUNCATE')
		assert props.get('tenx_compact_index', 'DATETIME_CONFIG') == 'CURRENT'

	def test_template_id_is_an_indexed_field_of_its_own_name(self):
		fields = conf('fields.conf')
		assert fields.get('tenx_tid', 'INDEXED') == 'true'
		assert meta().get('fields', 'export') == 'system'
		# tenx_hash is the search-time template hash of the comma format
		assert 'tenx_tid' not in conf('transforms.conf').get('tenx-hash-vars-extraction', 'REGEX')


class TestTheIndexTimeRule:
	"""[tenx-compact-index-ingest]: _time as [tenx-event-time] sets it, and the template id."""

	def parts(self):
		text = conf('transforms.conf').get('tenx-compact-index-ingest', 'INGEST_EVAL')
		found = re.match(r'^(.+), tenx_tid:=if\(match\(_raw, "(.+?)"\), substr\(_raw, 3, 10\), null\(\)\)$', text)
		assert found, text
		return found.group(1), found.group(2)

	def apply(self, line):
		return line[2:12] if re.search(self.parts()[1], line) else None

	def test_the_time_as_the_compact_rule_sets_it(self):
		time, _ = self.parts()
		assert time == conf('transforms.conf').get('tenx-event-time', 'INGEST_EVAL')

	def test_the_id_of_a_compact_line_with_or_without_the_mark(self):
		assert self.apply('~(6J3eHtyPBv! DL|stdout _|x') == '6J3eHtyPBv'
		assert self.apply('~(6J3eHtyPBv 1767225600123 DL|x') == '6J3eHtyPBv'
		assert self.apply('~(6J3eHtyPBv!') == '6J3eHtyPBv'
		assert self.apply('~(6J3eHtyPBv') == '6J3eHtyPBv'

	def test_no_id_for_a_line_that_is_not_a_labelled_event(self):
		for line in ('{"log":"~(6J3eHtyPBv! x"}', '~h1,1767225600123,a', '~(6J3eHtyPBvX DL|x', '~(6J3eHty! x', ''):
			assert self.apply(line) is None, line


class TestTheCompactIndexBranch:
	def test_template_word_by_id_or_text(self):
		d = {'failure': (2, ['TERM(B2c3d4e5f6)', 'TERM(A1b2c3d4e5)'])}
		assert p.compact_index_branch(('text', 'failure'), d) == (
			'(tenx_tid=* ((tenx_tid IN (A1b2c3d4e5,B2c3d4e5f6) OR _raw="*failure*")))')

	def test_a_word_in_no_template_by_text(self):
		assert p.compact_index_branch(('text', 'f00d'), {}) == '(tenx_tid=* (_raw="*f00d*"))'

	def test_a_template_in_another_encoding_places_no_restriction(self):
		d = {'refused': (2, ['TERM(A1b2c3d4e5)', '"~h1"'])}
		assert p.compact_index_branch(('text', 'refused'), d) is None
		assert p.compact_index_branch(('text', 'connection refused'), dict(d, connection=(0, []))) == (
			'(tenx_tid=* (_raw="*connection*"))')

	def test_too_many_templates_place_no_restriction(self):
		d = {'info': (p.MAX_TEMPLATES + 1, [])}
		assert p.compact_index_branch(('text', 'info'), d) is None

	def test_not_and_an_unrestricted_or_branch_place_none(self):
		assert p.compact_index_branch(('not', ('text', 'failure')), {}) is None
		assert p.compact_index_branch(('or', [('text', 'failure'), ('not', ('text', 'x'))]), {}) is None
		assert p.compact_index_branch(('and', [('text', 'failure'), ('not', ('text', 'xyz'))]), {}) == (
			'(tenx_tid=* ((_raw="*failure*")))')

	def test_a_wildcard_at_an_end_and_a_timestamp_piece(self):
		assert p.compact_index_branch(('text', 'fail*'), {}) == '(tenx_tid=* (_raw="*fail*"))'
		assert p.compact_index_branch(('text', '*ure'), {}) == '(tenx_tid=* (_raw="*ure*"))'
		assert p.compact_index_branch(('text', '2026'), {}) is None
		assert p.compact_index_branch(('text', '4625'), {}) is None
		assert p.compact_index_branch(('text', '4625'), {}, digits=frozenset(['4625'])) == '(tenx_tid=* (_raw="*4625*"))'

	def test_an_address_by_its_parts(self):
		assert p.compact_index_branch(('text', '10.0.1.25'), {}) == (
			'(tenx_tid=* (_raw="*10*" _raw="*0*" _raw="*1*" _raw="*25*"))')

	def test_a_search_with_nothing_to_narrow(self):
		assert p.compact_index_branch(('true',), {}) is None
		assert p.compact_index_branch(('field', 'status', '=', '500'), {}) is None

	def test_only_compact_index_events_and_those_holding_the_word(self):
		branch = p.compact_index_branch(('text', 'failure'), {})
		assert not evaluate(branch, {'_raw': 'no failure'})
		assert evaluate(branch, compact_index_event('A1b2c3d4e5', '~(A1b2c3d4e5 _|FAILURE'))
		assert not evaluate(branch, compact_index_event('A1b2c3d4e5', '~(A1b2c3d4e5 _|nothing'))

	def test_the_without_words_branch_reads_compact_index_events_by_it_alone(self):
		compact_index = p.compact_index_branch(('text', 'failure'), {})
		assert p.without_words_branch('(P)', 'index=r', compact_index) == (
			'((P) OR (NOT TERM(~*) NOT tenx_tid=* NOT (index=r)) OR (tenx_tid=* (_raw="*failure*")))')
		assert p.without_words_branch('(P)', 'index=r') == '((P) OR (NOT TERM(~*) NOT (index=r)))'

	def test_no_not_inside_an_or(self):
		d = {'failure': (1, ['TERM(A1b2c3d4e5)'])}
		tree = p.Parser(p.tokenize('failure OR (shipping quote) 10.0.1.25')).parse()
		branch = p.compact_index_branch(tree, dict(d, shipping=(0, []), quote=(0, [])))
		assert branch is not None and 'NOT' not in branch


VOCABULARY = ['failure', 'error', 'user_id', 'payment', 'cart', 'retry', 'timeout', 'checkout', 'grpc', 'span',
			  'request', 'shipping', 'quote', 'ad', 'currency', 'warn', 'info', 'f00d', 'x9z']
BREAKERS = [' ', '=', '"', ':', '_', '/', '.', ', ', '[', ']']


class TestNoCompactIndexEventIsLeftOut:
	"""
	A model of labelled templates and their events: an event's text is its template's literals with the values
	between them, each literal ending and each value standing between breakers, and its compact text holds
	every value as written. For every search word the original text holds as a term, the compact index search keeps the
	event, whichever of template and values holds it.
	"""

	def model(self, seed):
		rng = random.Random(seed)
		templates = {}
		for k in range(40):
			tid = ''.join(rng.choice('ABCDEFGHabcdefgh0123456789') for _ in range(10))
			parts = [rng.choice(BREAKERS) + ' '.join(rng.sample(VOCABULARY, rng.randint(0, 3))) + rng.choice(BREAKERS)
					 for _ in range(rng.randint(1, 4))]
			templates[tid] = parts
		events = []
		for _ in range(400):
			tid = rng.choice(sorted(templates))
			parts = templates[tid]
			values = [rng.choice(VOCABULARY + ['%d' % rng.randint(100, 99999), 'Mixed_Case-Word', 'a.b/c'])
					  for _ in range(len(parts) - 1)]
			text = parts[0] + ''.join(v + part for v, part in zip(values, parts[1:]))
			compact = '~(%s' % tid + ''.join(' _|"%s"' % v if ' ' in v else ' _|%s' % v for v in values)
			events.append((tid, text, compact))
		return templates, events

	def dictionary(self, templates, pieces):
		out = {}
		for piece in pieces:
			rx = re.compile(r'(^|[^A-Za-z0-9])%s([^A-Za-z0-9]|$)' % piece.replace('*', '[A-Za-z0-9]*'))
			ids = [t for t, parts in templates.items() if rx.search(''.join(parts).lower())]
			out[piece] = (len(ids), ['TERM(%s)' % t for t in ids])
		return out

	@pytest.mark.parametrize('seed', range(5))
	def test_superset_of_the_events_holding_each_word(self, seed):
		templates, events = self.model(seed)
		for word in VOCABULARY + ['mixed', 'word', 'case', 'user', 'id', 'fail*', '*ror', '"payment cart"']:
			tree = p.Parser(p.tokenize(word)).parse()
			pieces = p.lookup_pieces(tree)
			search = p.compact_index_branch(tree, self.dictionary(templates, pieces))
			wanted = [x.strip('"*') for x in p.pieces_of(word)]
			for tid, text, compact in events:
				held = all(any(t == w or (word.endswith('*') and t.startswith(w)) or (word.startswith('*') and t.endswith(w))
							   for t in p.pieces_of(text)) for w in wanted)
				if held and search is not None:
					assert evaluate(search, compact_index_event(tid, compact)), (word, text, compact, search)


class TestTheMacro:
	def test_compact_index_events_are_read_by_their_original_sourcetype(self):
		# the sender sets tenx_sourcetype on every compact index event
		assert 'tenx_sourcetype::*' in conf('macros.conf').get('tenx-events', 'definition')
