"""
Tenx Search Builder Module
=========================

This module provides the core logic for converting user search queries into
10x-compatible searches that work on encoded data. It handles:

- Parsing SPL commands using Splunk's parser
- Identifying searches that target 10x-encoded sourcetypes
- Resolving search terms against the DML (template) data
- Building combined searches that cover both variable and template matches

Search Resolution Process
-------------------------
1. Parse user search via Splunk's /services/search/parser endpoint
2. For each 'search' command in the SPL chain:
   a. Check if it targets an 10x-encoded sourcetype/source
   b. Extract search terms (index expressions, field expressions)
   c. Compile the keyword terms into a PREFILTER over the compact events (see below)
3. Append tenx-inflate macro to decode results
4. Re-apply the user's own terms to the decoded events
5. Return the resolved search string

The prefilter
-------------
A compact event holds the template hash and the variable values; the template's constant
words are only in the template store (the tenx_dml KV collection). So a word the user searched
for is in the original line if it is in the compact event's raw text OR in the text of the
event's template. The prefilter only has to be a SUPERSET of the true matches, because the
user's terms are applied again after expansion (step 4), which removes anything the
prefilter let through by accident.

Each keyword is first cut into PIECES at Splunk's own segmentation breakers, because the
engine splits values there too: an IP `192.168.45.200` is stored as four variables
`192,168,45,200` and a hostname `ip-192-168-42-205.ec2.internal` as the template
`ip$$$$.ec2.internal` plus `-192,-168,-42,-205`. Neither the compact event nor the template
contains the whole value as one token, so it has to be matched piece by piece. Each piece is
looked up in the dictionary, and then:

- a piece no template contains MUST be in the compact raw, so it is required there;
- a piece some templates contain is either in the raw or in one of those templates:
  ("piece" OR <those hashes>).

Boolean structure is compiled the same way: AND of supersets is a superset, OR of supersets
is a superset, and a negated term contributes nothing to the prefilter (its exclusion is
applied after expansion, where the words are back).

A hash is matched as the phrase "~<hash>" rather than tenx_hash="<hash>": the tilde is not
a breaker, so the indexed token is `~KC`, not `KC`, and a field predicate on the hash was
pushed down to the lexicon and found nothing for every hash containing a space (305 of 2,991)
or a `*` (372 of 2,991, since `*` is a live wildcard even inside quotes).

Example Resolution
------------------
Original:
    search index=main sourcetype=tenx_encoded error

After resolution:
    search index=main sourcetype=tenx_encoded ("error" OR ("~hash1" OR "~hash2"))
    | `tenx-inflate`
    | extract
    | search error

Classes
-------
TenxSearchBuilder
    Main entry point for search resolution.

TenxSplCommands
    Container for a chain of SPL commands.

TenxSearchCommand
    Represents a 'search' command with 10x resolution logic.

TenxSplCommand
    Base class for any SPL command (non-search commands pass through unchanged).

ResolvedState
    Enum tracking resolution status (SUCCESS, FAILURE, COMPLEX, PENDING).

Complexity Handling
-------------------
Some searches are too complex to safely modify (e.g., nested OR conditions
mixing sourcetype with other criteria). These are marked COMPLEX and passed
through unchanged.

See Also
--------
- tenx_spl_parser.py: SPL grammar and AST parsing
- tenx_search_manager.py: Search job management and DML queries
- macros.conf: tenx-inflate macro definition
"""

import logging
import re

logger = logging.getLogger(__name__)

from parsimonious import ParseError

from enum import Enum, auto
import urllib.error

import tenx_util
import tenx_prefilter_parser
import tenx_spl_parser
import tenx_search_manager
import tenx_prefilter_parser
import tenx_replay_builder


class ResolvedState(Enum):
	SUCCESS = auto()
	FAILURE = auto()
	COMPLEX = auto()
	PENDING = auto()


# Splunk's default segmenters (etc/system/default/segmenters.conf), major and minor
# breakers together, as single characters. '*' is a major breaker for the indexer but a live
# wildcard in a search term, so it stays attached to its piece. The multi-character majors
# ('--' and the %XX escapes) are covered by their single characters.
# After expansion: drop the _kv mark so extract runs the event's own extraction (key=value and
# JSON), and let spath read only text that starts with "<" (XML path fields). The same steps with
# and without a field replay. An event the sender passed whole (WHOLE_MARK) is hidden from that
# extract, as the `tx` macro hides it (macros.conf tenx-whole-hide): Splunk extracted its fields
# when it read it, and extract would give each JSON field a second value. The last step also removes
# tenx_hint (props.conf [source::...]), so an expanded event carries no field its raw event lacks.
WHOLE_MARK ='tenx_passed=if(match(_raw, "^~"), null(), 1)'
# With a field replay, only the whole events without tenx_sourcetype: the replay reads the others.
WHOLE_MARK_REPLAY = 'tenx_passed=if(match(_raw, "^~") OR isnotnull(tenx_sourcetype), null(), 1)'
XML_AND_KV_STEPS = (' | `tenx-whole-hide` | fields - _kv | extract | `tenx-whole-restore`'
					' | eval tenx_xml=if(match(_raw, "^\\s*<"), _raw, null())'
					' | spath input=tenx_xml | fields - tenx_xml, tenx_hash, tenx_var_0, tenx_vars, tenx_hint')
# The events kept from those steps when the search replays: the replayed ones (tenx_rst), and the
# ones that arrived whole and that Splunk read under the sourcetype whose rules they need, which
# the replay leaves as read (tenx_replay_builder.AS_IS). Those steps on such an event added every
# field an extraction with MV_ADD gives a second time.
REPLAY_HELD = 'isnotnull(tenx_rst) OR isnotnull(%s)' % tenx_replay_builder.AS_IS
# Before the replay, as in the `tx` macro: mark the labelled events read as typed, which the replay leaves as read, and
# clear the fields the label rules gave every other rebuilt labelled event (macros.conf tenx-label-read, tenx-label-clear).
LABEL_STEPS = ' | `%s` | `tenx-label-clear`' % tenx_replay_builder.LABEL_READ_MACRO

# A search term written as TERM(<x>) or CASE(<x>).
TERM_CALL = re.compile(r'^(TERM|CASE)\((.*)\)$', re.S)

SEGMENT_BREAKERS = frozenset("[]<>(){}|!;,'\"\n\r\t &?+/:=@.-$#%\\_")

# A piece that matches more templates than this does not get its own ("piece" OR <hashes>)
# clause; every such piece shares one clause instead, so the compiled search does not
# repeat a long hash list once per piece. Either shape is a correct superset.
PER_PIECE_HASH_LIMIT = 500

# Total time one search may spend looking words up in the dictionary, and the most any
# single lookup may take. The budget is shared: a term cut into seven pieces is seven
# lookups. A freshly started Splunk can spend seconds on its first lookup; warm, a lookup
# takes about 0.3 seconds. A piece whose lookup does not fit in what is left is not used
# to narrow, which is correct and wider.
PROBE_BUDGET_MS = 30000
PROBE_MAX_MS = 10000


# Text a rendered timestamp can contain. A compact event stores its timestamp as epoch
# digits and the inflate macro renders it through the template's format, so the printed
# date and time are in neither the compact raw nor the template text. A search word that
# could be part of that printed text therefore cannot be used to narrow, only checked after
# expansion. Each strftime directive maps to the text it can print, as a regex for one piece
# (the text between segment breakers) and the characters it can use. Lengths and character
# classes, not value ranges: a superset is all the prefilter needs.
_MONTHS = ('january', 'february', 'march', 'april', 'may', 'june', 'july', 'august',
	'september', 'october', 'november', 'december')
_DAYS = ('monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday')
_DIGITS = frozenset('0123456789')


def _names(names, abbreviated):
	names = sorted(set(name[:3] if abbreviated else name for name in names))
	return '(?:' + '|'.join(names) + ')', frozenset(''.join(names)), max(len(name) for name in names)


_TS_DIRECTIVES = {
	'Y': (r'\d{4}', _DIGITS, 4), 'y': (r'\d{2}', _DIGITS, 2), 'm': (r'\d{2}', _DIGITS, 2),
	'd': (r'\d{2}', _DIGITS, 2), 'H': (r'\d{2}', _DIGITS, 2), 'I': (r'\d{2}', _DIGITS, 2),
	'M': (r'\d{2}', _DIGITS, 2), 'S': (r'\d{2}', _DIGITS, 2), 'j': (r'\d{3}', _DIGITS, 3),
	'V': (r'\d{2}', _DIGITS, 2), 's': (r'\d{1,11}', _DIGITS, 11), 'Q': (r'\d{3}', _DIGITS, 3),
	'b': _names(_MONTHS, True), 'B': _names(_MONTHS, False),
	'a': _names(_DAYS, True), 'A': _names(_DAYS, False),
	'p': ('(?:am|pm)', frozenset('ampm'), 2), 'Z': ('[a-z]{1,5}', frozenset('abcdefghijklmnopqrstuvwxyz'), 5),
}

# Used when the template formats could not be read: any piece made of digits, the T and Z
# of ISO 8601, a month or day name, AM/PM or a zone abbreviation may be timestamp text.
_GENERIC_TIMESTAMP_PIECE = re.compile(
	r'(?:[0-9tz]*[0-9][0-9tz]*|' + _names(_MONTHS, False)[0] + '|' + _names(_MONTHS, True)[0] + '|'
	+ _names(_DAYS, False)[0] + '|' + _names(_DAYS, True)[0] + r'|am|pm|utc|gmt)', re.I)
_GENERIC_TIMESTAMP_CHARS = frozenset('0123456789tz' + ''.join(_MONTHS + _DAYS) + 'amputcg')


class TimestampPattern(object):
	"""
	What one strftime format can print, as pieces between segment breakers: for each piece a
	regex, the characters it can use and its longest length, and between pieces a regex for
	the breaker characters.
	"""

	def __init__(self, fmt):
		# An epoch passed through as it is (EPOCH_PASSTHROUGH in tenx_dml_builder) is a value in
		# the compact event, not printed text, so it adds no timestamp pieces.
		if fmt == '__TENX_EPOCH__':
			fmt = ''

		units = []
		i = 0

		while i < len(fmt):
			ch = fmt[i]

			if ch == '%' and i + 1 < len(fmt):
				j = i + 1
				digits = ''

				while j < len(fmt) and fmt[j].isdigit():
					digits += fmt[j]
					j += 1

				colons = 0

				while j < len(fmt) and fmt[j] == ':':
					colons += 1
					j += 1

				# Splunk's %-d, %-H and the like print without the leading zero.
				unpadded = j < len(fmt) and fmt[j] == '-'

				if unpadded:
					j += 1

				directive = fmt[j] if j < len(fmt) else ''

				if directive == '%':
					units.append(('sep', re.escape('%'), None, 0))
				elif directive == 'Q' and digits:
					units.append(('piece', r'\d{%d}' % int(digits), _DIGITS, int(digits)))
				elif directive == 'z':
					units.append(('sep', '[+-]', None, 0))
					units.append(('piece', r'\d{2}' if colons else r'\d{4}', _DIGITS, 2 if colons else 4))

					if colons == 1:
						units.append(('sep', ':', None, 0))
						units.append(('piece', r'\d{2}', _DIGITS, 2))
				elif directive in _TS_DIRECTIVES:
					regex, chars, longest = _TS_DIRECTIVES[directive]

					if unpadded and chars is _DIGITS:
						regex = r'\d{1,%d}' % longest

					units.append(('piece', regex, chars, longest))
				else:
					# An unknown directive: anything non-breaking.
					units.append(('piece', '[^' + re.escape(''.join(sorted(SEGMENT_BREAKERS))) + ']*', None, 0))

				i = j + 1
				continue

			if ch in SEGMENT_BREAKERS:
				units.append(('sep', re.escape(ch), None, 0))
			else:
				units.append(('piece', re.escape(ch.lower()), frozenset(ch.lower()), 1))

			i += 1

		self.pieces = []
		self.seps = []
		pending_sep = None
		current = None

		for kind, regex, chars, longest in units:
			if kind == 'sep':
				if current is not None:
					self.pieces.append(current)
					current = None
					pending_sep = ''

				if pending_sep is not None:
					pending_sep += regex

				continue

			if current is None:
				if self.pieces:
					self.seps.append(pending_sep or '')

				pending_sep = None
				current = ['', set(), 0, False]

			current[0] += regex
			current[3] = current[3] or chars is None

			if chars is not None:
				current[1] |= chars

			current[2] += longest

		if current is not None:
			self.pieces.append(current)

		self._full = [re.compile(piece[0], re.I) for piece in self.pieces]
		self._seps = [re.compile(sep) for sep in self.seps]

	def _piece_matches(self, word_piece, index):
		if '*' in word_piece:
			fixed = word_piece.replace('*', '').lower()
			_regex, chars, longest, anything = self.pieces[index]
			# The '*' can also stand for the text before or after the timestamp.
			return anything or (set(fixed) <= chars and len(fixed) <= longest) or index in (0, len(self.pieces) - 1)

		return self._full[index].fullmatch(word_piece) is not None

	def printed_pieces(self, word_pieces, word_seps):
		"""
		The pieces of a word that could be printed by this format, over every way the word can
		overlap the printed timestamp: inside it, or running over its start or its end.
		"""
		found = set()
		n = len(word_pieces)
		m = len(self.pieces)

		for offset in range(-(n - 1), m):
			first = max(0, -offset)
			last = min(n, m - offset)

			if first >= last:
				continue

			if all(self._piece_matches(word_pieces[i], i + offset) for i in range(first, last)) and \
					all(self._seps[i + offset].fullmatch(word_seps[i]) for i in range(first, last - 1)):
				found.update(word_pieces[first:last])

		return found


def split_with_breakers(word):
	"""A word's pieces (as split_pieces, wildcard-only pieces kept) and the breaker text between them."""
	pieces, seps = [], []
	buf, sep = [], ''

	for ch in word:
		if ch in SEGMENT_BREAKERS:
			if buf:
				pieces.append(''.join(buf))
				buf = []
				sep = ''
			sep += ch
		else:
			if not buf and pieces:
				seps.append(sep)
			buf.append(ch)

	if buf:
		pieces.append(''.join(buf))

	return pieces, seps


def timestamp_text_pieces(word, patterns):
	"""
	The pieces of one search word that could be text printed from a timestamp, given the
	TimestampPatterns of the templates' formats, or None when the formats are unknown.
	"""
	pieces, seps = split_with_breakers(word)

	if not pieces:
		return set()

	if patterns is None:
		return set(piece for piece in pieces
			if _GENERIC_TIMESTAMP_PIECE.fullmatch(piece.replace('*', '')) or (
				'*' in piece and set(piece.replace('*', '').lower()) <= _GENERIC_TIMESTAMP_CHARS))

	found = set()

	for pattern in patterns:
		if pattern.pieces:
			found |= pattern.printed_pieces(pieces, seps)

	return found


class DmlProbeFailed(Exception):
	"""The dictionary lookup for a piece did not complete (timeout, busy indexer, REST error)."""


def split_pieces(word):
	"""
	Cuts one search word into the pieces Splunk indexes it as: the runs between segment
	breakers. A piece made only of wildcards is dropped, since it matches everything.

	    split_pieces('192.168.45.200')                  -> ['192', '168', '45', '200']
	    split_pieces('ip-192-168-42-205.ec2.internal')  -> ['ip', '192', '168', '42', '205', 'ec2', 'internal']
	    split_pieces('err*')                            -> ['err*']
	"""
	pieces = []
	buf = []

	for ch in word:
		if ch in SEGMENT_BREAKERS:
			if buf:
				pieces.append(''.join(buf))
				buf = []
		else:
			buf.append(ch)

	if buf:
		pieces.append(''.join(buf))

	return [piece for piece in pieces if piece.strip('*')]


def quoted_term(text):
	"""A search term as a double-quoted SPL phrase. A '*' inside stays a wildcard."""
	return '"' + tenx_util.escape_spl_string_literal(text) + '"'


def hash_predicate(dml_hash, saved=False):
	"""
	The SPL that selects the compact events of one template.

	Phrase "~<hash>" when the hash has no '*'. A '*' is a wildcard in a search term even inside
	quotes, so a hash holding one is selected by TERM(<term>) with the term the `tx` prefilter
	uses for it, tenx_prefilter_parser.hash_term: a run of the hash between Splunk's major
	breakers that the index holds for every event of the template and that Splunk also finds
	when the search compares a field. Other templates' events can hold the same term, so this
	is a superset at worst, and the post-expansion search removes the excess.

	Before, such a hash was selected by the phrase of the text before its first '*', or by
	tenx_hash="<hash>" when fewer than two characters preceded it. That field predicate found
	none of the events of 6 of 74 such templates on 17,011 events (Splunk 10.4.3).

	"(<id>" stands for the labelled events of one labelled template (tenx_search_manager.create_dml_search),
	selected by TERM(<id>): the ( before the id and the mark !, the space or the end after it set it apart as its
	own term, all major breakers.
	"""
	if dml_hash.startswith('('):
		predicate = 'TERM(' + dml_hash[1:] + ')'
	elif '*' not in dml_hash:
		predicate = quoted_term('~' + dml_hash)
	else:
		predicate = 'TERM(' + tenx_prefilter_parser.hash_term(dml_hash) + ')'

	# A saved search's text goes through Splunk's token substitution when it is dispatched,
	# which reads `$$` as one `$` and `$name$` as a token: TERM(JVSWh$$) saved ran as
	# TERM(JVSWh$) and selected none of its template's events (Splunk Enterprise 10.4.3; 21,439 of
	# 175,480 hashes measured hold a `$`). Written for a saved search, each `$` is doubled.
	return predicate.replace('$', '$$') if saved else predicate


def hash_clause(hashes, saved=False):
	"""
	One parenthesised OR over the predicates for a set of hashes, sorted and de-duplicated so
	the same template set always compiles to the same text (the compiled search is persisted
	in savedsearches.conf, and a recompile pass rewrites only when the text changed). `saved`:
	the text is for a saved search (hash_predicate).
	"""
	return '(' + ' OR '.join(sorted(set(hash_predicate(dml_hash, saved) for dml_hash in hashes))) + ')'


def conjoin(parts):
	"""
	The implicit-AND of the given prefilter parts. None means 'unrestricted' and is dropped;
	if nothing is left the whole conjunction is unrestricted (None).
	"""
	parts = [part for part in parts if part]

	if not parts:
		return None

	if len(parts) == 1:
		return parts[0]

	return ' AND '.join(part if is_wrapped(part) else '(' + part + ')' for part in parts)


def is_wrapped(text):
	"""Whether the text is one parenthesised group, so it needs no further parentheses."""
	if not (text.startswith('(') and text.endswith(')')):
		return False

	depth = 0

	for index, ch in enumerate(text):
		if ch == '(':
			depth += 1
		elif ch == ')':
			depth -= 1

			if depth == 0:
				return index == len(text) - 1

	return False


class BuildResult:
	"""
	Structured outcome of TenxSearchBuilder.build().

	Carries the resolved SPL together with the facts a save-time caller needs to decide
	policy, instead of forcing that caller to re-derive them by scanning the output text.

	Attributes
	----------
	state : ResolvedState
		Resolution state of the command chain.
	resolved : str
		The resolved SPL string (identical to what resolve() returns).
	engaged : bool
		True when the leading search actually compiled for 10x-compact data (i.e. the inflate
		macro was appended). Distinguishes a natively-compiled search from a passthrough
		without re-scanning the output for a macro name.
	field_terms : list of str
		The raw text of field conditions (e.g. 'status=500', 'level=error') on the leading
		search, so a caller can inspect them (a string-valued field compiles into a `| where`
		clause that may match nothing).
	retryable : bool
		True when the failure is a transient DML lookup failure rather than a permanent
		unparseable search - a save-time caller should retry rather than drop the alert.
	has_search_terms : bool
		True when the leading search had at least one keyword search term (as opposed to
		only field conditions). False for a field-only search like 'status=500', which
		never probes the DML and compiles with no hash prefilter at all - a full scan of
		the compact sourcetype on every run.
	no_dml_results : bool
		True when the leading search had keyword terms but none matched any template in the
		DML - the compile has no hash prefilter, only the raw keyword clause (which still
		catches a variable-value match).
	dml_truncated : bool
		True when a DML probe matched more rows than were fetched (see
		tenx_search_manager.DML_FETCH_LIMIT). A piece whose probe was truncated is left out
		of the prefilter altogether (the only safe treatment), so the compiled search is
		still correct but wider than it could be.
	no_prefilter : bool
		True when the leading search had keyword terms but none of them restricted the
		compact events at all, which happens when every keyword is negated: `NOT bootstrap`
		compiles to a full scan of the compact sourcetype, with the exclusion applied after
		expansion. Correct, and a scan.
	"""
	def __init__(self, state, resolved, engaged=False, field_terms=None, retryable=False,
				has_search_terms=False, no_dml_results=False, dml_truncated=False,
				no_prefilter=False, indexes=None, names_source=True, sourcetypes=None, parse_error=None):
		# parse_error: splunkd's own message when it refused to parse the search (a macro whose
		# validation fails, an unknown command), for the caller to pass on.
		self.parse_error = parse_error
		# indexes: the index values the leading search names ([] for none, None when it cannot
		# tell); names_source: whether it names a sourcetype, an original sourcetype (tenx_sourcetype)
		# or a source at all, in either the sourcetype= or the sourcetype:: form. Read by
		# unnamed_compact_probe().
		self.indexes = indexes
		self.names_source = names_source
		# sourcetypes: the sourcetype values the leading search names (None when it cannot tell)
		self.sourcetypes = sourcetypes
		self.state = state
		self.resolved = resolved
		self.engaged = engaged
		self.field_terms = field_terms if field_terms is not None else []
		self.retryable = retryable
		self.has_search_terms = has_search_terms
		self.no_dml_results = no_dml_results
		self.dml_truncated = dml_truncated
		self.no_prefilter = no_prefilter
		# nested_engaged: a search nested after the leading one reads compact events and was compiled
		# (TenxSearchBuilder.compile_nested); prefilter: the leading search's prefilter, when it compiled.
		self.nested_engaged = False
		self.prefilter = None
		# replayed: every compiled search in the text runs the field replay of a covered original sourcetype
		# (TenxSearchCommand.runs_replay).
		self.replayed = False
		# leading: the parsed leading search (None when the first command is another or did not parse);
		# leading_subsearches: the BuildResults of its [subsearches]; nested: those of the searches after it.
		self.leading = None
		self.leading_subsearches = []
		self.nested = []


class TenxSplCommand:
	"""
	Class representing a single Splunk SPL command, exposing some parts for us as we work
	through them resolving the user searches and adapting them to search on 10x encoded data

	This base class does almost nothing, as the only command we actively need to work on
	is the search command, see TenxSearchCommand
	"""
	def __init__(self, raw_command, tenx_config, debug=False):
		self.raw_command = raw_command
		self.tenx_config = tenx_config
		# The command with its subsearches and map search compiled (TenxSearchBuilder.compile_nested).
		self.nested_resolved = None

		self.debug = debug

	def resolved_state(self):
		"""
		Returns the current ResolvedState.

		For simple commands (any non-search ones), this is always ResolvedState.SUCCESS
		"""
		return ResolvedState.SUCCESS

	def simple_resolved(self):
		"""
		Returns the simple resolved value of the SPL command, which is identical to what it
		actually is, meaning the command name followed by the original arguments.
		"""
		result = self.raw_command['command']

		if self.raw_command['rawargs']:
			result += ' ' + self.raw_command['rawargs']

		return result

	def resolve(self):
		"""
		Resolves the command to work correctly on 10x encoded data.

		For simple commands (any non-search ones), nothing actually needs to be done.
		"""
		pass

	def resolved(self):
		"""
		Returns the proper resolved value of the commands, adapted to 10x encoded Data.

		For simple commands (any non-search ones), this is identical to simple_resolved, with the
		searches nested in it compiled.
		"""
		return self.nested_resolved or self.simple_resolved()

	def command_name(self):
		"""
		Returns the command name
		"""
		return self.raw_command['command']


class TenxSearchCommand(TenxSplCommand):
	"""
	Class representing an SPL search command, used for resolving the actual search into one
	that can be run on encoded 10x data, if deemed necessary.

	The general idea is to run the user search on the 10x DML sourcetype, and from that search
	retrieve the matching 10x hashes that correspond to encoded templates which correlates to what
	the user searched for.

	Then, we alter to original search to *also* search for those hashes.
	The reason we're not searching for just the hashes, is because what the user searched for might
	appear in the variable portion of the events, which is in the original sourcetype the user is
	searching.

	Additionally, we chain a call to the 'tenx-inflate' macro, which as the name suggests is
	responsible to decoding the encoded data.
	"""
	def __init__(self, raw_command, server_connection, tenx_config, search_manager, force_tenx=False, debug=False):
		TenxSplCommand.__init__(self, raw_command, tenx_config, debug)

		self.search_manager = search_manager
		self.server_connection = server_connection
		# True when the rewritten text is stored as a saved search (TenxAlertCompiler): hash_predicate.
		self.saved_search = False
		# True when the whole search reads no event type and no tag (TenxSearchBuilder.build): the replay leaves them out.
		self.tags_unread = False
		self.too_complex = False
		self.needs_tenx = False
		self.force_tenx = force_tenx
		self.has_errors = False
		self.needs_original_search_check = False
		self.user_search_terms = []
		self.user_field_terms = []
		self.no_dml_results = False
		self.dml_search_failed = False
		self.dml_truncated = False
		self.parsed_command = None
		self.resolved_search = None
		self.resolved_done = False
		# Dictionary lookups by piece, shared across every term of this search: a piece the
		# user typed twice is probed once.
		self._probe_cache = {}
		self._template_hits = 0
		self._probe_deadline = None
		# The TimestampPatterns of the templates' formats, read once per search; None when
		# they could not be read, which widens on the generic shape of timestamp text.
		self._timestamp_patterns = None
		self._timestamp_patterns_read = False
		self.timestamp_text = False
		# The top-level selector terms (see selector_terms), kept out of the base search's specifiers.
		self.selectors = []
		# The BuildResult of each [subsearch] of this search, None for one that raised (_resolve_subsearch).
		self.subsearches = []

		parsed_command = self._get_parsed_command()

		if parsed_command is None:
			return

		self.parsed_command = parsed_command
		self.selectors = selector_terms(self.parsed_command)

		complex_children = self.parsed_command.get_typed_children(tenx_spl_parser.SearchNodeType.COMPLEX)
		self.too_complex = any(child not in self.selectors for child in complex_children)

		if self.too_complex:
			logger.info("search '{}' deemed too complex.".format(self.simple_resolved()))
			return

		self.needs_tenx = self.check_needs_tenx()

		if not self.needs_tenx:
			return

		if any(reads_event_types(child) for child in self.selectors) and self.replay_steps() is None:
			# With no replay step, nothing gives an expanded event the event types of its text.
			logger.info("search '{}' reads event types and nothing replays them.".format(self.simple_resolved()))
			self.too_complex = True
			return

		self.user_search_terms = self.parsed_command.get_typed_children(tenx_spl_parser.SearchNodeType.INDEX)
		self.user_field_terms = self.parsed_command.get_typed_children(tenx_spl_parser.SearchNodeType.FIELD) + self.selectors

		# The prefilter is a superset, so the user's own terms are always re-applied to the
		# expanded events (see original_search_terms). The name is kept for its callers.
		self.needs_original_search_check = len(self.user_search_terms) > 0

	def _probe(self, piece):
		"""
		Returns (hashes, truncated) for the templates whose text contains the piece, via one
		dictionary search per distinct piece. Raises DmlProbeFailed when the lookup did not
		complete, which the caller turns into a retryable FAILURE rather than a guess.
		"""
		if piece not in self._probe_cache:
			remaining = PROBE_BUDGET_MS if self._probe_deadline is None else (
				self._probe_deadline - tenx_util.current_time_ms())

			if remaining <= 0:
				# The budget is spent. Do not dispatch: report the piece as unusable, which
				# leaves it out of the prefilter.
				logger.warning("Dictionary budget spent before probing {}.".format(piece))
				self._note_unfinished()
				self._probe_cache[piece] = ([], True)
				return self._probe_cache[piece]

			hashes, incomplete = self.search_manager.run_dml_search(
				quoted_term(piece), min(remaining, PROBE_MAX_MS))

			# Specifically None check, as empty is ok
			#
			if hashes is None:
				if not incomplete:
					raise DmlProbeFailed(piece)

				# Did not finish in its budget. Correct to carry on without it.
				#
				hashes = []

			self._probe_cache[piece] = (hashes, incomplete)

		return self._probe_cache[piece]

	def _timestamp_text_patterns(self):
		if not self._timestamp_patterns_read:
			self._timestamp_patterns_read = True
			remaining = PROBE_BUDGET_MS if self._probe_deadline is None else (
				self._probe_deadline - tenx_util.current_time_ms())
			formats = None

			if remaining > 0 and hasattr(self.search_manager, 'get_timestamp_formats'):
				formats = self.search_manager.get_timestamp_formats(min(remaining, PROBE_MAX_MS))

			if formats is not None:
				self._timestamp_patterns = [TimestampPattern(fmt) for fmt in formats if fmt]
			else:
				if remaining <= 0:
					self._note_unfinished()
				logger.warning("Template timestamp formats not read; widening on the generic timestamp shape.")

		return self._timestamp_patterns

	def _note_unfinished(self):
		"""Tells a recompile pass (tenx_recompile_pass.PassProbes) that a read was left out for want of time."""
		note = getattr(self.search_manager, 'note_unfinished', None)
		if callable(note):
			note()

	def _term_prefilter(self, term_text):
		"""
		The prefilter for one keyword term (a bare word or a quoted phrase).

		Every piece of every word must be present in the original line, so the pieces are
		conjoined. Each piece is either in the compact raw or in the template text:

		- no template contains it  -> it must be in the raw: required there
		- some templates contain it -> ("piece" OR <those templates' hashes>)

		Pieces that match many templates share one clause, ((p1 OR p2 ...) OR <hashes of the
		templates containing all of them>), which is the same superset argument applied to
		the group: if all of them are template text the hash clause selects it, otherwise at
		least one is in the raw and the OR of pieces selects it. A piece whose probe was
		truncated is left unrestricted, because a cut hash list cannot be relied on either way.

		A piece that could be text printed from a timestamp is left unrestricted too: the
		compact event holds the timestamp as epoch digits and the template holds only its
		format, so the printed date and time are in neither, and are found after expansion.

		The parts of an IPv4 address, and of a prefix of three parts and a wildcard (10.0.1.*),
		are required in the raw without a dictionary lookup, as the `tx` prefilter does
		(tenx_prefilter_parser.addresses_of, address_parts, prefix_parts): a part is digits only,
		so never template text (FORMAT_SPEC S3.2), and a term of the compact event whether the
		engine stored the address cut or whole (observed on Splunk Enterprise 10.4.3). A first
		part of 1 is still looked up, since "-1" before a dot is template text.
		"""
		pieces = []
		printed = set()
		address_parts = set()

		for word in tenx_util.strip_string(term_text).split():
			printed |= timestamp_text_pieces(word, self._timestamp_text_patterns())

			for address in tenx_prefilter_parser.addresses_of(word):
				address_parts.update(tenx_prefilter_parser.address_parts(address))

			address_parts.update(tenx_prefilter_parser.prefix_parts(word))

			for piece in split_pieces(word):
				if piece not in pieces:
					pieces.append(piece)

		if not pieces:
			return None

		conjuncts = []
		shared_pieces = []
		shared_hashes = None

		for piece in pieces:
			if piece in printed:
				self.timestamp_text = True
				continue

			if piece in address_parts:
				conjuncts.append(quoted_term(piece))
				continue

			hashes, truncated = self._probe(piece)

			if truncated:
				self.dml_truncated = True
				continue

			if not hashes:
				conjuncts.append(quoted_term(piece))
				continue

			self._template_hits += 1

			if len(hashes) <= PER_PIECE_HASH_LIMIT:
				conjuncts.append('(' + quoted_term(piece) + ' OR ' + hash_clause(hashes, self.saved_search) + ')')
				continue

			shared_pieces.append(piece)
			shared_hashes = set(hashes) if shared_hashes is None else shared_hashes & set(hashes)

		if shared_pieces:
			shared = ' OR '.join(quoted_term(piece) for piece in shared_pieces)

			if shared_hashes:
				shared = '(' + shared + ') OR ' + hash_clause(shared_hashes, self.saved_search)

			conjuncts.append('(' + shared + ')')

		return conjoin(conjuncts)

	def _prefilter(self, node):
		"""
		Compiles one node of the parsed search into its prefilter over compact events, or
		None when the node does not restrict them.

		Modifiers (index=, sourcetype=) are emitted separately by search_modifiers(). Field
		conditions are applied after expansion by field_search(). A negated term is
		unrestricted here and excluded after expansion by original_search_terms(): the
		prefilter is a superset, and the complement of a superset is not a superset.

		An OR node's children are its operands (the parser keeps Splunk's precedence, so
		`a OR b c` arrives as the OR of a and b, then c). An OR is unrestricted as soon as
		one operand is, since the OR of a superset with everything is everything.
		"""
		rule_type = node.rule_type

		if rule_type == 'index_expression':
			# TERM(x) and CASE(x) match x as written (a whole indexed term, or with its case);
			# the prefilter requires x's pieces, which every event matching either holds. The
			# search after expansion applies TERM() or CASE() itself (original_search_terms).
			call = TERM_CALL.match(node.text)
			return self._term_prefilter(call.group(2) if call else node.text)

		if rule_type in ('not_logical_expression', 'field_modifier', 'search_modifier'):
			return None

		if rule_type == 'or_expression':
			parts = [self._prefilter(child) for child in node.children]

			if any(part is None for part in parts):
				return None

			return ' OR '.join(part if is_wrapped(part) else '(' + part + ')' for part in parts)

		if node.children:
			# A parenthesised group, or any other grouping: an implicit AND of its children.
			#
			return conjoin([self._prefilter(child) for child in node.children])

		# A leaf this compiler does not know. Unrestricted is always safe here.
		#
		return None

	def _get_parsed_command(self):
		"""
		Extracts a structured ast from the given user search, using Splunk's bnf.

		Before parsing the command via BNF, resolve any internal subsearches to their actual value.
		"""
		search_string = "search "
		search_args = tenx_util.get_internal(self.raw_command, 'args', 'search')[:]  # Copy on purpose

		if search_args:
			for search_arg in search_args:
				arg_to_append = search_arg

				if search_arg.startswith('[') and search_arg.endswith(']'):
					resolved_subsearch = self._resolve_subsearch(search_arg)

					if not resolved_subsearch:
						logger.warning("Failed resolving subsearch {}".format(search_arg))
						self.has_errors = True
						return None

					arg_to_append = resolved_subsearch
					logger.info("Resolved subsearch {} ...xxx... {}".format(search_arg, arg_to_append))

				search_string += arg_to_append

		# A ``` comment is not part of the search; the rewrite is built from the parsed terms, so it is dropped.
		import tenx_search_report
		search_string = tenx_search_report.strip_comments(search_string)

		try:
			node = tenx_spl_parser.spl_grammar.parse(search_string.strip())
			return tenx_spl_parser.TenxSearchAstNodeFactory().build(node)

		except ParseError as pe:
			logger.warning("Failed parsing search - '{}' - {}".format(search_string, pe), exc_info=1)
		except Exception as e:
			logger.warning("Error building search ast - '{}' - {}.".format(search_string, e), exc_info=1)

		self.has_errors = True
		return None

	def _resolve_subsearch(self, subsearch):
		"""
		Resolves the provided subsearch, by first attempting to resolve it via a SearchBuilder,
		and then actually evaluate it's result by calling Splunks search parser endopint with
		the result.

		Returns None in case of failures.
		"""
		try:
			# Remove the leading and trailing brackets.
			#
			actual_subsearch = subsearch[1:-1]

			subsearch_builder = TenxSearchBuilder(
							server_connection=self.server_connection,
							tenx_config=self.tenx_config,
							search_manager=self.search_manager,
							force_tenx=self.force_tenx,
							debug=self.debug)

			try:
				built = subsearch_builder.build(actual_subsearch)
			except Exception as e:
				logger.warning("Error while resolving {} - {}.".format(actual_subsearch, e), exc_info=1)
				built = None

			self.subsearches.append(built)
			resolved_subsearch = built.resolved if built is not None else tenx_util.splunk_message_macro(
				"Failed building tenx search")

			search_to_parse = "search [" + resolved_subsearch + "]"

			parsed_result = self.search_manager.parse_search_string(search_to_parse)

			parsed_args = tenx_util.get_internal(parsed_result, 'commands', 0, 'args', 'search')

			if not parsed_args:
				logger.warning("Didn't get parsed arguments for {}.".format(search_to_parse))
				return None

			if len(parsed_args) != 1:
				logger.warning("Got weird parsed args {} for search {}.".format(parsed_args, search_to_parse))
				return None

			return parsed_args[0]
		except Exception as e:
			logger.warning("Unexpected error resolving subsearch - {} - {}.".format(subsearch, e), exc_info=1)
			return None

	def resolve(self):
		"""
		Resolves the command to work correctly on 10x encoded data.

		Does so by running a search with the original user search terms on the DML sourcetype.
		
		From the results we then extract all the hashes matching the encoded events, and we
		create a new search which also searches for them in the encoded data.

		If we didn't get any results (it's possible the user searched for something that doesn't
		exist), we leave the original search terms as is.

		If we had any errors searching in the DML, we also do nothing, and mark it.
		"""
		if self.resolved_state() != ResolvedState.PENDING:
			# Nothing to do here.
			#
			return

		# The whole search body is an implicit AND of the root's children. Modifiers and
		# field conditions compile to None here and are emitted by their own methods.
		#
		self._probe_deadline = tenx_util.current_time_ms() + PROBE_BUDGET_MS

		try:
			self.resolved_search = conjoin([self._prefilter(child) for child in self.parsed_command.children])
		except DmlProbeFailed as e:
			# Logging already happens inside run_dml_search
			#
			logger.warning("Dictionary lookup did not complete for piece {} of '{}'.".format(e, self.simple_resolved()))
			self.has_errors = True
			# This is a transient lookup failure (job timeout/busy indexer), NOT a permanent
			# problem with the search itself. Save-time callers should retry, not drop the alert.
			#
			self.dml_search_failed = True
			return

		self.resolved_done = True
		# No template contained any piece the user typed: the search can only match on
		# variable values, and the compiled search says so by carrying no hash clause. A
		# truncated probe is not evidence either way, so it does not count as "none".
		#
		self.no_dml_results = (self._template_hits == 0 and not self.dml_truncated and not self.timestamp_text)

	def check_needs_tenx(self):
		"""
		Checks whether the given search needs a 10x resolving to run on encoded data.

		We define this as True if the search is explicitly running on at least one Splunk source/sourcetype
		which has encoded 10x data in it (i.e. not specifying ANY source/sourcetype is defined as not needing 10x)

		We determine which sources/sourcetypes have 10x encoded data by checking with our config.
		We identify sources/sourcetypes holding encoded data by them having a 10x field extraction defined in the
		props.conf file (see TenxConfig for more info on that)

		If a search contains a weirdly complex case of source/sourcetype statement where we can't determine
		if it's actually running on encoded data, like "search field=value OR sourcetype=my_sourcetype",
		we declare this to bee too complex, and return False.
		"""
		has_sourcetypes = self._check_needs_tenx('sourcetype_specifier', 'tenx_source_types', 'sourcetype')

		if has_sourcetypes:
			return True

		if self.too_complex:
			return False

		has_sources = self._check_needs_tenx('source_specifier', 'tenx_sources', 'source')

		if has_sources:
			return True

		if self.too_complex:
			return False

		# A selector term can hold for an expanded compact event of any sourcetype, so a search with one that
		# does not restrict the sourcetype reads the compact ones.
		if self.selectors and self.compact_branch() and \
				self.parsed_command.get_passing_specifiers('sourcetype_specifier', self.selectors) == []:
			return True

		return self.force_tenx

	def compact_branch(self):
		"""The compact sourcetypes and sources as one OR, or '' when none is configured."""
		names = ['sourcetype=' + _spl_value(name) for name in self.tenx_config.get('tenx_source_types') or [] if name]
		names += ['source=' + _spl_value(name) for name in self.tenx_config.get('tenx_sources') or [] if name]
		return ' OR '.join(names)

	def _check_needs_tenx(self, specifier, config_key_name, logging_str):
		passing_specifiers = self.parsed_command.get_passing_specifiers(specifier, self.selectors)

		if passing_specifiers is None:
			logger.info("Too complex {}s for {}.".format(logging_str, self.parsed_command.text))

			self.too_complex = True
			return False

		if len(passing_specifiers) == 0:
			logger.info("No tenx {}s for {}.".format(logging_str, self.parsed_command.text))

			return False

		for specifier in passing_specifiers:
			if specifier in self.tenx_config[config_key_name]:
				logger.info("Found tenx {} in {}.".format(logging_str, self.parsed_command.text))

				return True

		logger.info("No tenx {}s for {}.".format(logging_str, self.parsed_command.text))

		return False

	def resolved_state(self):
		"""
		Returns the current ResolvedState.

		If we don't actually need any resolving, either because the search doesn't run on encoded data,
		or the search doesn't need modification (see search_needs_modification), return ResolvedState.SUCCESS

		If we would want to resolve it, but can't because it's too complex, returns ResolvedState.COMPLEX

		If we encountered any errors that would prevent us from continueing, returns ResolvedState.FAILURE

		If we want and can resolve, returns ResolvedState.PENDING
		"""
		if not self.needs_tenx or self.parsed_command is None:
			# If we don't have a valid parsed command, we're still ready...
			#
			return ResolvedState.SUCCESS

		if self.too_complex:
			return ResolvedState.COMPLEX

		if len(self.user_search_terms) == 0:
			# Nothing to look up. The search still gets the inflate suffix (see resolved).
			#
			return ResolvedState.SUCCESS

		if self.has_errors:
			return ResolvedState.FAILURE

		if not self.resolved_done:
			return ResolvedState.PENDING

		return ResolvedState.SUCCESS

	def engaged_tenx(self):
		"""
		Returns whether this search actually compiled for 10x-compact data.

		True exactly when resolved() appends the inflate macro: the search targets compact
		data (needs_tenx), it was not too complex to modify, it had no errors, and it parsed.
		Save-time callers use this to tell a native compile from a passthrough without
		scanning the resolved text for a macro name.
		"""
		return bool(self.needs_tenx and not self.too_complex and not self.has_errors and self.parsed_command is not None)

	def has_dml_user_search_terms(self):
		"""
		Returns whether we have found any of the user search terms in the dml
		"""
		return len(self.user_search_terms) > 0 and not self.no_dml_results

	def has_user_field_terms(self):
		"""
		Returns if there are field terms in the user search
		"""
		return len(self.user_field_terms) > 0

	def search_needs_modification(self):
		"""
		Returns whether we need to actually modify the original user search.

		We need to modify it if we have any search terms found in the dml, or there are field terms
		"""
		return self.has_dml_user_search_terms() or self.has_user_field_terms()

	def search_modifiers(self):
		"""
		Returns the original search modifiers on the search, such as sourcetype, host, etc..
		"""
		result = ""

		for modifier in self.parsed_command.get_typed_children(tenx_spl_parser.SearchNodeType.MODIFIER):
			if modifier not in self.selectors:
				result += ' ' + modifier.text

		# A selector term selects the other events as typed, and every compact event: it is applied to
		# those after expansion (field_search), where their text and event types are back.
		for selector in self.selectors:
			result += ' (' + selector.text + ' OR ' + self.compact_branch() + ')'

		return result

	def inflate_suffix(self, replay=tenx_replay_builder.FULL):
		"""
		Returns the suffix that expands the compact events and gives them the search-time fields
		of their expanded text.

		Splunk marks a compact event as already extracted (_kv), and `extract` skips an event with
		that mark. The suffix drops it first, as the `tx` macro does, so `extract` runs the event's
		own extraction on the expanded text: key=value pairs and JSON. Then `spath` reads the
		events whose expanded text starts with "<" (input=tenx_xml, set only for those), which
		gives XML text its path fields (Event.System.EventID and the like).

		Measured on Splunk Enterprise 10.4.3 against the earlier suffix (`extract` with the mark
		still set, then `spath` on every event), every field of every event compared:
		- 400 key=value lines: usr, status, act and the other pairs on 400 of 400 (before: 0, and
		  only a search with a field term got them, from a generic `extract kvdelim="="` pass);
		- 200 JSON lines and 21,455 multi-line JSON records: the same fields with the same values
		  (`extract` gives them now; running `spath` on them as well gave every field twice);
		- 120 XML lines and 662 Windows XML events: every path field identical; the key=value
		  attributes of the XML text are added (xmlns, Name, SystemTime and the like), as `tx`
		  gives them.
		Plain text that is neither JSON nor XML got no field from `spath` before either.

		`extract` also re-runs the compact-format extraction, whose regex matches any expanded
		line with a comma, so tenx_hash, tenx_var_0 and tenx_vars are removed again;
		tenx_expand_refused, which the inflate macro keeps on purpose, is not.

		Different macro chosen if we're running in debug mode or not, either 'tenx-inflate' or 'tenx-inflate-debug'

		The compact text is copied to tenx_compact_raw first, and the `tenx-replay` macro runs
		right after the inflate macro and the two label steps of `tx` (LABEL_STEPS). On a compact event whose sender recorded its original
		sourcetype (the indexed field tenx_sourcetype) the macro clears what Splunk found on the
		compact text, re-types the event and applies that sourcetype's search-time rules (see
		tenx_replay_builder.py), and leaves tenx_rst set. Every step it runs is guarded, and
		tenx_hide_others, set here and only here, hides the events it does not replay from its
		one unguarded step, `extract`: those events reach the rewrite's own extract, spath and
		key=value pass exactly as they do when nothing is replayed.

		The steps after it (extract, spath and the key=value pass of field_extraction) must not
		touch a replayed event: on Splunk Enterprise 10.4.3 the key=value pass gave every field of
		a replayed event a second copy of its value, and spath added fields the original
		sourcetype does not have.
		So a replayed event is hidden from them (no text, and a sourcetype, source and host no
		props stanza names) and given back by replay_restore().

		`replay` is what runs in place of `tenx-replay` (see replay_steps()); None when nothing is
		replayed, and then the suffix has no replay steps at all.
		"""
		if replay is None:
			# Nothing to replay: the suffix without any replay step.
			return (" | eval " + WHOLE_MARK + " | " + tenx_util.splunk_inflate_macro(self.debug) + XML_AND_KV_STEPS)
		held = REPLAY_HELD
		return (" | eval tenx_compact_raw=_raw, " + WHOLE_MARK_REPLAY + " | " + tenx_util.splunk_inflate_macro(self.debug)
				+ LABEL_STEPS + " | eval tenx_hide_others=1 | " + replay + " | fields - tenx_hide_others"
				+ " | eval tenx_h_raw=if(%s, _raw, null()), tenx_h_st=if(%s, sourcetype, null()),"
				  " tenx_h_src=if(%s, source, null()), tenx_h_host=if(%s, host, null())" % ((held,) * 4)
				+ " | eval _raw=if(%s, \"\", _raw), sourcetype=if(%s, \"tenx_replayed\", sourcetype),"
				  " source=if(%s, \"tenx_replayed\", source), host=if(%s, \"tenx_replayed\", host)" % ((held,) * 4)
				+ XML_AND_KV_STEPS)

	def replay_steps(self):
		"""
		The field replay this search runs right after expanding, or None for none (see
		tenx_replay_builder.rewrite_replay): None when tenx_replay.conf says no compact event
		carries tenx_sourcetype, or none in the indexes the search names; the units of the
		sourcetypes recorded for those indexes; `tenx-replay` (every sourcetype) when the search
		names no index, or when the coverage could not be read (the config has no 'tenx_replay'
		entry, or it is None).
		"""
		covered = self.tenx_config.get(tenx_util.REPLAY_COVERAGE) if self.tenx_config else None
		indexes = self.parsed_command.get_passing_specifiers('index_specifier')
		return tenx_replay_builder.rewrite_replay(covered, indexes, tags=not self.tags_unread)

	def runs_replay(self):
		"""
		Whether the compiled text runs the field replay of original sourcetypes tenx_replay.conf records: the
		coverage was read and replay_steps() chose replay steps. False where the coverage could not be read.
		"""
		covered = self.tenx_config.get(tenx_util.REPLAY_COVERAGE) if self.tenx_config else None
		return bool(self.engaged_tenx() and covered is not None and self.replay_steps() is not None)

	def replay_restore(self):
		"""Gives a replayed event back its text, sourcetype, source and host (see inflate_suffix)."""
		return (" | eval _raw=coalesce(tenx_h_raw, _raw), sourcetype=coalesce(tenx_h_st, sourcetype),"
				" source=coalesce(tenx_h_src, source), host=coalesce(tenx_h_host, host)"
				" | fields - tenx_h_raw, tenx_h_st, tenx_h_src, tenx_h_host, tenx_compact_raw, tenx_rst, "
				+ tenx_replay_builder.AS_IS + ", " + tenx_replay_builder.LABEL_READ)

	def field_extraction(self):
		"""Nothing: the fields come from the event's own extraction in inflate_suffix (a generic
		key=value pass here gave a key=value field a second copy of its value)."""
		return ''

	def field_filter(self):
		"""The filter on the field conditions the user requested, after the replayed events are back."""
		return ' | search ' + " ".join([item.text for item in self.user_field_terms])

	def field_search(self):
		"""
		Returns the clause that filters on the field conditions the user requested, with
		search-command semantics (which is what the user wrote; unlike `| where`, `| search
		field=value` reads a bare value as a literal, not a field reference, so a string value
		like `level=error` matches instead of silently comparing two fields). The fields are the
		ones inflate_suffix() extracted with the event's own rules. (The generic
		`extract kvdelim="=" pairdelim=" "` pass this used to add would now give a key=value field a
		second copy of its value: 33 of 77 events for status=500 on Splunk Enterprise 10.4.3.)
		"""
		return ' | search ' + " ".join([item.text for item in self.user_field_terms])

	def original_search_terms(self):
		"""
		Returns a "search" on the original terms of the search query.

		This is needed to filter out stuff that doesn't actually match and may be here by accident.

		This can happen for complex queries as we interlace data from variables (encoded events) and
		templates (coming from the decoding against tenx_dml)

		That search comes after a pipe Splunk cannot fold into the base search, where a word with a
		wildcard inside it (Se*Privilege) is matched as its prefix alone, and TERM() or CASE() of some
		words other than on the index. Such a word is replaced by a field the eval before it sets where
		the event holds the word as the index does (tenx_prefilter_parser.wild_plan), so under AND, OR
		and NOT alike the search keeps what the base search on the index keeps.
		"""
		import tenx_prefilter_parser
		terms = " ".join([item.text for item in self.user_search_terms])
		plan = tenx_prefilter_parser.wild_plan(terms)
		if plan:
			return " | eval %s | search %s | fields - %s*" % (plan[0], plan[1], tenx_prefilter_parser.WILD_FIELD)
		return " | search " + terms

	def resolved(self):
		"""
		Returns the proper resolved value of the commands, adapted to 10x encoded Data.

		In any case we decided we won't/can't do anything, if the search command is too complex,
		has any errors, or simply doesn't need any special treatment, returns the simple_resolved
		value, which is equivalent to the original search the user attempted.

		Assuming we actually did some resolving, we return the matching search on 10x encoded data,
		and chain this into the 'tenx-inflate' macro, to decode it.
		"""
		if not self.needs_tenx or self.too_complex or self.has_errors or self.parsed_command is None:
			# If we don't have a valid parsed command, we're still ready...
			#
			return self.simple_resolved()

		if self.resolved_state() != ResolvedState.SUCCESS:
			logger.warning("Bad state {}, returning simple - {}.".format(self.resolved_state(), self.simple_resolved()))

			return self.simple_resolved()

		# Building the new resolved search starts here.
		#
		result = "search"

		result += self.search_modifiers()

		# This should always be True, but let's check just in case.
		#
		if self.resolved_search:
			result += ' ' + self.resolved_search

		# We still need to chain into the 'tenx-inflate' macro here, because even if the user didn't
		# actually specify any search terms (or none were found in the DML), we know we're working on
		# encoded data at this point (self.needs_tenx is True), so the data returned from Splunk will
		# be encoded, and needs decoding.
		#
		replay = self.replay_steps()

		result += self.inflate_suffix(replay)

		if replay is None:
			# No compact event this search can read carries tenx_sourcetype: no replay steps.
			if len(self.user_field_terms) > 0:
				result += self.field_search()
		else:
			if len(self.user_field_terms) > 0:
				result += self.field_extraction()

			result += self.replay_restore()

			if len(self.user_field_terms) > 0:
				result += self.field_filter()

		if self.needs_original_search_check:
			result += self.original_search_terms()

		return result


# Modifiers Splunk decides at search time from an event's text: on a compact event they do not say what they say
# on the expanded one.
SEARCH_TIME_SPECIFIERS = ('eventtype_specifier', 'eventtypetag_specifier', 'hosttag_specifier')


def _typed_nodes(node):
	"""The field conditions, modifiers and keywords under a node."""
	if node.rule_type in ('field_modifier', 'search_modifier', 'index_expression'):
		return [node]
	return [found for child in node.children for found in _typed_nodes(child)]


def reads_event_types(node):
	"""Whether a node holds an eventtype, eventtypetag or hosttag modifier."""
	return any(n.rule_type == 'search_modifier' and n.children and n.children[0].rule_type in SEARCH_TIME_SPECIFIERS
		for n in _typed_nodes(node))


def selector_terms(parsed):
	"""
	The top-level terms of a search that choose events by modifiers and field conditions together, or by an
	event type: a source macro written out, such as (eventtype=wineventlog_security OR Channel=security OR
	source="XmlWinEventLog:Security"). They hold no keyword.
	"""
	found = []

	for child in parsed.children:
		kinds = set(n.search_node_type for n in _typed_nodes(child))

		if tenx_spl_parser.SearchNodeType.INDEX in kinds or not kinds:
			continue

		if child.search_node_type == tenx_spl_parser.SearchNodeType.COMPLEX or reads_event_types(child):
			found.append(child)

	return found


class TenxSplCommands:
	"""
	Class representing a chain of SPL commands
	"""
	def __init__(self, commands, debug=False):
		self.commands = commands
		self.debug = debug

	def resolved_state(self):
		"""
		Returns the current ResolvedState of the command chain.

		If all commands in the chain have their state as ResolvedState.SUCCESS, returns ResolvedState.SUCCESS

		Otherwise, returns the state of the first command which isn't in ResolvedState.SUCCESS 
		"""
		for command in self.commands:
			current_state = command.resolved_state()

			if current_state is not ResolvedState.SUCCESS:
				return current_state

		return ResolvedState.SUCCESS

	def resolve(self):
		"""
		Resolves all commands in the chain that are currently in a ResolvedState.PENDING state
		"""
		for command in self.commands:
			logger.debug("Command {} with state {}.".format(command.command_name(), command.resolved_state()))

			if command.resolved_state() == ResolvedState.PENDING:

				try:
					command.resolve()
				except Exception as e:
					logger.warning("Failed resolving command - {} - {}".format(command, e), exc_info=1)

	def resolved(self):
		"""
		Returns the full resolved value of the chain.

		This is just the resolved value of each individual command, preceeded by a pipe sign before each command.
		"""
		result = ""

		for command in self.commands:
			result += " | " + command.resolved()

		return result


def tags_unread(leading, rest):
	"""
	Whether a search reads no event type and no tag: its leading search's terms and the commands after it,
	read by the rules of the replay plan (tenx_replay_plan.needed_fields). False when that cannot be told.
	"""
	import tenx_replay_plan
	text = "search `tx` " + (leading.get('rawargs') or '')
	if rest:
		text += " | " + " | ".join(command.simple_resolved() for command in rest)
	return tenx_replay_plan.needed_fields(text, tenx_prefilter_parser) is not None


class TenxSearchBuilder:
	"""
	Class for building a search on 10x encoded data from a given user search.

	Does so by expanding user searches with the matching 10x searches on encoded data.
	"""
	def __init__(self, server_connection, tenx_config, search_manager=None, force_tenx=False, debug=False):
		self.server_connection = server_connection
		self.tenx_config = tenx_config
		self.search_manager = search_manager

		if self.search_manager is None:
			self.search_manager = tenx_search_manager.TenxSearchManager(server_connection, tenx_config)

		self.force_tenx = force_tenx
		self.debug = debug
		# True when what it builds is stored as a saved search (set by TenxAlertCompiler).
		self.saved_search = False

	def get_search_commands(self, search, app=None):
		"""
		Returns a list of commands parsed by Splunks parser endpoint for a given search, in the namespace
		of `app` when given, where the endpoint expands the macros the search calls.

		Explicitly ask for a parse_only from the endpoint, as we manually resolve subsearches
		in SplSearchCommand._resolve_subsearch
		
		In case of errors, returns None
		"""
		if not search.startswith('search') and not search.startswith('|'):
			search = "search " + search

		try:
			if app:
				parsed_result = self.search_manager.parse_search_string(search, parse_only=True, app=app)
			else:
				parsed_result = self.search_manager.parse_search_string(search, parse_only=True)
		except urllib.error.HTTPError as e:
			logger.warning("Failed parsing search - {} - {}.".format(search, e), exc_info=1)
			return None
		except Exception as e:
			logger.error("Error parsing search - {} - {}.".format(search, e), exc_info=1)
			return None

		if parsed_result is None or 'commands' not in parsed_result:
			logger.warning("Missing commands when parsing search - {}.".format(search))
			return None
		
		commands = parsed_result['commands']

		if len(commands) == 0:
			logger.warning("Empty commands when parsing search - {}.".format(search))
			return None

		return commands

	def compile_nested(self, command, app=None):
		"""
		Compiles the searches nested in a command after the leading search, each the way build() compiles a
		search: its [subsearches], and the search="..." of a map command. A nested search that reads compact
		events gets its compiled text; one that does not is left as written. Returns the BuildResults of the
		nested searches.
		"""
		import tenx_search_report
		text = command.simple_resolved()
		spans = [(start, end, False) for start, end in subsearch_spans(text)]

		if tenx_search_report.command_name(text) == 'map':
			spans += [(m.start(1), m.end(1), True) for m in MAP_SEARCH.finditer(text)
				if not any(a <= m.start() < b for a, b, _ in spans)]

		results, out, last = [], [], 0

		for start, end, quoted in sorted(spans):
			inner = text[start:end]
			search = re.sub(r'\\(.)', r'\1', inner) if quoted else inner
			nested = TenxSearchBuilder(self.server_connection, self.tenx_config, self.search_manager, debug=self.debug)
			nested.saved_search = self.saved_search
			result = nested.build(search.strip(), app)

			if quoted and '$' in (result.prefilter or ''):
				# map reads $name$ in its search as a field of the row; a template hash holds a `$`.
				result.state = ResolvedState.COMPLEX

			results.append(result)
			out.append(text[last:start])

			if result.state == ResolvedState.SUCCESS and (result.engaged or result.nested_engaged):
				compiled = result.resolved.strip()

				if compiled.startswith('|') and not search.lstrip().startswith('|'):
					compiled = compiled[1:].lstrip()

				if quoted:
					# Back into the quoted option: line breaks as spaces, then backslashes and quotes escaped.
					compiled = re.sub(r'[\r\n\t]+', ' ', compiled).replace('\\', '\\\\').replace('"', '\\"')

				out.append(compiled if quoted else ' ' + compiled + ' ')
			else:
				out.append(inner)

			last = end

		if any(r.state == ResolvedState.SUCCESS and (r.engaged or r.nested_engaged) for r in results):
			command.nested_resolved = ''.join(out) + text[last:]

		return results

	def build(self, base_search, app=None):
		"""
		Core resolution shared by resolve() (the interactive path) and the save-time
		alert compiler (see tenx_alert_compiler.py).

		Parses the search via Splunk's parser endpoint, creates TenxSplCommands, resolves
		them, and returns a BuildResult so callers can inspect the resolution state (and the
		engaged/field_terms/retryable facts) to decide policy - for example whether it is safe
		to persist the resolved search into a scheduled alert, or whether it is too complex and
		needs a fallback.

		On an unparseable search returns BuildResult(ResolvedState.FAILURE, base_search),
		mirroring resolve()'s historical "return the original untouched" behaviour.

		Unlike resolve(), this does NOT swallow unexpected exceptions - callers that want
		explicit failure handling (the compiler) can catch them; resolve() keeps its own
		catch-all for the interactive path.
		"""
		# Only the first command goes to the parser, which expands the macros it calls (a source macro
		# such as `wineventlog_security`); the commands after it are kept as written, macros included.
		lead, rest = split_leading(base_search.strip())
		commands = self.get_search_commands(lead, app)

		if commands is None:
			# Logging already happens inside get_search_commands. An unparseable search is a
			# permanent problem (not retryable).
			#
			return BuildResult(ResolvedState.FAILURE, base_search,
							   parse_error=getattr(self.search_manager, 'last_parse_error', None))

		commands = list(commands) + [written_command(segment) for segment in rest]

		tenx_commands = []
		leading_search = None

		for position, raw_command in enumerate(commands):
			tenx_command = None

			if raw_command['command'] == 'search' and position == 0:
				# Only a search that opens the pipeline reads events. A later search command filters the
				# results of the commands before it (a tstats table, expanded events) and is kept as written.
				#
				tenx_command = TenxSearchCommand(raw_command, self.server_connection, self.tenx_config, self.search_manager, self.force_tenx, self.debug)
				tenx_command.saved_search = self.saved_search
				leading_search = tenx_command
			else:
				tenx_command = TenxSplCommand(raw_command, self.tenx_config, self.debug)

			tenx_commands.append(tenx_command)

		if leading_search is not None:
			leading_search.tags_unread = tags_unread(leading_search.raw_command, tenx_commands[1:])

		spl_commands = TenxSplCommands(tenx_commands, self.debug)
		spl_commands.resolve()

		nested = []
		for command in tenx_commands:
			if command is not leading_search:
				nested += self.compile_nested(command, app)
		nested_state = next((r.state for r in nested if r.state != ResolvedState.SUCCESS), None)
		nested_engaged = [r for r in nested if r.state == ResolvedState.SUCCESS and (r.engaged or r.nested_engaged)]

		engaged = leading_search.engaged_tenx() if leading_search is not None else False
		field_terms = [term.text for term in leading_search.user_field_terms] if leading_search is not None else []
		retryable = bool(leading_search is not None and leading_search.dml_search_failed)
		has_search_terms = bool(leading_search is not None and len(leading_search.user_search_terms) > 0)
		no_dml_results = bool(leading_search is not None and leading_search.no_dml_results)
		dml_truncated = bool(leading_search is not None and leading_search.dml_truncated)
		no_prefilter = bool(has_search_terms and leading_search.resolved_done and leading_search.resolved_search is None)
		indexes, names_source, sourcetypes = None, True, None
		parsed = leading_search.parsed_command if leading_search is not None else None
		if parsed is not None:
			indexes = parsed.get_passing_specifiers('index_specifier')
			names = [parsed.get_passing_specifiers(k) for k in ('sourcetype_specifier', 'source_specifier')]
			sourcetypes = names[0]
			names += [parsed.get_passing_values(f) for f in ('sourcetype', 'source', 'tenx_sourcetype')]
			names_source = any(n is None or len(n) > 0 for n in names)

		state = spl_commands.resolved_state()
		if state == ResolvedState.SUCCESS and nested_state is not None:
			state = nested_state
		result = BuildResult(
			state,
			spl_commands.resolved(),
			engaged=engaged,
			field_terms=field_terms + [t for r in nested_engaged for t in r.field_terms],
			retryable=retryable or any(r.retryable for r in nested),
			has_search_terms=has_search_terms,
			no_dml_results=no_dml_results,
			dml_truncated=dml_truncated or any(r.dml_truncated for r in nested_engaged),
			no_prefilter=no_prefilter,
			indexes=indexes,
			names_source=names_source,
			sourcetypes=sourcetypes,
			parse_error=next((r.parse_error for r in nested if r.parse_error), None))
		result.nested_engaged = bool(nested_engaged)
		result.leading = parsed
		result.leading_subsearches = list(leading_search.subsearches) if leading_search is not None else []
		result.nested = nested
		result.prefilter = leading_search.resolved_search if leading_search is not None and engaged else None
		compiled = ([leading_search.runs_replay()] if engaged else []) + [r.replayed for r in nested_engaged]
		result.replayed = bool(compiled) and all(compiled)
		return result

	def resolve(self, base_search):
		"""
		Resolves a search to work on 10x encoded data.

		First parsing the search via Splunk's parser endpoint, then creating TenxSplCommands and resolve that.

		If the parser endpoint resulted in any failures, returns base_search.
		"""
		try:
			return self.build(base_search).resolved
		except Exception as e:
			logger.warning("Error while resolving {} - {}.".format(base_search, e), exc_info=1)
			return tenx_util.splunk_message_macro("Failed building tenx search")


# The search="..." option of a map command.
MAP_SEARCH = re.compile(r'(?<![A-Za-z0-9_])search\s*=\s*"((?:\\.|[^"\\])*)"')


def split_leading(search):
	"""(the first command, the commands after it as written). A search that starts with a pipe keeps it."""
	import tenx_search_report
	parts = tenx_search_report.split_commands(search)

	if len(parts) > 1 and parts[0] == '':
		return '| ' + parts[1], [p for p in parts[2:] if p]

	return parts[0], [p for p in parts[1:] if p]


def written_command(segment):
	"""A command as written, shaped as the parser returns one: its name as typed, or the whole text for a macro call."""
	m = re.match(r'\s*([A-Za-z_][A-Za-z0-9_]*)', segment)

	if not m:
		return {'command': segment.strip(), 'rawargs': '', 'args': {}}

	return {'command': m.group(1), 'rawargs': segment[m.end():].strip(), 'args': {}}


def subsearch_spans(text):
	"""(start, end) of the text inside each top-level [subsearch] of a command, outside quotes and macro calls."""
	spans, depth, start, i, n, quoted, tick = [], 0, 0, 0, len(text), False, False

	while i < n:
		c = text[i]
		if quoted:
			if c == '\\':
				i += 2
				continue
			quoted = c != '"'
		elif tick:
			tick = c != '`'
		elif c == '"':
			quoted = True
		elif c == '`':
			tick = True
		elif c == '[':
			if depth == 0:
				start = i + 1
			depth += 1
		elif c == ']' and depth > 0:
			depth -= 1
			if depth == 0:
				spans.append((start, i))
		i += 1

	return spans


def _spl_value(value):
	"""A specifier value as a search term: quoted unless it is a plain run of name characters or a '*' pattern."""
	value = str(value)
	if re.match(r'^[A-Za-z0-9_.:*\-]+$', value):
		return value
	return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'


def original_sourcetype_probe(build_result, tenx_config):
	"""
	The search that finds compact events whose ORIGINAL sourcetype a passthrough names, or None. A
	compact event is indexed as the compact sourcetype and carries its original sourcetype in the
	indexed field tenx_sourcetype, so `| tx index=x sourcetype=df:kv error` (not rewritten: df:kv is
	not a compact sourcetype) matches none of them (Splunk Enterprise 10.4.3: 0 against 10,000 raw).
	A wildcard is probed too (sourcetype=df:*) unless it matches a compact sourcetype (tenx*, *).
	"""
	if build_result is None or build_result.engaged or not build_result.sourcetypes:
		return None
	import fnmatch
	config = tenx_config or {}
	compact = [t for t in (config.get('tenx_source_types') or []) if t]
	selects_compact = lambda v: any(fnmatch.fnmatchcase(t.lower(), v.lower()) for t in compact)
	named = sorted(set(v for v in build_result.sourcetypes if v and v.strip('*') and not selects_compact(v)))
	if not compact or not named:
		return None
	if build_result.indexes is None:
		where = 'index=* '
	elif build_result.indexes:
		where = '(%s) ' % ' OR '.join('index=%s' % _spl_value(i) for i in sorted(set(build_result.indexes)))
	else:
		where = ''
	return ('| tstats count where %s(%s) (%s) by index, sourcetype, tenx_sourcetype' % (
		where, ' OR '.join('sourcetype=%s' % _spl_value(t) for t in compact),
		' OR '.join('tenx_sourcetype=%s' % _spl_value(t) for t in named)))


def original_sourcetype_message(rows, refused=True):
	"""
	The message for a search whose original-sourcetype probe found compact events. Splunk keeps the first 256
	characters of a search command's message, so the message says what to write first.
	"""
	named = sorted(set(r.get('tenx_sourcetype', '') for r in rows if r.get('tenx_sourcetype'))) or ['<sourcetype>']
	compact = sorted(set(r.get('sourcetype', '') for r in rows if r.get('sourcetype')))
	st = compact[0] if compact else 'tenx_encoded'
	field = ' OR '.join('tenx_sourcetype=%s' % n for n in named)
	return ("{}Write sourcetype={} {} instead. The compact events are indexed as {} and carry {} in "
			"tenx_sourcetype, so as typed {} none of them.").format(
				"10x: the search was not run. " if refused else "", st, field if len(named) == 1 else '(%s)' % field,
				st, ' and '.join(named), "it would return" if refused else "it returns")


def compact_probe(build_result, tenx_config):
	"""(probe search, message function) for a passthrough that would miss compact events, or (None, None)."""
	probe = unnamed_compact_probe(build_result, tenx_config)
	if probe is not None:
		return probe, unnamed_compact_message
	probe = original_sourcetype_probe(build_result, tenx_config)
	if probe is not None:
		return probe, original_sourcetype_message
	return None, None


def unnamed_compact_probe(build_result, tenx_config):
	"""
	The search that finds compact events a passthrough would read as compact text, or None when
	none is needed. The rewrite engages only for a search that names a compact sourcetype or source
	(check_needs_tenx); one that names neither runs as typed, and over an index holding compact
	events that is the wrong answer with no sign of it (Splunk Enterprise 10.4.3: `| tx
	index=sr_compact error` 0 events, 102 with sourcetype=tenx_encoded added, equal to raw). So
	when a search was not engaged and names no sourcetype or source, this tstats looks for events
	of the registered compact sourcetypes and sources in the indexes it names (every index the
	user searches by default when it names none, every index when that cannot be told).
	"""
	if build_result is None or build_result.engaged or build_result.names_source:
		return None
	config = tenx_config or {}
	sourcetypes = [t for t in (config.get('tenx_source_types') or []) if t]
	sources = [t for t in (config.get('tenx_sources') or []) if t]
	if not sourcetypes and not sources:
		return None
	# Raw events share an original sourcetype with the compact events indexed under it; only the latter carry
	# tenx_sourcetype.
	renamed = set(config.get(tenx_util.RENAMED_SOURCE_TYPES) or [])
	compact = ' OR '.join([('(sourcetype=%s tenx_sourcetype=*)' if t in renamed else 'sourcetype=%s') % _spl_value(t)
						   for t in sourcetypes] + ['source=%s' % _spl_value(t) for t in sources])
	if build_result.indexes is None:
		where = 'index=* '
	elif build_result.indexes:
		where = '(%s) ' % ' OR '.join('index=%s' % _spl_value(i) for i in sorted(set(build_result.indexes)))
	else:
		where = ''
	return '| tstats count where %s(%s) by index, sourcetype, source' % (where, compact)


def unnamed_compact_message(rows, refused=True):
	"""
	The message for a search whose probe found compact events (rows of index, sourcetype, source,
	count): the refusal of the commands and the hook, or (refused=False) the review reason of a
	compiled alert, which is stored. Splunk keeps the first 256 characters of a search command's
	message, so the message says what to add first.
	"""
	sts = sorted(set(r.get('sourcetype', '') for r in rows if r.get('sourcetype')))
	ixs = sorted(set(r.get('index', '') for r in rows if r.get('index')))
	return ("{}Add the sourcetype to {}, for example sourcetype={}: it reads compact events (sourcetype {} in index {}) "
			"and names no compact sourcetype or source, so it {} the wrong events.").format(
				"10x: the search was not run. " if refused else "", "it" if refused else "the search",
				sts[0] if sts else "tenx_encoded", ", ".join(sts) or "?", ", ".join(ixs) or "?",
				"would return" if refused else "returns")
