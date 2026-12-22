"""
Field replay: the search-time rules of a compact event's original sourcetype, written as search steps.

Why
---
A compact event is indexed under sourcetype tenx_encoded, so Splunk runs tenx_encoded's rules on it
when it is read, plus the rules keyed on its source and host. After `tx` expands it, `extract`
re-runs the regex extractions of whatever sourcetype the event carries at that moment, but no
search command re-applies field aliases, calculated fields or automatic lookups to a result set.
So a search such as  index=x `tx` EventCode=4663  finds nothing: EventCode comes from the original
sourcetype's extractions, and the add-on's aliases, calculated fields and lookups never run.

The original sourcetype travels with the compact event as the indexed field tenx_sourcetype, set
by the sender (`fields` in an HEC event, `_meta = tenx_sourcetype::<name>` in inputs.conf). This
module turns the rules that apply to those sourcetypes into the `tenx-replay` macro, which `tx`
runs right after expanding (the search rewrite runs per-sourcetype units instead, see the notes
above unit_macro()):

1. tenx_rst is set to the original sourcetype on every event that was expanded and carries one.
   Every later step is guarded on it, so a compact event without an original sourcetype, or one
   that was not expanded, is left exactly as `tx` leaves it.
2. The search-time fields Splunk set on the unexpanded event are cleared (they came from rules
   keyed on the compact text: on Windows Security data, app=win:unknown on 142 of 662 events).
   Splunk's default fields, tenx_* fields and the indexed fields that the compact events of the
   event's original sourcetype carry are kept. On an event indexed under its original sourcetype,
   what that sourcetype's aliases, calculated fields and lookups set when Splunk read it is cleared
   too, indexed fields included, so that step 4 runs them on what the raw event gives them.
   eval cannot write a field whose name holds a brace (it reads the braces as a field naming the
   target), so the macro must run before anything that makes such fields: spath, or JSON and XML
   extraction. Both callers run it right after tenx-inflate.
3. sourcetype is set to the original, the _kv mark is dropped on these events only, and `extract`
   re-runs that sourcetype's EXTRACT and REPORT rules and its KV_MODE (none, auto, json and xml
   are all applied by `extract` itself; observed for auto, json and none).
4. The rest of Splunk's search-time sequence, as props.conf.spec in Splunk 10.4.3 describes it
   (lines 1415 to 1510) and, where the spec is silent, as measured on a raw index on Splunk
   Enterprise 10.4.3 (marked "measured" below):
   - field aliases: AS replaces the alias, and removes it when the original has no value; ASNEW
     sets it only when it does not exist. Aliases do not see each other's output (measured: an
     alias of an alias stays empty, in either class order).
   - calculated fields: all read the values from before any of them ran (computed into
     temporary names first). A null result removes the field (measured).
   - lookups, in ASCII order of their class names; a later lookup sees an earlier one's output
     (measured). OUTPUT and OUTPUTNEW keep Splunk's own semantics because the real `lookup`
     command runs; a lookup is kept off the events it does not apply to by giving it no input
     values there. With OUTPUTNEW that leaves those events alone; with OUTPUT the command removes
     its output fields on them (measured with CSV and KV store lookups), so those fields are kept
     aside before the lookup and put back after it, as raw Splunk leaves an event without all
     match fields alone (measured).
   - event types and tags: `typer` and `tags`, with the values of events that were not replayed
     put back afterwards.

Which rules apply to an event
-----------------------------
Props stanzas merge per event: [<sourcetype>], every [source::<pattern>] matching the event's
source, every [host::<pattern>] matching its host, and [default]. For one setting defined in
several, source beats host beats sourcetype beats default; inside source (or host) stanzas, the
higher `priority` wins (default 100 for a literal name, 0 for a pattern), then the name that
sorts first in ASCII. Host patterns match case-insensitively unless they say (?-i). Each step
carries the guard of the stanza it came from, and a setting defined by several stanzas takes the
first matching one in that order.

Written: [default], the stanzas of the original sourcetypes the replay covers, and every source::
and host:: stanza with a search-time rule, whatever the lookback saw (see select_stanzas). The
guard tests the pattern on every event, so a stanza never applies to an event it does not match.

Which apps' rules: one macro for every app
-----------------------------------------
The macro is one text, expanded the same way whatever app a search runs from. Splunk applies to a
raw search the props visible in the searching user's app context: rules shared globally, rules
shared only with the app the search runs from, the user's private rules, and, for one setting
defined in several apps, the value of the app the search runs from first. One macro cannot follow
that, and writing a copy into every app would mean writing into other apps. So the replay applies
only rules shared globally (acl sharing global or system: what `export = system` in an app's
metadata gives), with the precedence between apps as the 10x app sees it (shared_globally()
leaves out the rest and tenxreplay logs them). A search through `tx` therefore differs from the
same search on raw events when the app it runs from holds app-only or private rules for the
replayed sourcetypes, sources or hosts, or itself defines a setting another app also defines.
Lookups have the same rule (lookup_problems()).

Which sourcetype's rules: the one Splunk would have searched the raw event under
-------------------------------------------------------------------------------
The sender's tenx_sourcetype is the sourcetype the event arrived under. Two rules of that sourcetype
decide which sourcetype's search-time rules a raw event gets, and the replay follows both
(effective_sourcetypes()):
* index-time rewrites: a TRANSFORMS- transform with DEST_KEY = MetaData:Sourcetype and SOURCE_KEY
  _raw. Splunk applies it while it parses the raw text, which a compact event does not carry, so the
  replay applies its REGEX and FORMAT to the expanded text. The FortiGate add-on routes its input
  sourcetype fgt_log this way, to fortigate_traffic, fortigate_utm, fortigate_event or
  fortigate_anomaly by the event's devid and type.
* `rename = <target>`, then applied to that result: the target's search-time rules run, and the
  event reads as the target (props.conf.spec: renamed data "only uses the search-time configuration
  for the target sourcetype"). The FortiGate add-on renames fgt_traffic to fortigate_traffic.

Not covered (reported as warnings): index-time fields of the original sourcetype
(INDEXED_EXTRACTIONS, TRANSFORMS that write fields), KV_MODE multi, a sourcetype rewrite that reads
a field other than _raw, lookups whose definition this app cannot see.
"""
import hashlib
import json
import math
import re

import tenx_replay_plan as plan

CARRIER_FIELD = 'tenx_sourcetype'
RST = 'tenx_rst'
COMPACT_RAW = 'tenx_compact_raw'

# Kept through the clearing step: Splunk's default fields, the app's own working fields and
# the internal ones. Indexed fields of the compact events are added by the caller.
DEFAULT_KEEP = ('host', 'source', 'sourcetype', 'index', 'splunk_server', 'splunk_server_group',
				'linecount', 'punct', 'timestartpos', 'timeendpos')
KEEP_PATTERNS = ('_.*', 'tenx_.*', 'date_.*')

KIND_RANK = {'source': 0, 'host': 1, 'sourcetype': 2, 'default': 3}

# Set by the search rewrite (dashboard hook, | tx, | tenxsearch, compiled alerts) on every event
# before it calls the macro, never by `tx`. The rewrite runs its own `extract | spath` and
# key=value pass afterwards, exactly as it does with no replay, so the macro's `extract` must
# not touch an event it does not replay there. While this field is present, an event without
# tenx_rst has no text and a sourcetype, source and host no props stanza names during the
# macro's `extract`, and gets them back right after.
HIDE = 'tenx_hide_others'
PLACEHOLDER = 'tenx_hidden'

# Events that arrive whole: the sender passed the line through as it was (log10x-format S4.1: a
# line that does not begin with "~" is not encoded), so tenx-inflate leaves its text as it is and
# Splunk has already read that text under the event's sourcetype. Two cases, by that sourcetype:
# AS_READ   it is the sourcetype a raw event of the original sourcetype is searched under:
#           Splunk has applied exactly the original's search-time rules, so the event is left as
#           Splunk read it, and kept out of the replay's `extract`, which would add every field a
#           transform with MV_ADD extracts a second time (Splunk Enterprise 10.4.3, Windows
#           Security XML, 570 whole events of 662: 95 of 183 fields differed from raw, EventID
#           ["4670", "4670"]).
# WHOLE     it is the compact sourcetype (tenx_encoded): Splunk extracted the text with that
#           sourcetype's rules ([default]'s automatic JSON and key=value extraction, cut at
#           limits.conf [kv] maxchars), whose field names come from the data. The event is
#           replayed like an expanded one, and every field it was read with is cleared first,
#           except the kept ones (see whole_clearing_steps()).
AS_READ = 'tenx_gox'
WHOLE = 'tenx_gow'
# The search rewrite runs its own `extract` (and spath and key=value pass) after the macro, on the
# events the macro did not replay. An AS_READ event must be kept from it too, so when the
# rewrite's hide flag is on, the macro leaves this mark on it (AS_READ itself is removed with the
# block flags): tenx_search_builder hides marked events as it hides replayed ones, and removes it.
# Without the hide flag (`tx`) it is never set.
AS_IS = 'tenx_asis'


def extract_steps(as_read=False, indexed=(), attached=None):
	"""
	`extract`, with the events that are not replayed hidden from it when the caller set HIDE.
	In `tx` (no HIDE) this is the plain `extract`, after `fields - _kv`.

	as_read: also hide the events marked AS_READ (whole events Splunk read under the sourcetype
	whose rules they need) when HIDE is not set; with HIDE they are hidden already, as events
	that are not replayed.

	indexed: indexed fields of the compact events, held aside on the replayed events around
	`extract` (held_steps()).

	attached: {sourcetype flag: indexed fields its compact events carry}, held aside on that
	sourcetype's replayed events alone (attached_steps()). No name is in both `indexed` and `attached`.
	"""
	attached = attached or {}
	hold, _ = held_steps(indexed, 'isnotnull(%s)' % RST)
	more, _ = attached_steps(attached)
	restore = []
	if hold or more:
		# Each sourcetype's block stands alone: a foreach inside another with the same placeholders has them
		# replaced by the outer one. One step puts back the fields of both, before the copies are removed.
		hold = ([block(ANY, hold)] if hold else []) + more
		restore = [block(ANY, [held_restore(set(indexed).union(*attached.values())), 'fields - %s*' % HELD])]
	held = ('tenx_hk_raw', '_raw'), ('tenx_hk_st', 'sourcetype'), ('tenx_hk_src', 'source'), ('tenx_hk_host', 'host')
	hide = ['eval ' + ', '.join('%s=if(isnull(%s), %s, null())' % (h, RST, f) for h, f in held),
			'eval _raw=if(isnull(%s), "", _raw), ' % RST + ', '.join(
				'%s=if(isnull(%s), "%s", %s)' % (f, RST, PLACEHOLDER, f) for _, f in held[1:])]
	unhide = ['eval ' + ', '.join('%s=coalesce(%s, %s)' % (f, h, f) for h, f in held), 'fields - tenx_hk_*']
	if not as_read:
		return [block(HIDE, hide)] + hold + ['extract'] + restore + [block(HIDE, unhide)]
	cond = 'isnotnull(%s) AND isnull(%s)' % (AS_READ, HIDE)
	kept = ('tenx_hx_raw', '_raw'), ('tenx_hx_st', 'sourcetype'), ('tenx_hx_src', 'source'), ('tenx_hx_host', 'host')
	hide_read = ['eval ' + ', '.join('%s=if(%s, %s, null())' % (h, cond, f) for h, f in kept),
				 'eval _raw=if(%s, "", _raw), ' % cond + ', '.join(
					 '%s=if(%s, "%s", %s)' % (f, cond, PLACEHOLDER, f) for _, f in kept[1:])]
	unhide_read = ['eval ' + ', '.join('%s=coalesce(%s, %s)' % (f, h, f) for h, f in kept), 'fields - tenx_hx_*']
	return ([block(HIDE, hide), block(AS_READ, hide_read)] + hold + ['extract'] + restore
			+ [block(AS_READ, unhide_read), block(HIDE, unhide)])


# The working fields of held_steps(): the flag of the events it holds fields on, and one copy per field (tenx_ih_<name>).
HELD = 'tenx_ih'
# The events `tx` expands (macros.conf [tenx-extract]): not passed whole, and with a template applied.
TX_EXPANDED = 'isnull(tenx_passed) AND coalesce(tenx_expand_refused, "")==""'
# tx_extract(): the flag of the expanded events Splunk read under their original sourcetype, and the prefix
# of the copies that are put back in place of what `extract` finds.
AS_ORIGINAL = 'tenx_io'
KEPT = 'tenx_ic'
# Splunk's own fields, which typer and tags compute: never kept or held as indexed fields.
SPLUNK_COMPUTED = ('eventtype', 'tag')


def held_steps(names, cond):
	"""
	(steps before an `extract`, steps after it) that hold the fields `names` aside on the events `cond`
	selects and put each back as held_restore() says. Splunk adds an extracted value to an indexed field
	of the same name, so a field both indexed and in the text would otherwise hold its value twice.
	A name eval cannot write is not held.
	"""
	hold = []
	for name in sorted(set(names)):
		try:
			lhs, ref, copy = field_lhs(name), field_ref(name), field_lhs('%s_%s' % (HELD, name))
		except ReplayError:
			continue
		hold += ['%s=if(isnotnull(%s), %s, null())' % (copy, HELD, ref), '%s=if(isnotnull(%s), null(), %s)' % (lhs, HELD, ref)]
	if not hold:
		return [], []
	return (['eval %s=if(%s, 1, null()), %s' % (HELD, cond, ', '.join(hold))],
			[held_restore(names), 'fields - %s*' % HELD])


def held_restore(names):
	"""
	The step that puts back each field of `names` held_steps() or tx_extract() held aside: the values `extract`
	found, or the held ones where it found none. Where it found the held values and no other, but more of them, the
	held ones are put back, so that no value is counted twice. The values are compared line by line, since
	`extract` can join the values two rules find into one value with a line break between them. Each name is
	written out: a foreach over a wildcard whose body reads the matched part of a name makes Splunk extract every
	field of every event the search reads (measured on Splunk Enterprise 10.4.3: 466 MB against 166 MB at fast
	mode). None when no name can be written.
	"""
	lines = 'split(mvjoin(%s, urldecode("%%0A")), urldecode("%%0A"))'
	f, h = '%sf' % HELD, '%sh' % HELD
	parts = []
	for name in sorted(set(names)):
		try:
			lhs, found, held = field_lhs(name), field_ref(name), field_ref('%s_%s' % (HELD, name))
		except ReplayError:
			continue
		parts += ['%s=%s' % (f, lines % found), '%s=%s' % (h, lines % held),
				  '%s=if(isnull(%s) OR (mvcount(%s)<mvcount(%s) AND mvcount(mvdedup(mvappend(%s, %s)))==mvcount(mvdedup(%s)) '
				  'AND mvcount(mvdedup(%s))==mvcount(mvdedup(%s))), %s, %s)' % (lhs, found, h, f, f, h, h, f, h, held, found)]
	return 'eval ' + ', '.join(parts) if parts else None


def attached_steps(by_flag):
	"""
	(steps before an `extract`, steps after it) that hold aside, on the events each flag of `by_flag` marks,
	the indexed fields that sourcetype's compact events carry, and put each back as held_restore() says.
	Held as one list on every replayed event, they cost each event the work of every sourcetype's fields.
	"""
	hold, every = [], set()
	for flag, names in sorted(by_flag.items()):
		every.update(names)
		assigns = []
		for name in sorted(set(names)):
			try:
				lhs, ref, copy = field_lhs(name), field_ref(name), field_lhs('%s_%s' % (HELD, name))
			except ReplayError:
				continue
			# a block runs on every event of a chunk that holds one event of its sourcetype: the others keep
			# the copy an earlier block made
			assigns += ['%s=if(isnotnull(%s), %s, %s)' % (copy, flag, ref, field_ref('%s_%s' % (HELD, name))),
						'%s=if(isnotnull(%s), null(), %s)' % (lhs, flag, ref)]
		if assigns:
			hold.append(block(flag, ['eval ' + ', '.join(assigns)]))
	if not hold:
		return [], []
	return hold, [held_restore(every), 'fields - %s*' % HELD]


def held_names(names):
	"""The names of `names` that held_steps() holds: none of Splunk's default or computed fields or the kept patterns."""
	keep = re.compile('^(%s)$' % '|'.join(KEEP_PATTERNS))
	return sorted(n for n in set(names) if n not in DEFAULT_KEEP and n not in SPLUNK_COMPUTED
				  and not keep.match(n) and safe_text(n))


def _holds(names, copies, null):
	"""
	The steps that run the assignments `copies` and then `null` for each of `names`, written with <<FIELD>>:
	one foreach over the plain names (a third of the text of one eval assignment each), one eval for the rest.
	A name eval cannot write is left out.
	"""
	listed, parts = [], []
	for name in names:
		try:
			field_lhs(name), field_ref(name)
		except ReplayError:
			continue
		if PLAIN_NAME.match(name):
			listed.append(name)
		else:
			parts += [a.replace('<<FIELD>>', name) for a in copies + [null]]
	steps = []
	if listed:
		steps.append('foreach %s [eval %s]' % (' '.join(listed), ', '.join(copies + [null])))
	if parts:
		steps.append('eval ' + ', '.join(parts))
	return steps


def tx_extract(names, computed=()):
	"""
	The definition of tenx-extract (macros.conf): `extract` with the indexed fields `names` held aside on each
	event `tx` expands. A held field takes the values `extract` finds and keeps its own where it finds none
	(held_restore()).
	A field of `computed` on an event Splunk read under its original sourcetype keeps its own value: that
	sourcetype's calculated field, lookup or alias set it from the indexed fields, as on the raw event.
	"""
	held = held_names(names)
	first = sorted(set(held) & set(computed))
	plain = sorted(set(held) - set(first))
	copy = '"%s_<<FIELD>>"=if(%s, \'<<FIELD>>\', null())'
	null = '"<<FIELD>>"=if(isnotnull(%s), null(), \'<<FIELD>>\')' % HELD
	hold = _holds(plain, [copy % (HELD, 'isnotnull(%s)' % HELD)], null)
	hold += _holds(first, [copy % (KEPT, 'isnotnull(%s)' % AS_ORIGINAL),
						   copy % (HELD, 'isnotnull(%s) AND isnull(%s)' % (HELD, AS_ORIGINAL))], null)
	if not hold:
		return 'extract'
	flags = 'eval %s=if(%s, 1, null())' % (HELD, TX_EXPANDED)
	restore = [held_restore(held)]
	drop = 'fields - %s*' % HELD
	if first:
		flags += ', %s=if(isnotnull(%s) AND sourcetype==mvindex(%s,0), 1, null())' % (AS_ORIGINAL, HELD, CARRIER_FIELD)
		back = []
		for n in first:
			try:
				back.append('%s=coalesce(%s, %s)' % (field_lhs(n), field_ref('%s_%s' % (KEPT, n)), field_ref(n)))
			except ReplayError:
				continue
		if back:
			restore.append('eval ' + ', '.join(back))
		drop += ', %s_*, %s' % (KEPT, AS_ORIGINAL)
	return ' | '.join([flags] + hold + ['extract'] + restore + [drop])


TX_HELD = re.compile(r'"%s_([^"<]+)"=if\(|foreach ([A-Za-z0-9_.:@ -]+?) \[eval "(?:%s|%s)_<<FIELD>>"=' % (
	'(?:%s|%s)' % (HELD, KEPT), HELD, KEPT))


def tx_extract_names(definition):
	"""The fields a definition written by tx_extract() holds aside; none for any other text."""
	names = set()
	for one, listed in TX_HELD.findall(definition or ''):
		names.update([one] if one else listed.split())
	return sorted(names)


ALIAS_KEY = re.compile(r'^FIELDALIAS-(.+)$')
EVAL_KEY = re.compile(r'^EVAL-(.+)$')
LOOKUP_KEY = re.compile(r'^LOOKUP[-_]?(.+)$', re.I)
SIMPLE_NAME = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
WILDCARD = re.compile(r'\*|\.\.\.')


class ReplayError(Exception):
	"""A rule that cannot be written as a search step; the caller reports it and skips the rule."""


# A backtick anywhere in a macro definition is read as a macro call, and a control character
# (a newline above all) does not survive being written into a .conf value or stanza name.
UNSAFE_TEXT = re.compile(r'[`\x00-\x1f\x7f]')


def safe_text(text):
	return bool(text) and not UNSAFE_TEXT.search(text)


def usable_sourcetype(name):
	"""
	Whether an original sourcetype (a value of the indexed field tenx_sourcetype, set by the
	sender) may be written into the macro and become a tenx_replay.conf stanza. [default] and
	[tenx:narrowing] are read back as something else, and brackets would end the stanza name.
	"""
	return safe_text(name) and name not in ('default', NARROWING_STANZA, RETIRED_STANZA, NOCARRIER_STANZA, PLAN_STANZA,
											SAMPLED_STANZA) \
		and '[' not in name and ']' not in name


def check_expression(expr):
	"""
	Raise ReplayError unless expr can be pasted as one eval expression: not empty, no backtick
	or control character, parentheses balanced, and no pipe, bracket or comma outside a quoted
	string or a quoted field name. Splunk checks a calculated field on its own; pasted into the
	macro, text that is not one expression would break, or add commands to, every `tx` search.
	"""
	if not expr.strip():
		raise ReplayError('empty expression')
	if UNSAFE_TEXT.search(expr):
		raise ReplayError('expression with a backtick or a control character')
	depth, i, n = 0, 0, len(expr)
	while i < n:
		c = expr[i]
		if c == '"':
			i += 1
			while i < n and expr[i] != '"':
				i += 2 if expr[i] == '\\' else 1
			if i >= n:
				raise ReplayError('unclosed string in expression')
		elif c == "'":
			j = expr.find("'", i + 1)
			if j < 0:
				raise ReplayError('unclosed field name in expression')
			i = j
		elif c == '(':
			depth += 1
		elif c == ')':
			depth -= 1
			if depth < 0:
				raise ReplayError('unbalanced parentheses in expression')
		elif c in '|[],':
			if c != ',' or depth == 0:
				raise ReplayError("'%s' outside a string in expression" % c)
		i += 1
	if depth:
		raise ReplayError('unbalanced parentheses in expression')


def is_search_time_key(key):
	return bool(ALIAS_KEY.match(key) or EVAL_KEY.match(key) or LOOKUP_KEY.match(key))


def spl_string(text):
	"""A double-quoted SPL string literal holding text exactly."""
	return '"' + text.replace('\\', '\\\\').replace('"', '\\"') + '"'


def field_ref(name):
	"""A field read inside eval."""
	if "'" in name:
		raise ReplayError("field name with a single quote: %s" % name)
	if not safe_text(name):
		raise ReplayError("field name with a backtick or a control character: %r" % name)
	return "'" + name + "'"


def field_lhs(name):
	"""A field assigned by eval."""
	if SIMPLE_NAME.match(name):
		return name
	if '"' in name or '\\' in name:
		raise ReplayError("field name with a double quote or a backslash: %s" % name)
	if not safe_text(name):
		raise ReplayError("field name with a backtick or a control character: %r" % name)
	if '{' in name or '}' in name:
		# eval reads braces on the left as a field whose value names the target (measured:
		# eval "E{@x}"=1 assigns E), so such a field cannot be written by eval.
		raise ReplayError("field name with a brace: %s" % name)
	if '=' in name:
		# eval "a="=1 does not parse. walklex lists such names from text terms with "::", as in K=fe80::1
		# of a labelled event.
		raise ReplayError("field name with an equals sign: %s" % name)
	return '"' + name + '"'


PLAIN_NAME = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_.:@-]*$')


def lookup_name(name):
	"""
	A lookup table, column or event field written into a `lookup` command. Only plain names
	(letters, digits and _ . : @ -) are written: the 120 automatic lookups of Splunk_TA_windows,
	Splunk_SA_CIM and a test add-on use nothing else.
	"""
	if not PLAIN_NAME.match(name or ''):
		raise ReplayError("lookup argument that is not a plain name: %r" % name)
	if SIMPLE_NAME.match(name):
		return name
	if '"' in name or '\\' in name or not safe_text(name):
		raise ReplayError("lookup argument with a quote, a backslash, a backtick or a control character: %r" % name)
	return '"' + name + '"'


def tokens(value):
	"""Split a FIELDALIAS or LOOKUP value at spaces and commas; double quotes keep a name whole."""
	out, buf, quoted, i = [], [], False, 0
	while i < len(value):
		c = value[i]
		if quoted:
			if c == '\\' and i + 1 < len(value):
				buf.append(value[i + 1])
				i += 2
				continue
			if c == '"':
				quoted = False
			else:
				buf.append(c)
		elif c == '"':
			quoted = True
		elif c.isspace() or c == ',':
			if buf:
				out.append(''.join(buf))
				buf = []
		else:
			buf.append(c)
		i += 1
	if buf:
		out.append(''.join(buf))
	return out


def parse_aliases(value):
	"""FIELDALIAS value -> [(original, 'AS'|'ASNEW', alias)]."""
	toks, pairs, i = tokens(value), [], 0
	while i < len(toks):
		if i + 3 > len(toks) or toks[i + 1].upper() not in ('AS', 'ASNEW'):
			raise ReplayError("cannot read field alias '%s'" % value)
		pairs.append((toks[i], toks[i + 1].upper(), toks[i + 2]))
		i += 3
	if not pairs:
		raise ReplayError("cannot read field alias '%s'" % value)
	return pairs


def parse_lookup(value):
	"""
	LOOKUP value -> (table, [(lookup field, event field)], mode, [(lookup field, event field)]).
	mode is 'OUTPUT', 'OUTPUTNEW' or None (every column of the table that is not a match field).
	"""
	toks = tokens(value)
	if len(toks) < 2:
		raise ReplayError("cannot read lookup '%s'" % value)
	table, rest = toks[0], toks[1:]
	inputs, outputs, mode, i = [], [], None, 0
	target = inputs
	while i < len(rest):
		t = rest[i]
		if mode is None and t.upper() in ('OUTPUT', 'OUTPUTNEW'):
			mode, target = t.upper(), outputs
			i += 1
			continue
		if i + 2 < len(rest) and rest[i + 1].upper() == 'AS':
			target.append((t, rest[i + 2]))
			i += 3
		else:
			target.append((t, t))
			i += 1
	if not inputs:
		raise ReplayError("lookup '%s' has no match field" % value)
	if mode is not None and not outputs:
		raise ReplayError("lookup '%s' has %s and no field after it" % (value, mode))
	return table, inputs, mode, outputs


def pattern_regex(pattern):
	"""
	A source:: or host:: stanza name as a regular expression matching the whole name, translated
	as props.conf.spec says: '...' is any characters, '*' anything but the path separator, '.' a
	period, '\\\\' a backslash. Other regular expression characters are read as such only in or
	after a path segment holding a wildcard; before it the name is literal.
	"""
	segments = pattern.split('/')
	out, wild = [], False
	for n, seg in enumerate(segments):
		if WILDCARD.search(seg):
			wild = True
		i, part = 0, []
		while i < len(seg):
			if seg.startswith('...', i):
				part.append('.*')
				i += 3
			elif seg[i] == '*':
				part.append('[^/]*')
				i += 1
			elif seg[i] == '.':
				part.append('\\.')
				i += 1
			elif seg[i] == '\\' and i + 1 < len(seg):
				part.append(seg[i:i + 2] if wild else re.escape(seg[i + 1]))
				i += 2
			else:
				part.append(seg[i] if wild else re.escape(seg[i]))
				i += 1
		out.append(''.join(part))
	return '/'.join(out)


# This app's hint on events that carry tenx_sourcetype (props.conf [source::...]): not a rule of the original data.
HINT_RULE = 'EVAL-tenx_hint'

# A group that sets flags for the rest of a pattern: (?i), (?s), (?is).
INLINE_FLAGS = re.compile(r'\(\?([imsx]+)\)')
# The rules that read labelled compact events (tools/gen_label_rules.py): they match no expanded text.
LABEL_RULES = ('REPORT-000tenxl',)


def label_rule(key):
	return key in LABEL_RULES


# The text of a labelled compact event (log10x-format: "~(" and the template id).
LABELLED = '^~\\('
# The text of a marked labelled compact event: "!" after the template id. Splunk keeps the mark only on an event whose
# original sourcetype [tenxi-contract] lists, and writes each of its pairs as an indexed field.
MARKED = '^~\\([A-Za-z0-9]{10}!'


class Stanza(object):
	"""One props stanza, holding only its search-time rules."""

	def __init__(self, name, settings, default_settings=None):
		# A sourcetype stanza with the label rules reads its labelled compact events as typed (label_sourcetypes()).
		self.labelled = any(label_rule(k) for k in settings)
		settings = dict((k, v) for k, v in settings.items() if k != HINT_RULE and not label_rule(k))
		self.name = name
		default_settings = default_settings or {}
		if name == 'default':
			self.kind, self.pattern = 'default', None
		elif name.startswith('source::'):
			self.kind, self.pattern = 'source', name[len('source::'):]
		elif name.startswith('host::'):
			self.kind, self.pattern = 'host', name[len('host::'):]
		else:
			self.kind, self.pattern = 'sourcetype', name
		self.literal = self.kind in ('source', 'host') and not WILDCARD.search(self.pattern)
		priority = str(settings.get('priority', '') or '').strip()
		if priority.lstrip('-').isdigit():
			self.priority = int(priority)
		else:
			self.priority = 100 if self.literal else 0
		# A stanza read over REST carries the [default] stanza's settings as its own; a setting
		# equal to the default one is the default's, which has the lowest precedence.
		self.rules = dict((k, ' '.join(str(v).split('\n')).strip()) for k, v in settings.items()
			if is_search_time_key(k) and (name == 'default' or default_settings.get(k) != v))
		self.settings = settings

	def sort_key(self):
		return (KIND_RANK[self.kind], -self.priority, self.name)

	def regex(self):
		if self.kind in ('source', 'host'):
			return pattern_regex(self.pattern)
		return None

	def matches(self, value):
		"""Whether this source:: or host:: stanza matches value. None when Python cannot tell."""
		if self.literal:
			return value.lower() == self.pattern.lower() if self.kind == 'host' else value == self.pattern
		rx = self.regex()
		flags = 0
		if self.kind == 'host' and '(?-i)' not in rx:
			flags = re.I
		# PCRE applies a flag group such as (?i) from where it stands; Python takes one only at the start, so the rest
		# of the pattern is put in a group with those flags.
		inline = INLINE_FLAGS.search(rx, 1)
		if inline:
			rx = '%s(?%s:%s)' % (rx[:inline.start()], inline.group(1), rx[inline.end():])
		try:
			return re.match('(?:' + rx + r')\Z', value, flags) is not None
		except re.error:
			return None

	def guard(self):
		"""The eval condition for 'this stanza applies to the event being replayed'."""
		if self.kind == 'default':
			return 'isnotnull(%s)' % RST
		if self.kind == 'sourcetype':
			return '%s==%s' % (RST, spl_string(self.pattern))
		return 'isnotnull(%s) AND %s' % (RST, self.where())

	def where(self, sourcetype='sourcetype'):
		"""The eval condition for 'this stanza applies to the event', read from `sourcetype`, source and host."""
		if self.kind == 'default':
			return 'true()'
		if self.kind == 'sourcetype':
			return '%s==%s' % (sourcetype, spl_string(self.pattern))
		field = self.kind
		if self.literal:
			if self.kind == 'host':
				return 'lower(%s)==%s' % (field, spl_string(self.pattern.lower()))
			return '%s==%s' % (field, spl_string(self.pattern))
		rx = self.regex()
		prefix = '(?i)' if self.kind == 'host' and '(?-i)' not in rx else ''
		return 'match(%s, %s)' % (field, spl_string(prefix + '^(?:' + rx + ')$'))


def seen_match(stanza, seen):
	"""
	Whether a source:: or host:: stanza matches a source or host recorded in `seen` ({'sources':
	set or ALL, 'hosts': set or ALL}, see coverage()). ALL matches every stanza of that kind, and
	so does a pattern Python cannot evaluate.
	"""
	values = seen.get('sources' if stanza.kind == 'source' else 'hosts')
	if values is ALL:
		return True
	return any(stanza.matches(v) is not False for v in (values or ()) if v)


def select_stanzas(stanzas, present, all_shared=True, seen=None):
	"""
	The stanzas whose rules the macro holds: [default], the stanzas of the original sourcetypes
	in `present` ((original sourcetype, source, host) tuples), and every source:: and host::
	stanza with a search-time rule. Each source or host rule is guarded by its pattern on every
	event, so writing one that matches nothing costs a little time and changes no result, and
	it is there for events whose source or host the lookback did not see (older events, a new
	host). With all_shared=False (the fallback when the macro would be too large) only the
	source and host stanzas matching a source or host in `present` are kept, or whose pattern
	Python cannot evaluate. With `seen` (a sourcetype's unit, see build_unit()) only those
	matching a source or host recorded for the sourcetype are kept (seen_match()).
	"""
	sourcetypes = set(p[0] for p in present)
	sources = set(p[1] for p in present)
	hosts = set(p[2] for p in present)
	chosen = []
	for stanza in stanzas:
		if not stanza.rules:
			continue
		if stanza.kind == 'default':
			chosen.append(stanza)
		elif stanza.kind == 'sourcetype':
			if stanza.name in sourcetypes:
				chosen.append(stanza)
		elif seen is not None:
			if seen_match(stanza, seen):
				chosen.append(stanza)
		elif all_shared:
			chosen.append(stanza)
		else:
			values = sources if stanza.kind == 'source' else hosts
			if any(stanza.matches(v) is not False for v in values):
				chosen.append(stanza)
	return sorted(chosen, key=Stanza.sort_key)


def _by_key(stanzas, key_regex):
	"""{rule key: [(stanza, value)] in precedence order} for one kind of rule."""
	found = {}
	for stanza in stanzas:
		for key, value in stanza.rules.items():
			if key_regex.match(key):
				found.setdefault(key, []).append((stanza, value))
	return found


class Replay(object):
	"""The generated macro and what it holds, per original sourcetype."""

	def __init__(self):
		self.steps = []
		self.warnings = []
		self.per_sourcetype = {}
		self.dropped = []
		# (generation, rule table) when built with select (see Selection); None otherwise.
		self.selection = None
		# Every calculated field and lookup written, with a search that runs it alone
		# (failing_rules() checks them against the running Splunk): dicts with key, stanza, test.
		self.rules = []

	def spl(self):
		return ' | '.join(self.steps)


def block(flag, body):
	"""
	Steps that run only on a chunk of results where some event carries `flag`, when the flag is set by
	flag_steps(). foreach over a wildcard runs its body once for each matching field and not at all when
	none matches, so a chunk without replayed events skips the whole block. Its own placeholders are
	renamed so that the <<FIELD>> and <<MATCHSTR>> of steps inside the body are left alone.
	"""
	return 'foreach %s* fieldstr="@@TENXF@@" matchstr="@@TENXM@@" [%s]' % (flag, ' | '.join(body))


# A name `fields -` takes as written: letters, digits and _ . : @ / -.
FIELDS_NAME = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_.:@/-]*$')


def chunk_clearing(removed, keep_cond, sets, rest, mixed, whole):
	"""
	Steps that clear fields on the events `keep_cond` does not select. A chunk of results that holds an event
	`keep_cond` selects runs `sets`, which clear the fields event by event. Any other chunk runs `fields - <removed>`
	and then `rest`, and so loses at once the fields each of its events would have lost. `rest` clears the names the
	caller leaves out of `removed`: those `fields` cannot take as written (see FIELDS_NAME) and the fields Splunk
	computes (SPLUNK_COMPUTED), which later steps read. `mixed` and `whole` name the working flags; `mixed` is written
	under a name read from a value (see flag_steps()), so it is a field only of the chunks that hold an event
	`keep_cond` selects. The placeholders @@TENXN@@ and @@TENXO@@ keep these blocks apart from a block around them.
	"""
	if not removed:
		return list(sets)
	opts = 'fieldstr="@@TENXN@@" matchstr="@@TENXO@@"'
	return ['eval tenx_fkc=if(%s, "%s", null())' % (keep_cond, mixed), 'eval {tenx_fkc}=1, %s=1' % whole,
			'fields - tenx_fkc',
			'foreach %s* %s [%s]' % (mixed, opts, ' | '.join(['fields - %s' % whole] + list(sets))),
			'foreach %s* %s [%s]' % (whole, opts, ' | '.join(['fields - %s' % ', '.join(removed)] + list(rest))),
			'fields - %s, %s' % (mixed, whole)]


def flag_steps(*pairs):
	"""
	Steps that set each flag of `pairs` ((flag, eval condition) pairs) to 1 on the events where its
	condition holds. A field eval writes by its own name stays a field of every later chunk of results
	once one event has had a value for it, so a block keyed on it would run on all of them. Each flag is
	written under a name read from a value instead ({name}=1), which makes it a field only of the chunks
	where some event carries it.
	"""
	keys = ['tenx_fk%d' % n for n in range(len(pairs))]
	return ['eval ' + ', '.join('%s=if(%s, "%s", null())' % (k, cond, flag) for k, (flag, cond) in zip(keys, pairs)),
			'eval ' + ', '.join('{%s}=1' % k for k in keys), 'fields - ' + ', '.join(keys)]


# The shipped definition of `tenx-replay`, and the macro written when no compact event carries an
# original sourcetype: re-run the event's own extractions on the expanded text (`tx` drops the
# _kv mark before calling it), and do nothing for the search rewrite, which then extracts
# exactly as it does with no replay.
UNCHANGED = tuple(extract_steps())


ANY = 'tenx_go0z'


def _union_guard(shared):
	"""
	The condition that some source:: or host:: stanza of `shared` applies to the replayed event: the patterns
	of each field joined into one, each as its Stanza.guard() tests it (a literal host without case).
	"""
	tests = []
	for kind in ('source', 'host'):
		alts = []
		for s in (x for x in shared if x.kind == kind):
			rx = re.escape(s.pattern) if s.literal else s.regex()
			nocase = kind == 'host' and (s.literal or '(?-i)' not in rx)
			alts.append(('(?i:^(?:%s)$)' if nocase else '(?:^(?:%s)$)') % rx)
		if alts:
			tests.append('match(%s, %s)' % (kind, spl_string('|'.join(alts))))
	return 'isnotnull(%s) AND (%s)' % (RST, ' OR '.join(tests))


def _cond(stanza, ids, flags):
	"""
	The eval condition for 'this stanza applies to the event being replayed'. Never null: a
	sourcetype flag is 1 or absent, so it is tested with isnotnull(), and a source or host guard
	is computed as 1 or 0.
	"""
	if stanza.kind == 'default':
		return 'isnotnull(%s)' % RST
	if stanza.kind == 'sourcetype':
		return 'isnotnull(%s)' % flags[stanza.name]
	return 'tenx_rg%d==1' % ids[stanza.name]


def _home(stanza, flags):
	"""The block a step of this stanza's rules runs in: its sourcetype's, or the one of every replayed event."""
	return flags[stanza.name] if stanza.kind == 'sourcetype' else ANY


def _winner(cands, i, cond):
	"""
	Candidate i of a rule (cands in precedence order) applies and no candidate before it does.
	Two sourcetype stanzas never apply to the same event, so they are not tested against each
	other.
	"""
	me = cands[i][0]
	earlier = [cond(c[0]) for c in cands[:i] if not (me.kind == 'sourcetype' and c[0].kind == 'sourcetype')]
	return cond(me) if not earlier else '%s AND NOT (%s)' % (cond(me), ' OR '.join(earlier))


def _placed(items):
	"""
	(home, step) pairs in run order, as blocks. Consecutive steps with the same home share a
	block. Steps of different sourcetypes between two steps of every replayed event touch
	different events, so they are grouped per sourcetype there; nothing moves across a step
	of every replayed event.
	"""
	out, any_steps, pending = [], [], []

	def flush_pending():
		order = []
		for home, _ in pending:
			if home not in order:
				order.append(home)
		for home in order:
			out.append(block(home, [st for h, st in pending if h == home]))
		del pending[:]

	def flush_any():
		if any_steps:
			out.append(block(ANY, list(any_steps)))
			del any_steps[:]

	for home, step in items:
		if home == ANY:
			flush_pending()
			any_steps.append(step)
		else:
			flush_any()
			pending.append((home, step))
	flush_any()
	flush_pending()
	return out


class Selection(object):
	"""
	The rules of the `tenx-replay` macro that a `tx` search can leave out (tenx_replay_plan.py): each
	alias, calculated field and lookup class, and the source:: and host:: stanza tests, runs inside a
	guard that passes when tenx_ndall exists or when the plan on the event names its id. `rules` is the
	table tenxprefilter reads: [id, fields written, fields read ('*': not known), needs the stanza tests,
	parts]. Each part is one stanza's share of the rule: [the original sourcetypes it applies to ('*' for
	[default]), fields written, fields read]. A source:: or host:: stanza applies to the sourcetypes with a
	source or host in `recorded` that it matches ({original sourcetype: {'sources', 'hosts'}}, see
	coverage()), or to every sourcetype without `recorded`. An event whose source or host is not recorded
	yet gets that stanza's rules from the whole replay only, until the next rebuild records it.
	The guards carry GEN until build() replaces it with the macro's generation.
	"""

	def __init__(self, owners=None, recorded=None):
		self.rules = []
		self.owners = owners or {}
		self.recorded = recorded

	def add(self, writes, reads, shared, parts=()):
		rid = len(self.rules) + 1
		self.rules.append([rid, sorted(set(writes)), sorted(set(reads)), bool(shared),
						   [[self.owner(s), sorted(set(w)), sorted(set(r))] for s, w, r in parts]])
		return rid

	def owner(self, stanza):
		if stanza.kind in ('source', 'host') and self.recorded is not None:
			return sorted(st for st, seen in self.recorded.items() if seen_match(stanza, seen))
		if stanza.kind != 'sourcetype':
			return plan.ANY_SOURCETYPE
		return sorted(self.owners.get(stanza.name) or [stanza.name])

	@staticmethod
	def guard(rid, body):
		return 'foreach %s* %s%s*_%d_* fieldstr="@@TENXN@@" matchstr="@@TENXO@@" [%s]' % (
			plan.ALL, plan.PREFIX, GEN, rid, ' | '.join(body))


# Stands for the macro's generation in the guards until build() knows it (see generation()).
GEN = '@@TENXGEN@@'


def every_rule(body):
	"""Steps that run with the whole replay (tenx_ndall exists) or when the plan opens them: event types and tags."""
	return 'foreach %s* %s%s* fieldstr="@@TENXN@@" matchstr="@@TENXO@@" [%s]' % (plan.ALL, plan.TAGS, GEN, ' | '.join(body))


def _expression_reads(expr):
	try:
		return plan.expression_fields(expr)
	except plan.Unknown:
		return set(['*'])


def _rules(chosen, flags, lookup_fields, warnings, stats, rejected=None, bad_lookups=None, rules=None, sel=None):
	"""
	The aliases, calculated fields and lookups of every chosen stanza, each written once.
	Rules of a sourcetype stanza run in that sourcetype's block; rules of [default] and of
	source:: and host:: stanzas run in the block of every replayed event, guarded by their
	stanza applying. Splunk's order holds across blocks: every alias reads before any alias
	writes, every calculated field reads before any writes, and lookups run in ASCII order of
	their class names. `stats` collects per stanza what was written.

	Field aliases are written one assignment each (alias = original where the stanza applies) when
	that cannot differ from all reading first: no alias reads a field an alias writes, and no field is
	written by aliases of two classes. Otherwise every alias first copies its original and then all
	write.

	rejected      {(rule key, stanza name): reason} of rules the running Splunk refused (see
	              failing_rules()); they are left out like a rule that fails the offline checks.
	bad_lookups   {lookup definition: reason} of lookups not every user can run (see
	              lookup_problems()); their rules are left out.
	rules         a list that receives each written calculated field and lookup with its test.
	sel           a Selection: each rule class runs in its own guard and is entered in its table.
	"""
	rejected, bad_lookups = rejected or {}, bad_lookups or {}
	rules = rules if rules is not None else []
	ids = dict((s.name, n) for n, s in enumerate(x for x in chosen if x.kind in ('source', 'host')))

	def cond(stanza):
		return _cond(stanza, ids, flags)

	def stat(stanza):
		return stats.setdefault(stanza.name, {'aliases': 0, 'calculated': 0, 'lookups': 0,
											  'computed': set(), 'aliased': set()})

	def tested(text):
		# a condition that reads a source:: or host:: stanza test
		return 'tenx_rg' in text

	items = []
	shared = [s for s in chosen if s.kind in ('source', 'host')]
	if shared:
		# One pattern per field tests every source:: and host:: stanza at once; only a chunk where some event
		# matches one runs the per-stanza tests. Elsewhere tenx_rg<n> stays null, which _cond() reads as 0.
		tests = ['eval tenx_srcm=if(%s, 1, null())' % _union_guard(shared),
				 'foreach tenx_srcm* fieldstr="@@TENXG@@" matchstr="@@TENXH@@" [eval %s]' % ', '.join(
					 'tenx_rg%d=if(%s,1,0)' % (ids[s.name], s.guard()) for s in shared),
				 'fields - tenx_srcm']
		if sel is not None:
			items.append((ANY, sel.guard(plan.SHARED, tests)))
		else:
			items.extend((ANY, t) for t in tests)
	homes = [ANY] + [flags[st] for st in sorted(flags)]

	# Field aliases: every alias reads the values from before any alias ran.
	aliases = _by_key(chosen, ALIAS_KEY)
	parsed = []
	for key in sorted(aliases):
		cands = aliases[key]
		for i, (stanza, value) in enumerate(cands):
			try:
				pairs = parse_aliases(value)
				for orig, mode, alias in pairs:
					field_ref(orig), field_lhs(alias), field_ref(alias)
			except ReplayError as e:
				warnings.append('%s in [%s]: %s' % (key, stanza.name, e))
				continue
			parsed.append((key, i, stanza, pairs))
	written_by = {}
	for key, _, _, pairs in parsed:
		for _, _, alias in pairs:
			written_by.setdefault(alias.lower(), set()).add(key)
	origins = set(orig.lower() for _, _, _, pairs in parsed for orig, _, _ in pairs)
	single = all(len(keys) == 1 for keys in written_by.values()) and not (origins & set(written_by))
	alias_id = {}
	if sel is not None:
		for key in sorted(aliases):
			got = [(i, st, pairs) for k, i, st, pairs in parsed if k == key]
			if got:
				winners = ' '.join(_winner(aliases[key], i, cond) for i, _, _ in got)
				parts = [(st, [a for _, _, a in pairs], [o for o, _, _ in pairs] + [a for _, m, a in pairs if m == 'ASNEW'])
						 for _, st, pairs in got]
				alias_id[key] = sel.add([a for _, w, _ in parts for a in w], [r for _, _, rs in parts for r in rs],
										tested(winners), parts)
	if single:
		# Each alias written once, from a field no alias writes: one assignment where its stanza wins.
		by_home = dict((h, []) for h in homes)
		for key, i, stanza, pairs in parsed:
			w = _winner(aliases[key], i, cond)
			for orig, mode, alias in pairs:
				value = field_ref(orig) if mode == 'AS' else 'coalesce(%s, %s)' % (field_ref(alias), field_ref(orig))
				assign = '%s=if(%s, %s, %s)' % (field_lhs(alias), w, value, field_ref(alias))
				by_home[_home(stanza, flags)].append(assign if sel is None else sel.guard(alias_id[key], ['eval ' + assign]))
			stat(stanza)['aliases'] += 1
			stat(stanza)['aliased'].update(p[2] for p in pairs)
		if sel is None:
			items.extend((h, 'eval ' + ', '.join(by_home[h])) for h in homes if by_home[h])
		else:
			items.extend((h, step) for h in homes for step in by_home[h])
	else:
		reads, writes, n = dict((h, []) for h in homes), [], 0
		for key, i, stanza, pairs in parsed:
			home = _home(stanza, flags)
			read = ['tenx_rw%d=if(%s,1,0)' % (n, _winner(aliases[key], i, cond))]
			write = []
			for k, (orig, mode, alias) in enumerate(pairs):
				read.append('tenx_ra%d_%d=%s' % (n, k, field_ref(orig)))
				value_expr = 'tenx_ra%d_%d' % (n, k) if mode == 'AS' else 'coalesce(%s, tenx_ra%d_%d)' % (field_ref(alias), n, k)
				write.append('%s=if(tenx_rw%d==1, %s, %s)' % (field_lhs(alias), n, value_expr, field_ref(alias)))
			if sel is None:
				reads[home].extend(read)
				writes.extend(write)
			else:
				reads[home].append(sel.guard(alias_id[key], ['eval ' + ', '.join(read)]))
				writes.append(sel.guard(alias_id[key], ['eval ' + ', '.join(write)]))
			stat(stanza)['aliases'] += 1
			stat(stanza)['aliased'].update(p[2] for p in pairs)
			n += 1
		if writes:
			if sel is None:
				items.extend((h, 'eval ' + ', '.join(reads[h])) for h in homes if reads[h])
				items.append((ANY, 'eval ' + ', '.join(writes)))
			else:
				items.extend((h, r) for h in homes for r in reads[h])
				items.extend((ANY, w) for w in writes)
			items.append((ANY, 'fields - tenx_rw*, tenx_ra*'))

	# Calculated fields: all computed from the values before any of them ran, then written,
	# each by the first stanza in precedence order that applies.
	evals = _by_key(chosen, EVAL_KEY)
	reads, writes, n = dict((h, []) for h in homes), [], 0
	for key in sorted(evals):
		name = EVAL_KEY.match(key).group(1)
		cands = evals[key]
		try:
			field_lhs(name), field_ref(name)
		except ReplayError as e:
			warnings.append('%s: %s' % (key, e))
			continue
		# A candidate whose expression cannot be pasted is written as "leave the field as it
		# is": it still hides the lower-precedence candidates, as an empty EVAL- in a local
		# props.conf hides the shipped one.
		cases, written, mine, read_fields, parts = [], 0, [], set(), []
		for stanza, expr in cands:
			try:
				check_expression(expr)
				if (key, stanza.name) in rejected:
					raise ReplayError('refused by Splunk: %s' % rejected[(key, stanza.name)])
			except ReplayError as e:
				warnings.append('%s in [%s]: %s' % (key, stanza.name, e))
				cases.append('%s, %s' % (cond(stanza), field_ref(name)))
				continue
			mine.append((_home(stanza, flags), 'tenx_rc%d=if(%s, (%s), null())' % (n, cond(stanza), expr)))
			read_fields |= _expression_reads(expr)
			parts.append((stanza, [name], _expression_reads(expr)))
			rules.append({'key': key, 'stanza': stanza.name, 'test': 'eval tenx_dry_run=(%s)' % expr})
			cases.append('%s, tenx_rc%d' % (cond(stanza), n))
			stat(stanza)['calculated'] += 1
			stat(stanza)['computed'].add(name)
			written += 1
			n += 1
		if written:
			write = '%s=case(%s, true(), %s)' % (field_lhs(name), ', '.join(cases), field_ref(name))
			if sel is None:
				for home, read in mine:
					reads[home].append(read)
				writes.append(write)
			else:
				rid = sel.add([name], read_fields, tested(write), parts)
				for home in homes:
					here = [r for h, r in mine if h == home]
					if here:
						reads[home].append(sel.guard(rid, ['eval ' + ', '.join(here)]))
				writes.append(sel.guard(rid, ['eval ' + write]))
	if writes:
		if sel is None:
			items.extend((h, 'eval ' + ', '.join(reads[h])) for h in homes if reads[h])
			items.append((ANY, 'eval ' + ', '.join(writes)))
		else:
			items.extend((h, r) for h in homes for r in reads[h])
			items.extend((ANY, w) for w in writes)
		items.append((ANY, 'fields - tenx_rc*'))

	# Lookups, in ASCII order of their keys; each runs the real lookup command, with input values
	# only on the events the rule applies to.
	lookups = _by_key(chosen, LOOKUP_KEY)
	n, used = 0, False
	for key in sorted(lookups):
		cands = lookups[key]
		steps_of_key, writes_of_key, reads_of_key, tests_of_key, parts = [], set(), set(), False, []
		for i, (stanza, value) in enumerate(cands):
			try:
				table, inputs, mode, outputs = parse_lookup(value)
				if lookup_fields is not None and table not in lookup_fields:
					raise ReplayError("lookup definition '%s' is not visible to this app" % table)
				if table in bad_lookups:
					raise ReplayError("lookup definition '%s': %s" % (table, bad_lookups[table]))
				if (key, stanza.name) in rejected:
					raise ReplayError('refused by Splunk: %s' % rejected[(key, stanza.name)])
				lookup_name(table)
				for _, evt in inputs:
					field_ref(evt)
				args = ' '.join('%s AS tenx_ri%d_%d' % (lookup_name(col), n, k) for k, (col, _) in enumerate(inputs))
				out = ''
				if mode:
					out = ' %s %s' % (mode, ', '.join(
						lookup_name(col) if col == evt else '%s AS %s' % (lookup_name(col), lookup_name(evt))
						for col, evt in outputs))
				if mode:
					produced = [evt for _, evt in outputs]
				elif (lookup_fields or {}).get(table) is None:
					raise ReplayError("lookup '%s' has no OUTPUT and its columns are unknown" % table)
				else:
					produced = [c for c in lookup_fields[table] if c not in set(col for col, _ in inputs)]
				for f in produced:
					field_lhs(f), field_ref(f)
			except ReplayError as e:
				warnings.append('%s in [%s]: %s' % (key, stanza.name, e))
				continue
			home, w = _home(stanza, flags), _winner(cands, i, cond)
			inputs_set = ['tenx_ri%d_%d=if(%s, %s, null())' % (n, k, w, field_ref(evt)) for k, (_, evt) in enumerate(inputs)]
			mine = []
			if mode == 'OUTPUTNEW':
				mine.append('eval ' + ', '.join(inputs_set))
				mine.append('lookup %s %s%s' % (lookup_name(table), args, out))
			else:
				# The lookup command removes its OUTPUT fields on an event whose input is null
				# (measured on Splunk 10.4.3, CSV and KV store lookups; OUTPUTNEW does not), and a
				# null input is how the replay keeps a lookup off the events it does not apply to.
				# Raw Splunk leaves such an event alone, so its output fields are kept aside and
				# put back.
				off = ' OR '.join('isnull(tenx_ri%d_%d)' % (n, k) for k in range(len(inputs)))
				keep = ['tenx_rl%d=if(%s, 1, 0)' % (n, off)] + [
					'tenx_ro%d_%d=if(tenx_rl%d==1, %s, null())' % (n, j, n, field_ref(f)) for j, f in enumerate(produced)]
				mine.append('eval ' + ', '.join(inputs_set + keep))
				mine.append('lookup %s %s%s' % (lookup_name(table), args, out))
				if produced:
					mine.append('eval ' + ', '.join('%s=if(tenx_rl%d==1, tenx_ro%d_%d, %s)' % (
						field_lhs(f), n, n, j, field_ref(f)) for j, f in enumerate(produced)))
			steps_of_key.append((home, mine))
			writes_of_key.update(produced)
			reads_of_key.update(evt for _, evt in inputs)
			if mode == 'OUTPUTNEW':
				reads_of_key.update(produced)
			parts.append((stanza, produced, [evt for _, evt in inputs] + (list(produced) if mode == 'OUTPUTNEW' else [])))
			tests_of_key = tests_of_key or tested(w)
			rules.append({'key': key, 'stanza': stanza.name, 'test': 'eval %s | lookup %s %s%s' % (
				', '.join('tenx_ri%d_%d="tenx_dry_run"' % (n, k) for k in range(len(inputs))), lookup_name(table), args, out)})
			stat(stanza)['lookups'] += 1
			stat(stanza)['computed'].update(produced)
			n += 1
			used = True
		if steps_of_key:
			if sel is None:
				items.extend((home, step) for home, mine in steps_of_key for step in mine)
			else:
				rid = sel.add(writes_of_key, reads_of_key, tests_of_key, parts)
				items.extend((home, sel.guard(rid, mine)) for home, mine in steps_of_key)
	if used:
		items.append((ANY, 'fields - tenx_ri*, tenx_ro*, tenx_rl*'))
	if shared:
		items.append((ANY, 'fields - tenx_rg*'))
	return _placed(items)




def read_time_names(stanzas, transforms=None, lookup_fields=None):
	"""
	(the fields Splunk can set on a compact event when it reads it, True when some of them cannot
	be listed). The rules that apply then are those of [default], of the compact sourcetype
	(tenx_encoded, or any stanza carrying the app's REPORT-tenx) and of every source:: and host::
	stanza: their extractions (named groups, a transform's FORMAT and FIELDS), aliases,
	calculated fields and lookup outputs, plus eventtype and tag. A name taken from the data
	($1::$2, _KEY_n, DELIMS without FIELDS, a lookup whose columns are unknown) cannot be listed.
	"""
	transforms = transforms or {}
	names, dynamic = set(['eventtype', 'tag']), False
	for stanza in stanzas:
		compact = stanza.kind == 'sourcetype' and (stanza.name == 'tenx_encoded' or
			str(stanza.settings.get('REPORT-tenx', '')).strip() == 'tenx-hash-vars-extraction')
		if stanza.kind == 'sourcetype' and not compact:
			continue
		for key, value in stanza.settings.items():
			value = str(value or '')
			if key.startswith('EXTRACT-'):
				m = EXTRACT_IN.match(value)
				groups = NAMED_GROUP.findall(m.group(1) if m else value)
				names.update(g for g in groups if not g.startswith(('_KEY_', '_VAL_')))
				dynamic = dynamic or any(g.startswith(('_KEY_', '_VAL_')) for g in groups)
			elif key.startswith('REPORT-'):
				for t in [n.strip() for n in value.split(',') if n.strip()]:
					transform = transforms.get(t) or {}
					out = transform_outputs(transform)
					if '*' in out or any(n.startswith(('_KEY_', '_VAL_')) for n in out) or (
							transform.get('DELIMS') and not transform.get('FIELDS')) or not transform:
						dynamic = True
					names.update(n for n in out if n != '*' and not n.startswith(('_KEY_', '_VAL_')))
		written, unknown = rule_outputs(stanza, lookup_fields)
		names.update(written)
		dynamic = dynamic or unknown
	return names, dynamic


def rule_outputs(stanza, lookup_fields=None):
	"""(the fields the aliases, calculated fields and lookups of `stanza` write, True when a lookup's columns are unknown)."""
	names, dynamic = set(), False
	for key, value in stanza.rules.items():
		if ALIAS_KEY.match(key):
			try:
				names.update(p[2] for p in parse_aliases(value))
			except ReplayError:
				pass
		elif EVAL_KEY.match(key):
			names.add(EVAL_KEY.match(key).group(1))
		elif LOOKUP_KEY.match(key):
			try:
				table, inputs, mode, outputs = parse_lookup(value)
			except ReplayError:
				continue
			if mode:
				names.update(evt for _, evt in outputs)
			elif (lookup_fields or {}).get(table) is None:
				dynamic = True
			else:
				names.update(c for c in lookup_fields[table] if c not in set(col for col, _ in inputs))
	return names, dynamic


def read_rule_steps(stanzas, read_as, lookup_fields=None):
	"""
	The steps that remove, from a replayed event Splunk read under one of the sourcetypes `read_as`, what that
	sourcetype's aliases, calculated fields and lookups set then, attached fields included. The replay runs those
	rules again in Splunk's order, and on the raw event an alias or a calculated field never reads a lookup's output.
	"""
	keep = re.compile('^(%s)$' % '|'.join(KEEP_PATTERNS))
	steps = []
	for st in sorted(set(read_as)):
		stanza = next((s for s in stanzas if s.kind == 'sourcetype' and s.name == st), None)
		if stanza is None:
			continue
		cond = 'isnotnull(%s) AND sourcetype==%s' % (RST, spl_string(st))
		names = sorted(n for n in rule_outputs(stanza, lookup_fields)[0]
					   if n not in DEFAULT_KEEP and n not in SPLUNK_COMPUTED and not keep.match(n))
		steps += _holds(names, [], '"<<FIELD>>"=if(%s, null(), \'<<FIELD>>\')' % cond)
	return steps


def rule_field_names(stanzas, sourcetypes, transforms=None, lookup_fields=None):
	"""
	Every field name the search-time rules of `sourcetypes` (and of every [default], source:: and host::
	stanza) name: what their extractions, aliases, calculated fields and lookups write, and what the
	aliases, calculated fields and lookups read. Read widely, so it holds some names that are no field.
	"""
	transforms = transforms or {}
	_, effective, _ = effective_sourcetypes(stanzas, transforms, sorted(set(sourcetypes)))
	wanted = set(sourcetypes) | set(e for es in effective.values() for e in es)
	names = set()
	for stanza in stanzas:
		if stanza.kind == 'sourcetype' and stanza.name not in wanted:
			continue
		for key, value in stanza.settings.items():
			value = str(value or '')
			if key.startswith('EXTRACT-'):
				m = EXTRACT_IN.match(value)
				names.update(NAMED_GROUP.findall(m.group(1) if m else value))
			elif key.startswith('REPORT-'):
				for t in [n.strip() for n in value.split(',') if n.strip()]:
					names.update(transform_outputs(transforms.get(t) or {}))
		for key, value in stanza.rules.items():
			try:
				if ALIAS_KEY.match(key):
					names.update(n for orig, _, alias in parse_aliases(value) for n in (orig, alias))
				elif EVAL_KEY.match(key):
					names.add(EVAL_KEY.match(key).group(1))
					names.update(_expression_reads(value))
				elif LOOKUP_KEY.match(key):
					table, inputs, mode, outputs = parse_lookup(value)
					names.update(evt for _, evt in inputs + outputs)
					if not mode:
						names.update((lookup_fields or {}).get(table) or ())
			except ReplayError:
				continue
	return set(n for n in names if n != '*' and not n.startswith(('_KEY_', '_VAL_')))


def clearing_steps(names, keep_rx, warnings, compact=False, cleared_on=None):
	"""
	The steps that remove from a replayed event the fields Splunk set when it read the compact
	text, leaving every other event as it is. Each name is written out (no `foreach *`, which
	would evaluate every field name the event carries, indexed fields named by the sender
	included, and a quote or a brace in one breaks the search or writes another field); a name
	that cannot be written into eval is not cleared, and said so.

	compact (units): the plain names (letters, digits and _ . : @ -, see PLAIN_NAME) are listed
	once in one `foreach <name> <name> ... [eval "<<FIELD>>"=...]` instead of one eval assignment
	each, a third of the characters. foreach takes each listed name as a pattern without a
	wildcard, so it evaluates only those fields; the other names keep the eval form.

	cleared_on: {name: [original sourcetypes]} for a name that the compact events of some original
	sourcetypes carry as an indexed field and those of others do not. It is cleared only on the
	replayed events of the listed sourcetypes (their first tenx_sourcetype value), and kept on
	every other event.
	"""
	keep = re.compile(keep_rx)
	cleared_on = cleared_on or {}
	parts, listed, only_parts, removed, rest = [], [], [], [], []
	for name in sorted(names):
		if keep.match(name):
			continue
		try:
			lhs, ref = field_lhs(name), field_ref(name)
		except ReplayError as e:
			warnings.append('a field set when compact events are read is not cleared on replayed events: %s' % e)
			continue
		only = cleared_on.get(name)
		if only:
			only_parts.append('%s=if(isnotnull(%s) AND (%s), null(), %s)' % (lhs, RST, ' OR '.join(
				'mvindex(%s,0)==%s' % (CARRIER_FIELD, spl_string(st)) for st in sorted(only)), ref))
			continue
		part = '%s=if(isnotnull(%s), null(), %s)' % (lhs, RST, ref)
		if FIELDS_NAME.match(name) and name not in SPLUNK_COMPUTED:
			removed.append(name)
		else:
			rest.append(part)
		if compact and PLAIN_NAME.match(name):
			listed.append(name)
		else:
			parts.append(part)
	steps = ['eval ' + ', '.join(parts)] if parts else []
	if listed:
		steps.append('foreach %s [eval "<<FIELD>>"=if(isnotnull(%s), null(), \'<<FIELD>>\')]' % (' '.join(listed), RST))
	# A chunk whose events are all replayed loses these fields with one `fields` command (chunk_clearing()).
	steps = chunk_clearing(removed, 'isnull(%s)' % RST, steps, ['eval ' + ', '.join(rest)] if rest else [],
						   'tenx_cn', 'tenx_cp')
	if only_parts:
		steps.append('eval ' + ', '.join(only_parts))
	steps.append('foreach tag::* [eval "<<FIELD>>"=if(isnotnull(%s), null(), \'<<FIELD>>\')]' % RST)
	return steps


def whole_clearing_steps(keep_rx, cleared_on, originals):
	"""
	The step that clears, on the events marked WHOLE only, every field Splunk set when it read
	their text under the compact sourcetype, whatever its name: the read fields of such an event
	take their names from the data (JSON paths such as findings{}.name), so they cannot be listed,
	and eval cannot write a name holding a brace (see field_lhs()). For each field name of the chunk
	the field is renamed to a working name, cleared there on WHOLE events, and renamed back (rename
	takes a name as written, braces included), so every other event keeps it unchanged. The kept
	fields are those of clearing_steps(): `keep_rx`, and a name of `cleared_on` on the events of
	the original sourcetypes whose compact events carry it as an indexed field (every sourcetype not
	listed for it, and one the macro does not cover).

	Measured on Splunk Enterprise 10.4.3: a field named with a double quote cannot be put into the
	body (foreach reports "Failed to parse templatized search for field" and the search goes on
	with that field as it was).
	"""
	kept = ['match("<<FIELD>>", %s)' % spl_string(keep_rx)]
	extra = {}
	for name, only in sorted(cleared_on.items()):
		for st in originals:
			if st not in only:
				extra.setdefault(st, []).append(name)
	orig = 'mvindex(%s,0)' % CARRIER_FIELD
	for st, names in sorted(extra.items()):
		kept.append('(%s==%s AND match("<<FIELD>>", %s))' % (orig, spl_string(st), spl_string(
			'^(%s)$' % '|'.join(re.escape(n) for n in names))))
	if cleared_on:
		kept.append('(NOT (%s) AND match("<<FIELD>>", %s))' % (' OR '.join('%s==%s' % (orig, spl_string(st))
			for st in originals), spl_string('^(%s)$' % '|'.join(re.escape(n) for n in sorted(cleared_on)))))
	return [block(WHOLE, ['foreach * [rename "<<FIELD>>" AS tenx_wf | eval tenx_wf=if(isnotnull(%s) AND NOT (%s), '
						  'null(), tenx_wf) | rename tenx_wf AS "<<FIELD>>"]' % (WHOLE, ' OR '.join(kept))])]


def read_as_typed(counts, label_sts):
	"""
	(the original sourcetypes whose compact events are all read as typed, whether events sent whole under another
	sourcetype occur) from `counts`: {(original sourcetype, sourcetype indexed under): {'all': n, 'tilde': n,
	'labelled': n}}, the events, those with a term that begins with "~" and those with the term "~" alone. The
	tilde is not a breaker, so a compact event in the plain form has the term "~<id>" and a labelled one "~"
	("(" is a breaker); an event sent whole has neither. A sourcetype is read as typed when every event of it is
	indexed under it and none is in the plain form, and its labelled events are read under a sourcetype that has
	the label rules (`label_sts`).
	"""
	typed, whole = {}, False
	for (st, under), c in counts.items():
		total, tilde, lab = int(c.get('all') or 0), int(c.get('tilde') or 0), int(c.get('labelled') or 0)
		if under != st and total > tilde:
			whole = True
		ok = total > 0 and under == st and tilde == lab and (lab == 0 or under in label_sts)
		typed[st] = typed.get(st, True) and ok
	return sorted(st for st, ok in typed.items() if ok), whole


def label_clear_needed(counts, label_sts):
	"""
	Whether a labelled compact event in `counts` (see read_as_typed()) is read under a sourcetype other than its
	original one, or under one without the label rules: tenx-label-read does not mark it unless it is marked (MARKED),
	which the counts do not tell, so tenx-label-clear has to clear the fields the label rules gave it.
	"""
	return any(int(c.get('labelled') or 0) > 0 and (under != st or under not in label_sts) for (st, under), c in counts.items())


def label_sourcetypes(stanzas):
	"""
	The sourcetypes whose labelled compact events are read as typed: those whose stanza has the label rules, which
	give these events the fields of the original text when Splunk reads them (tools/gen_label_rules.py).
	"""
	return sorted(s.name for s in stanzas if s.kind == 'sourcetype' and s.labelled)


def reads_json(stanza):
	"""Whether Splunk reads the events of this stanza as JSON at search time (KV_MODE = json)."""
	return str(stanza.settings.get('KV_MODE', '') or '').strip().lower() == 'json'


def rst_step(which=''):
	"""
	The step that sets RST to the original sourcetype on expanded events and on events that arrived whole (text
	that does not begin with "~"). A compact event whose template could not be applied keeps its compact text
	and is not replayed. `which` narrows it further (a unit).
	"""
	return ('eval %s=if(isnotnull(%s) AND coalesce(tenx_expand_refused,"")=="" AND '
			'(isnull(%s) OR _raw!=%s OR substr(%s,1,1)!="~")%s, mvindex(%s,0), null())' % (
				RST, CARRIER_FIELD, COMPACT_RAW, COMPACT_RAW, COMPACT_RAW, which, CARRIER_FIELD))


# The macro `tx` and the search rewrite run right after the expansion, ahead of tenx-label-clear and the field replay:
# it marks LABEL_READ on each labelled compact event read under its original sourcetype when that sourcetype has
# the label rules or the event is marked (MARKED), whose pairs are indexed fields. tools/gen_label_rules.py writes it
# for the shipped stanzas, and tenxreplay rewrites it for the stanzas this Splunk has (label_read_definition()), so a
# sourcetype given the label rules in local/props.conf counts. tenxreplay also has it mark the marked compact index
# events of the sourcetypes compact_index_read_as_typed() names.
LABEL_READ_MACRO = 'tenx-label-read'
LABEL_READ = 'tenx_lr'
# `tx` runs tenx-label-clear after tenx-label-read. tools/gen_label_rules.py writes the clearing as
# tenx-label-clear-all and ships tenx-label-clear as a call of it. The clearing names every field the label rules
# give, so a search that runs it reads all of them from every labelled event, at any search mode. tenxreplay
# rewrites tenx-label-clear to set nothing when every labelled compact event is marked (label_clear_needed()).
LABEL_CLEAR_MACRO = 'tenx-label-clear'
LABEL_CLEAR_ALL = 'tenx-label-clear-all'


def label_clear_definition(needed):
	"""The definition of LABEL_CLEAR_MACRO: the clearing when it is `needed`, else a step that sets nothing."""
	return '`%s`' % LABEL_CLEAR_ALL if needed else 'eval tenx_lc=null()'


def label_read_definition(label_sts, compact_index_sts=()):
	"""
	The definition of LABEL_READ_MACRO for the sourcetypes `label_sts`. A marked event of the compact index sourcetype
	whose original sourcetype is one of `compact_index_sts` (compact_index_read_as_typed()) is marked too, and takes
	its original sourcetype in the same step, as an event read under it has.
	"""
	marked = 'match(%s, %s)' % (COMPACT_RAW, spl_string(MARKED))
	under = 'sourcetype==mvindex(%s,0)' % CARRIER_FIELD
	if compact_index_sts:
		under = '(%s OR (sourcetype==%s AND %s AND match(mvindex(%s,0), %s)))' % (
			under, spl_string(COMPACT_INDEX), marked, CARRIER_FIELD,
			spl_string('^(?:%s)$' % '|'.join(re.escape(st) for st in sorted(compact_index_sts))))
	if not label_sts:
		cond = '%s AND _raw!=%s AND %s' % (marked, COMPACT_RAW, under)
	else:
		cond = 'match(%s, %s) AND _raw!=%s AND %s AND (match(sourcetype, %s) OR %s)' % (
			COMPACT_RAW, spl_string(LABELLED), COMPACT_RAW, under,
			spl_string('^(?:%s)$' % '|'.join(re.escape(st) for st in sorted(label_sts))), marked)
	steps = flag_steps((LABEL_READ, cond))
	if compact_index_sts:
		steps[1] += ', sourcetype=if(isnotnull(tenx_fk0) AND sourcetype==%s, mvindex(%s,0), sourcetype)' % (
			spl_string(COMPACT_INDEX), CARRIER_FIELD)
	return ' | '.join(steps)


# The sourcetype of the compact index (props.conf [tenx_compact_index]): its events are read under it, with the label
# rules at search time and no field indexed but the template id and tenx_sourcetype.
COMPACT_INDEX = 'tenx_compact_index'


def compact_index_read_as_typed(stanzas, present, label_sts, transforms=None, lookup_fields=None):
	"""
	The original sourcetypes of `present` ([(original sourcetype, source, host)]) whose marked compact index events
	tenx-label-read marks read as typed: the event's pairs are the fields Splunk indexes on its raw event, and Splunk
	applies no search-time rule to that raw event but the JSON keys of its text, which json_text_steps() gives. A
	sourcetype with the label rules (`label_sts`), KV_MODE other than none or json, or a search-time rule
	(rule_field_names()) of its own, of [default], or of a source:: or host:: stanza matching a source or host recorded
	for it is replayed instead.
	"""
	by_name = dict((s.name, s) for s in stanzas if s.kind == 'sourcetype')
	out = []
	for st in sorted(set(p[0] for p in present)):
		s = by_name.get(st)
		if s is None or st in label_sts or st == COMPACT_INDEX or not usable_sourcetype(st):
			continue
		if str(s.settings.get('KV_MODE', 'auto') or 'auto').strip().lower() not in ('none', 'json'):
			continue
		srcs, hsts = set(p[1] for p in present if p[0] == st), set(p[2] for p in present if p[0] == st)
		applies = [x for x in stanzas if x.kind in ('default', 'sourcetype')
				   or (x.kind == 'source' and any(x.matches(v) is not False for v in srcs))
				   or (x.kind == 'host' and any(x.matches(v) is not False for v in hsts))]
		if not rule_field_names(applies, [st], transforms, lookup_fields):
			out.append(st)
	return out


def as_read_steps():
	"""
	The steps that mark AS_READ and WHOLE. AS_READ: an event Splunk read under the sourcetype whose rules it needs,
	so its fields are left as read: one sent whole under its original sourcetype, and a labelled compact event
	read under its original sourcetype when that has the label rules or the event is marked (LABEL_READ, which
	tenx-label-clear leaves as read too). WHOLE: one sent whole under another sourcetype.
	"""
	whole = '(_raw==%s AND sourcetype==%s) OR isnotnull(%s)' % (COMPACT_RAW, RST, LABEL_READ)
	return flag_steps((AS_READ, 'isnotnull(%s) AND (%s)' % (RST, whole)),
					  (WHOLE, 'isnotnull(%s) AND _raw==%s AND sourcetype!=%s' % (RST, COMPACT_RAW, RST)))


# The mark of an event sent as its own text under an original sourcetype that indexes JSON fields at its input.
JSON_WHOLE = 'tenx_gojz'


def indexed_json_sourcetypes(stanzas):
	"""The sourcetypes whose stanza indexes the keys of JSON text at the input (INDEXED_EXTRACTIONS = json)."""
	return sorted(s.name for s in stanzas if s.kind == 'sourcetype'
				  and str(s.settings.get('INDEXED_EXTRACTIONS', '') or '').strip().lower() == 'json')


def json_key_block(flag):
	"""
	A block that gives the events marked `flag` the keys of their JSON text that they do not have as fields. spath
	reads the text under one outer key, so each key arrives under the prefix tenx_j.; a field the event has already
	keeps its value. spath reads the first 5,000 characters (limits.conf [spath] extraction_cutoff).
	"""
	return block(flag, ['eval tenx_wj=if(isnotnull(%s), "{\\"tenx_j\\":" . _raw . "}", null())' % flag,
						'spath input=tenx_wj', 'fields - tenx_wj',
						'foreach tenx_j.* [rename "<<MATCHSTR>>" AS tenx_jo | rename "<<FIELD>>" AS tenx_jn '
						'| eval tenx_jo=coalesce(tenx_jo, tenx_jn), tenx_jn=null() | rename tenx_jo AS "<<MATCHSTR>>"]'])


def whole_json_steps(sourcetypes):
	"""
	The steps that give an event sent as its own text under one of `sourcetypes`, which index the keys of JSON text
	at the input, the keys of its text that it does not carry as indexed fields (json_key_block()). Such an event
	sent under its original sourcetype has its keys indexed and keeps them as they are; one that arrives under the
	compact sourcetype has none indexed, and these sourcetypes read none at search time. Each runs after
	as_read_steps(), while RST is set.
	"""
	if not sourcetypes:
		return []
	return flag_steps((JSON_WHOLE, 'isnotnull(%s) AND _raw==%s AND match(mvindex(%s,0), %s)' % (
				AS_READ, COMPACT_RAW, CARRIER_FIELD,
				spl_string('^(?:%s)$' % '|'.join(re.escape(st) for st in sorted(sourcetypes)))))) + [json_key_block(JSON_WHOLE)]


# The mark of a labelled event read as typed whose sourcetype Splunk reads as JSON.
LABEL_JSON = 'tenx_golj'


def json_text_steps(stanzas, sourcetypes=None):
	"""
	The steps that give a labelled event read as typed (AS_READ, LABEL_READ) of a sourcetype Splunk reads as JSON,
	at search time (KV_MODE = json) or at the input (INDEXED_EXTRACTIONS = json), the keys of its rebuilt text that
	its pairs do not give (json_key_block()). Of the second kind only marked events are read as typed, their pairs
	indexed fields. `sourcetypes` narrows the sourcetypes (all when None).
	"""
	indexed = set(indexed_json_sourcetypes(stanzas))
	sts = sorted(s.name for s in stanzas if s.kind == 'sourcetype' and (sourcetypes is None or s.name in sourcetypes)
				 and (reads_json(s) or s.name in indexed))
	if not sts:
		return []
	return flag_steps((LABEL_JSON, 'isnotnull(%s) AND isnotnull(%s) AND match(sourcetype, %s)' % (
				AS_READ, LABEL_READ, spl_string('^(?:%s)$' % '|'.join(re.escape(st) for st in sts))))) + [
			json_key_block(LABEL_JSON)]


# One part of a FORMAT that gives a field with a literal name the value of a numbered group: name::$N or name::"$N".
FORMAT_PAIR = re.compile(r'^([A-Za-z_][A-Za-z0-9_]*)::("?)\$([0-9]+)\2$')
# The opening of a named capturing group: (?<name>, (?P<name> or (?'name'.
NAMED_GROUP = re.compile(r"\(\?P?<([A-Za-z_][A-Za-z0-9_]*)>|\(\?'([A-Za-z_][A-Za-z0-9_]*)'")
LEADING_FLAGS = re.compile(r'^\(\?([a-zA-Z]+)\)')
# A regex that matches only the text of a labelled compact event: Splunk ran it when it read the event.
LABELLED_ONLY = re.compile(r'^(?:\(\?[a-zA-Z]+\))?(?:\(\?:)?\\A(?:~\\\(|\(\?=\(~\)\\\()')
# The working copy of a labelled event's expanded text that text_rule_steps() reads.
TEXT = 'tenx_xt'


def capture_groups(regex):
	"""
	The names of the capturing groups of a PCRE regex in the order of their numbers, None for a group without a
	name. None when the numbering cannot be read here: \\Q quoting, a comment group or a branch reset group.
	"""
	if '\\Q' in regex or '(?#' in regex or '(?|' in regex:
		return None
	groups, i, n = [], 0, len(regex)
	while i < n:
		c = regex[i]
		if c == '\\':
			i += 2
			continue
		if c == '[':
			# A character class: a ] right after [ or [^ is a literal one.
			i += 1
			if i < n and regex[i] == '^':
				i += 1
			if i < n and regex[i] == ']':
				i += 1
			while i < n and regex[i] != ']':
				i += 2 if regex[i] == '\\' else 1
			i += 1
			continue
		if c == '(':
			if regex.startswith('(?', i):
				m = NAMED_GROUP.match(regex, i)
				if m:
					groups.append(m.group(1) or m.group(2))
			elif not regex.startswith('(*', i):
				groups.append(None)
		i += 1
	return groups


def text_outputs(transform):
	"""
	[(field, group number)] a REPORT transform writes from its regex when each field has a literal name: a FORMAT
	of name::$N or name::"$N" parts, or, without FORMAT, the named groups of the regex (a name that begins with _
	is a working field of Splunk's own and is not written). None for any other transform: one with DELIMS, one
	whose field names come from the data, or one that reads a group past 9.
	"""
	regex = str(transform.get('REGEX', '') or '')
	if not regex or str(transform.get('DELIMS', '') or '').strip():
		return None
	groups = capture_groups(regex)
	if groups is None:
		return None
	fmt = str(transform.get('FORMAT', '') or '').strip()
	out = []
	if fmt:
		for part in fmt.split():
			m = FORMAT_PAIR.match(part)
			if not m:
				return None
			out.append((m.group(1), int(m.group(3))))
	else:
		for number, name in enumerate(groups, 1):
			if name and name.startswith(('_KEY_', '_VAL_')):
				return None
			if name and not name.startswith('_'):
				out.append((name, number))
	if not out or any(g < 1 or g > 9 or g > len(groups) for _, g in out):
		return None
	return out


def text_rule_steps(stanzas, transforms, label_sts):
	"""
	The step that gives a labelled event read as typed (AS_READ) the fields whose value is a part of the original
	text: the REPORT transforms of the stanzas that apply to it which read the text (SOURCE_KEY _raw), or a field
	one of those gives, and write groups of their regex to fields with literal names (text_outputs()), such as the
	Windows add-on's System_Props_Xml and EventData_Xml. A field the event has already keeps its value. Each
	value is the first match, without the white space around it, as Splunk extracts it, read with the regex's own
	flags; an empty one gives no field, as in Splunk. Transforms run in ASCII order of their class names, and in
	the order listed in a class.
	"""
	if not label_sts:
		return []
	applies = [s for s in stanzas if (s.kind == 'sourcetype' and s.name in label_sts) or s.kind in ('source', 'host')]
	classes = []
	for s in applies:
		for key in s.settings:
			if key.startswith('REPORT-'):
				classes.append((key, s))
	written, parts = set(), []
	for key, s in sorted(classes, key=lambda c: (c[0], c[1].sort_key())):
		for name in (n.strip() for n in str(s.settings[key] or '').split(',') if n.strip()):
			t = (transforms or {}).get(name) or {}
			outputs = text_outputs(t)
			regex = str(t.get('REGEX', '') or '')
			source = str(t.get('SOURCE_KEY', '_raw') or '_raw').strip()
			if (not outputs or not safe_text(regex) or LABELLED_ONLY.match(regex)
					or (source != '_raw' and source not in written)):
				continue
			src = TEXT if source == '_raw' else field_ref(source)
			# The regex's leading flags scope its own group, so the text around it is read as any characters.
			flags = LEADING_FLAGS.match(regex)
			inner = '(?%s:%s)' % (flags.group(1), regex[flags.end():]) if flags else '(?:%s)' % regex
			pattern = '\\A[\\s\\S]*?%s[\\s\\S]*' % inner
			for field, group in outputs:
				try:
					lhs, ref = field_lhs(field), field_ref(field)
				except ReplayError:
					continue
				parts.append('%s=if(isnull(%s) AND isnotnull(%s) AND %s AND match(%s, %s), nullif(trim(replace(%s, %s, "\\%d")), ""), %s)' % (
					lhs, ref, TEXT, s.where(), src, spl_string(regex), src, spl_string(pattern), group, ref))
				written.add(field)
	if not parts:
		return []
	return [block(LABEL_READ, ['eval %s=if(isnotnull(%s) AND isnotnull(%s), _raw, null())' % (TEXT, AS_READ, LABEL_READ),
							   'eval ' + ', '.join(parts), 'fields - %s' % TEXT])]


def masking_rules(stanzas, transforms=None):
	"""
	The index-time rules among `stanzas` that change an event's text: every SEDCMD- key, and every
	TRANSFORMS- class naming a transform with DEST_KEY = _raw. Splunk runs them while it parses an
	event under its original sourcetype, source and host. A compact event is parsed as the compact
	sourcetype, so its values are stored as the sender wrote them and `tx` shows them unmasked.
	Returns sorted 'SEDCMD-x in [stanza]' and 'TRANSFORMS-x (name) in [stanza]' strings.
	"""
	transforms = transforms or {}
	found = set()
	for s in stanzas:
		for key, value in sorted(s.settings.items()):
			if key.startswith('SEDCMD-'):
				found.add('%s in [%s]' % (key, s.name))
			elif key.startswith('TRANSFORMS-'):
				for name in (n.strip() for n in str(value or '').split(',') if n.strip()):
					if str((transforms.get(name) or {}).get('DEST_KEY', '')).strip() == '_raw':
						found.add('%s (%s) in [%s]' % (key, name, s.name))
	return sorted(found)


SOURCETYPE_DEST = 'MetaData:Sourcetype'
RST0 = 'tenx_rst0'


def sourcetype_rewrites(stanza, transforms):
	"""
	[(regex, format value)] of the index-time transforms of a sourcetype stanza that set the
	sourcetype from the raw text (DEST_KEY = MetaData:Sourcetype, SOURCE_KEY _raw), in the order
	Splunk runs them: TRANSFORMS- classes in ASCII order, the names of a class in the order listed.
	A rewrite that reads another key is returned as (None, name), for a warning.
	"""
	out = []
	for key in sorted(k for k in stanza.settings if k.startswith('TRANSFORMS-')):
		for name in (n.strip() for n in str(stanza.settings[key] or '').split(',') if n.strip()):
			t = (transforms or {}).get(name) or {}
			if str(t.get('DEST_KEY', '')).strip() != SOURCETYPE_DEST:
				continue
			fmt = str(t.get('FORMAT', '')).strip()
			regex = str(t.get('REGEX', '') or '')
			if str(t.get('SOURCE_KEY', '_raw') or '_raw').strip() != '_raw' or not regex or not fmt.startswith('sourcetype::'):
				out.append((None, name))
				continue
			out.append((regex, fmt[len('sourcetype::'):]))
	return out


def _format_targets(value, names):
	"""The sourcetype names a rewrite's FORMAT value can produce: itself, or the stanza names its pattern matches."""
	if '$' not in value:
		return [value]
	rx = re.compile('^' + ''.join('.+' if re.fullmatch(r'\$\d+', part) else re.escape(part)
									  for part in re.split(r'(\$\d+)', value) if part) + '$')
	return sorted(n for n in names if rx.match(n))


def _format_expr(regex, value):
	"""The eval expression for a rewrite's new sourcetype: FORMAT's $<n> read from the first match of REGEX."""
	if '$' not in value:
		return spl_string(value)
	replacement = re.sub(r'\$(\d+)', r'\\\1', value.replace('\\', '\\\\'))
	return 'replace(_raw, %s, %s)' % (spl_string('(?s)^.*?(?:' + regex + ').*$'), spl_string(replacement))


def effective_sourcetypes(stanzas, transforms, sourcetypes):
	"""
	(eval steps, {original sourcetype: [effective sourcetypes]}, warnings): the steps turn tenx_rst
	from the sourcetype an event arrived under into the one whose search-time rules a raw event gets
	(see "Which sourcetype's rules" above). Without rewrites or renames, no step and each sourcetype
	is its own.
	"""
	by_name = dict((s.name, s) for s in stanzas if s.kind == 'sourcetype')
	steps, effective, warnings = [], {}, []
	renames = {}
	for st in sourcetypes:
		own = by_name.get(st)
		cands = [st]
		for regex, value in (sourcetype_rewrites(own, transforms) if own is not None else []):
			if regex is None:
				warnings.append('the sourcetype rewrite %s of %s does not read _raw and is not replayed' % (value, st))
				continue
			if RST0 not in ''.join(steps):
				steps.append('eval %s=%s' % (RST0, RST))
			steps.append('eval %s=if(%s==%s AND match(_raw, %s), %s, %s)' % (
				RST, RST0, spl_string(st), spl_string(regex), _format_expr(regex, value), RST))
			cands += _format_targets(value, by_name)
		final = []
		for c in cands:
			target = str((by_name[c].settings.get('rename', '') if c in by_name else '') or '').strip()
			if target and usable_sourcetype(target):
				renames[c] = target
				final.append(target)
			else:
				final.append(c)
		effective[st] = sorted(set(final))
	if renames:
		steps.append('eval %s=case(%s, true(), %s)' % (RST, ', '.join('%s==%s, %s' % (RST, spl_string(a), spl_string(b))
			for a, b in sorted(renames.items())), RST))
	if any(step.startswith('eval %s=' % RST0) for step in steps):
		steps.append('fields - %s' % RST0)
	return steps, effective, warnings


def _typed_info(replay, sourcetypes):
	"""The per_sourcetype entries of sourcetypes read as typed: no rule of theirs is written."""
	for st in sourcetypes:
		replay.per_sourcetype[st] = {'stanzas': [], 'aliases': 0, 'calculated': 0, 'lookups': 0, 'computed': [],
									 'aliased': [], 'warnings': [], 'sources': [], 'flag': '', 'typed': True}


def build(stanzas, present, lookup_fields=None, keep_fields=(), all_shared=True, rejected=None, bad_lookups=None,
		  transforms=None, only=False, seen=None, with_tags=True, keep_by_sourcetype=None, select=False, recorded=None,
		  typed=(), whole=True):
	"""
	Build the replay pipeline.

	stanzas        Stanza objects for every props stanza the search can see.
	present        [(original sourcetype, source, host)] seen in the compact events.
	typed          original sourcetypes of `present` whose compact events are all read as typed (AS_READ): labelled
	               and read under a sourcetype that has the label rules, or sent whole under their original
	               sourcetype. None of their rules is written: the macro marks their events, gives them the
	               fields text_rule_steps() reads from the text and, with `with_tags`, the event types and tags of
	               that text, and an event of theirs that is compact all the same is expanded and extracted only.
	whole          whether events sent whole under another sourcetype (WHOLE) may occur; without them the step
	               that clears such an event's fields (whole_clearing_steps()) is not written.
	lookup_fields  {lookup definition name: [its fields]} for the lookups this app can see; a
	               lookup missing from it is skipped with a warning. None skips the check.
	keep_fields    indexed fields kept through the clearing step on every replayed event. Without
	               keep_by_sourcetype: the indexed fields of all compact events.
	keep_by_sourcetype
	               {original sourcetype: the indexed fields its compact events carry}. A name is
	               kept on the events of the sourcetypes whose compact events carry it, and cleared
	               on the events of the others present (see clearing_steps()); a sourcetype missing
	               from it keeps every name listed for any. Indexed fields are
	               set per event by whoever sent it, so one sourcetype's say nothing about
	               another's.
	only           replay only the events whose original sourcetype is in `present`; every other
	               event is left as `tx` leaves it (a unit, see build_unit()).
	seen           {'sources': ..., 'hosts': ...} recorded for the sourcetype (see coverage()):
	               source:: and host:: stanzas are limited to those matching them, for the rules
	               and for the fields cleared (a unit).
	with_tags      end with event types and tags (tags_block()); a unit leaves them to the
	               `tenx-replay-tags` macro, which runs once after every unit of a search.
	select         each rule class in a guard a `tx` search's plan can leave closed, and its
	               table in replay.selection (see Selection and tenx_replay_plan.py); event types
	               and tags then run with the whole replay or when the plan opens them.
	recorded       with `select`: {original sourcetype: {'sources', 'hosts'}} (coverage()), which
	               the table uses to tell the sourcetypes a source:: or host:: rule applies to.

	Cost: every step that only replayed events need sits in a block (see block()) keyed on a
	flag that only those events carry: tenx_go0z on every replayed event, and one flag per
	original sourcetype. A chunk of results with no replayed event runs none of them, and a chunk
	runs the rules of the sourcetypes it holds and no others. Measured on Splunk Enterprise
	10.4.3 over 7,649 events without tenx_sourcetype: the unblocked macro took 2.36 s against
	1.25 s for the shipped `tx` text, most of it typer and tags.
	"""
	replay = Replay()
	refused = sorted(set(p[0] for p in present if not usable_sourcetype(p[0])))
	replay.warnings.extend('original sourcetype %r is not written into the macro' % st for st in refused)
	present = [p for p in present if usable_sourcetype(p[0])]
	label_sts = label_sourcetypes(stanzas)
	as_typed = sorted(set(p[0] for p in present) & set(typed or ()))
	json_sts = sorted(set(p[0] for p in present) & set(indexed_json_sourcetypes(stanzas)))
	read_sts = sorted(set(label_sts) | set(p[0] for p in present))
	present = [p for p in present if p[0] not in as_typed]
	if not present:
		# Nothing to replay: the macro is the plain `extract` that `tx` runs. A unit also
		# drops tenx_rst, so in the search rewrite, after an earlier unit, its extract skips the
		# events that unit replayed (see compose_units()).
		if as_typed:
			which = ''
			if only:
				which = ' AND (%s)' % ' OR '.join('mvindex(%s,0)==%s' % (CARRIER_FIELD, spl_string(st)) for st in as_typed)
			replay.steps.append(rst_step(which))
			replay.steps.extend(as_read_steps())
			replay.steps.extend(whole_json_steps(json_sts))
			replay.steps.append('eval %s=null()' % RST)
			read = [x for x in stanzas if x.kind not in ('source', 'host') or seen is None or seen_match(x, seen)]
			replay.steps.extend(text_rule_steps(read, transforms, [st for st in label_sts if st in as_typed]))
			replay.steps.extend(json_text_steps(read, as_typed))
			if with_tags:
				replay.steps.extend(TAGS_STEPS)
			replay.steps.append(block(AS_READ, ['eval %s=if(isnotnull(%s) AND isnotnull(%s), 1, %s)' % (AS_IS, HIDE, AS_READ, AS_IS)]))
			replay.steps.append('fields - tenx_go*')
			_typed_info(replay, as_typed)
		elif only:
			replay.steps.append('eval %s=null()' % RST)
		replay.steps.extend(UNCHANGED)
		return replay
	originals = sorted(set(p[0] for p in present))
	eff_steps, effective, eff_warnings = effective_sourcetypes(stanzas, transforms, originals)
	replay.warnings.extend(eff_warnings)
	eff_present = []
	for p in present:
		for e in effective[p[0]]:
			if (e,) + tuple(p[1:]) not in eff_present:
				eff_present.append((e,) + tuple(p[1:]))
	chosen = []
	for s in select_stanzas(stanzas, eff_present, all_shared, seen):
		if safe_text(s.name):
			chosen.append(s)
		else:
			replay.warnings.append('props stanza %r is not written into the macro' % s.name)
	sourcetypes = sorted(set(p[0] for p in eff_present))
	flags = dict((st, 'tenx_go%dz' % (n + 1)) for n, st in enumerate(sourcetypes))

	keep_fields = [f for f in keep_fields if safe_text(f) and f not in SPLUNK_COMPUTED]
	names = list(DEFAULT_KEEP) + [f for f in keep_fields if f not in DEFAULT_KEEP]
	cleared_on = {}
	if keep_by_sourcetype is not None:
		# A sourcetype with no entry was not counted (no compact event of it in the time range the
		# caller looked at): it keeps every name that any counted sourcetype keeps, as when one
		# list served every sourcetype.
		known = dict((st, set(f for f in keep_by_sourcetype[st] if safe_text(f) and f not in SPLUNK_COMPUTED))
					 for st in originals if keep_by_sourcetype.get(st) is not None)
		union = set().union(*known.values()) if known else set()
		by_st = dict((st, known.get(st, union)) for st in originals)
		everywhere = set.intersection(*by_st.values()) if by_st else set()
		names += sorted(everywhere - set(names))
		for name in set().union(*by_st.values()) - everywhere:
			cleared_on[name] = sorted(st for st in originals if name not in by_st[st])
	keep_rx = '^(%s)$' % '|'.join(list(KEEP_PATTERNS) + [re.escape(f) for f in names])
	attached_by_st = None
	if keep_by_sourcetype is None:
		indexed = held_names(names + list(cleared_on))
	else:
		# Fields declared indexed are held on every replayed event; the others each on the events of the
		# sourcetypes whose compact events carry them.
		indexed = held_names(list(DEFAULT_KEEP) + keep_fields)
		attached_by_st = dict((st, sorted(set(held_names(by_st[st])) - set(indexed))) for st in originals)

	steps = replay.steps
	owners = {}
	for st in originals:
		for e in effective[st]:
			owners.setdefault(e, []).append(st)
	sel = Selection(owners, recorded) if select else None
	if sel is not None:
		# The whole replay, unless the plan `tx` put on the events was made for this very macro.
		steps.append('eval %s=if(isnull(%s%s), 1, null())' % (plan.ALL, plan.MARK, GEN))
	which = ''
	if only:
		which = ' AND (%s)' % ' OR '.join('mvindex(%s,0)==%s' % (CARRIER_FIELD, spl_string(st)) for st in originals)
	steps.append(rst_step(which))
	steps.extend(eff_steps)
	steps.extend(as_read_steps())
	steps.extend(whole_json_steps(json_sts))
	steps.append('eval %s=if(isnotnull(%s), null(), %s)' % (RST, AS_READ, RST))
	steps.extend(text_rule_steps(stanzas, transforms, label_sts))
	steps.extend(json_text_steps(stanzas, read_sts))
	steps.extend(flag_steps((ANY, 'isnotnull(%s)' % RST),
							*[(flags[st], '%s==%s' % (RST, spl_string(st))) for st in sourcetypes]))
	# Clear what Splunk set on the unexpanded text, re-type, and drop the _kv mark on these events
	# only, so the extract that follows runs the original sourcetype's extractions and KV_MODE.
	# A unit clears what the stanzas it can apply set: [default], the compact sourcetype's and the
	# source:: and host:: stanzas matching what was recorded for its sourcetype, rules or not.
	read_from = stanzas
	if seen is not None:
		read_from = [s for s in stanzas if s.kind in ('default', 'sourcetype') or seen_match(s, seen)]
	names, dynamic = read_time_names(read_from, transforms, lookup_fields)
	if dynamic:
		replay.warnings.append('some fields set when compact events are read take their names from the data '
							   'and are not cleared on replayed events')
	if whole:
		steps.extend(whole_clearing_steps(keep_rx, cleared_on, originals))
	steps.append(block(ANY, clearing_steps(names, keep_rx, replay.warnings, compact=seen is not None,
											cleared_on=cleared_on)
					   + read_rule_steps(stanzas, originals + sourcetypes, lookup_fields) + [
		'eval sourcetype=coalesce(%s, sourcetype)' % RST,
		'eval _kv=if(isnotnull(%s), null(), _kv)' % RST]))
	attached = None
	if attached_by_st is not None:
		attached = dict((flags[st], attached_by_st.get(st, ())) for st in sourcetypes)
	steps.extend(extract_steps(as_read=True, indexed=indexed, attached=attached))
	# A replayed event of a sourcetype that indexes the keys of JSON text at the input carries none of them unless its
	# sender attached them, and that sourcetype reads none at search time: the event gets the keys it lacks.
	indexed_json = set(indexed_json_sourcetypes(stanzas))
	steps.extend(json_key_block(flags[st]) for st in sourcetypes if st in indexed_json)

	stats = {}
	steps.extend(_rules(chosen, flags, lookup_fields, replay.warnings, stats, rejected, bad_lookups, replay.rules, sel))

	info = replay.per_sourcetype
	for st in originals:
		effs = effective[st]
		srcs = set(p[1] for p in present if p[0] == st)
		hsts = set(p[2] for p in present if p[0] == st)
		applies = [s for s in chosen if s.kind == 'default' or (s.kind == 'sourcetype' and s.name in effs)
				   or (seen is not None and s.kind in ('source', 'host'))
				   or (s.kind == 'source' and any(s.matches(v) is not False for v in srcs))
				   or (s.kind == 'host' and any(s.matches(v) is not False for v in hsts))]
		counts = {'aliases': 0, 'calculated': 0, 'lookups': 0, 'computed': set(), 'aliased': set()}
		for s in applies:
			got = stats.get(s.name)
			if got:
				for k in ('aliases', 'calculated', 'lookups'):
					counts[k] += got[k]
				counts['computed'] |= got['computed']
				counts['aliased'] |= got['aliased']
		info[st] = {'stanzas': [s.name for s in applies], 'aliases': counts['aliases'],
					'calculated': counts['calculated'], 'lookups': counts['lookups'],
					'computed': sorted(counts['computed']), 'aliased': sorted(counts['aliased']),
					'warnings': [], 'sources': sorted(srcs), 'flag': ','.join(flags[e] for e in effs)}
		if effs != [st]:
			info[st]['replayed_as'] = effs
		own = next((s for s in stanzas if s.kind == 'sourcetype' and s.name == st), None)
		if own is None:
			info[st]['warnings'].append('no props stanza for this sourcetype')
		for e in effs:
			eff = next((s for s in stanzas if s.kind == 'sourcetype' and s.name == e), None)
			settings = eff.settings if eff is not None else {}
			kv = str(settings.get('KV_MODE', 'auto')).strip().lower()
			if kv.startswith('multi'):
				info[st]['warnings'].append('KV_MODE %s is not replayed' % kv)
		settings = own.settings if own is not None else {}
		if str(settings.get('INDEXED_EXTRACTIONS', '') or '').strip() and st not in indexed_json:
			info[st]['warnings'].append('INDEXED_EXTRACTIONS fields are index-time and are not replayed')
		# Index-time rules: every stanza that matches the sourcetype, a recorded source or host,
		# whether or not it has a search-time rule the replay chose.
		info[st]['masking'] = masking_rules([s for s in stanzas if (s.kind == 'sourcetype' and s.name == st)
											 or (s.kind == 'source' and any(s.matches(v) is not False for v in srcs))
											 or (s.kind == 'host' and any(s.matches(v) is not False for v in hsts))],
											transforms)
		if info[st]['masking']:
			info[st]['warnings'].append('masked at index time for this sourcetype: %s; compact events of it hold '
										'those values as sent, unmasked (mask them before compaction)'
										% ', '.join(info[st]['masking']))
	_typed_info(replay, as_typed)
	replay.warnings[:] = sorted(set(replay.warnings))

	if with_tags:
		if sel is None:
			steps.extend(flag_steps((ANY, 'isnotnull(%s) OR isnotnull(%s)' % (RST, LABEL_READ))) + [tags_block()])
		else:
			steps.append(every_rule(list(TAGS_STEPS)))
	steps.append(block(AS_READ, ['eval %s=if(isnotnull(%s) AND isnotnull(%s), 1, %s)' % (AS_IS, HIDE, AS_READ, AS_IS)]))
	# tenx_rst and AS_IS stay: the search rewrite reads them after the macro. Callers remove them.
	steps.append('fields - tenx_go*')
	if sel is not None:
		steps.append('fields - %s*' % plan.PREFIX)
		replay.selection = generation(steps, sel.rules), sel.rules
		steps[:] = [st.replace(GEN, replay.selection[0]) for st in steps]
	return replay


def generation(steps, rules):
	"""Eight hex digits that change with the macro's text and its rule table: a plan is used only by the
	macro it was made for."""
	return hashlib.md5((' | '.join(steps) + json.dumps(rules, sort_keys=True)).encode('utf-8')).hexdigest()[:8]


def tags_block():
	"""
	Event types and tags, recomputed on the replayed events (tenx_rst set) and on the labelled events read as typed
	(LABEL_READ), whose event types Splunk found on the compact text; in a chunk that also holds other events,
	those get back what they had. Runs only on a chunk with an event of either kind (the block of tenx_go0z).
	"""
	keep = 'isnull(%s)' % RETAGGED
	return block(ANY, [
		'eval %s=if(isnotnull(%s) OR isnotnull(%s), 1, null())' % (RETAGGED, RST, LABEL_READ),
		# A recomputed event's eventtype is cleared first, so that an eventtype key of its text is not kept beside
		# the event types typer finds; on a raw event the event types replace it.
		'eval tenx_rk_et=if(%s, eventtype, null()), tenx_rk_tag=if(%s, tag, null()), '
		'eventtype=if(%s, eventtype, null())' % (keep, keep, keep),
		'foreach tag::* [eval "tenx_rk_<<FIELD>>"=if(%s, \'<<FIELD>>\', null())]' % keep,
		# No subsearch as typer's argument: union refuses one.
		'typer',
		'tags',
		# Inside a foreach body, tags writes each tag::<field> but not the combined tag field
		# (measured: 0 events had tag inside the block, 786 with the same steps outside it), so
		# tag is built here as the union of the tag::<field> values.
		'foreach tag::* [eval tenx_rk_all=mvappend(tenx_rk_all, \'<<FIELD>>\')]',
		'eval eventtype=if(%s, tenx_rk_et, eventtype), tag=if(%s, tenx_rk_tag, mvsort(mvdedup(tenx_rk_all)))' % (keep, keep),
		'foreach tag::* [eval "<<FIELD>>"=if(%s, null(), \'<<FIELD>>\')]' % keep,
		'foreach tenx_rk_tag::* [eval "tag::<<MATCHSTR>>"=if(%s, \'<<FIELD>>\', \'tag::<<MATCHSTR>>\')]' % keep,
		'fields - tenx_rk_*'])


# tags_block()'s mark on the events whose event types and tags it recomputes.
RETAGGED = 'tenx_rk_go'
# The shipped `tenx-replay-tags` macro (default/macros.conf; a test keeps the two equal): event
# types and tags of every replayed event and every labelled event read as typed, once, after the units of a
# search (the search rewrite). It does nothing on a chunk without such an event, or on events that carry
# tenx_ndnotags (tenx_replay_plan.NOTAGS, put there by tenx-replay-plan).
TAGS_MACRO = 'tenx-replay-tags'
TAGS_STEPS = tuple(flag_steps((ANY, '(isnotnull(%s) OR isnotnull(%s)) AND isnull(%s)' % (RST, LABEL_READ, plan.NOTAGS)))) + (
			  tags_block(), 'fields - %s' % ANY)


NARROWING_STANZA = 'tenx:narrowing'
# tenx_replay.conf stanza: <unit macro name> = <start of the UTC day it became the no-op unit>.
RETIRED_STANZA = 'tenx:retired'
# tenx_replay.conf stanza: indexes = the compact indexes the last rebuild saw with no event
# carrying tenx_sourcetype (the negative record), at most MAX_NOCARRIER, busiest first.
NOCARRIER_STANZA = 'tenx:nocarrier'
# tenx_replay.conf stanza: the rule table of the `tenx-replay` macro (Selection), which tenxprefilter reads from
# disk to choose the rules a `tx` search needs: generation = <the macro's>, rules = <JSON>.
PLAN_STANZA = 'tenx:plan'
# tenx_replay.conf stanza: pairs = the '<index> <original sourcetype>' pairs whose compact events tenxreplay sampled for
# their field names, began = when the run that last sampled began (tenxreplay._sample_fields), counted = the indexed
# field names counted on the compact events (parse_counted).
SAMPLED_STANZA = 'tenx:sampled'
MAX_NOCARRIER = 200


def nocarrier_value(compact_counts, carrier_indexes):
	"""
	The negative record: the indexes of `compact_counts` ({index: compact events}) not in
	`carrier_indexes` (or ALL), busiest first, held to MAX_NOCARRIER and returned as a sorted
	comma list. An index left out past the cap, or with a name that cannot be listed, is simply
	unknown to the rewrite, which then runs the full replay: never too little.
	"""
	if carrier_indexes is ALL:
		carrier_indexes = set()
	carriers = set(i.lower() for i in carrier_indexes)
	kept = [ix for ix, _ in sorted(compact_counts.items(), key=lambda kv: (-kv[1], kv[0]))
			if ix and ix.lower() not in carriers and ',' not in ix and safe_text(ix)][:MAX_NOCARRIER]
	return ','.join(sorted(kept))
METADATA_FIELDS = frozenset(('host', 'source', 'sourcetype', 'index', 'splunk_server', '_time', 'timestamp'))
NAMED_GROUP = re.compile(r'\(\?P?<([A-Za-z_][A-Za-z0-9_]*)>')
FORMAT_NAME = re.compile(r'(?:^|\s)([^\s$:]+)::')
EXTRACT_IN = re.compile(r'^(.*)\s+in\s+([A-Za-z0-9_]+)\s*$', re.S)


def transform_outputs(transform):
	"""
	The field names a search-time transform writes: its REGEX's named groups, the static names of
	its FORMAT, its FIELDS. '*' when a name comes from the data ($1::...), which cannot be listed.
	"""
	names = set(NAMED_GROUP.findall(str(transform.get('REGEX', '') or '')))
	fmt = str(transform.get('FORMAT', '') or '')
	names.update(n for n in FORMAT_NAME.findall(fmt))
	if re.search(r'(?:^|\s)\$\d+::', fmt):
		names.add('*')
	names.update(f.strip().strip('"') for f in str(transform.get('FIELDS', '') or '').split(',') if f.strip())
	return names


def fields_not_in_text(stanzas, transforms=None, lookup_fields=None, keep_fields=(), indexed_value_false=()):
	"""
	Every field some props stanza can give a value that is not text of the event: calculated
	fields, lookup outputs, extractions from metadata or from such a field, and aliases of any of
	those, plus the indexed fields of the compact events, plus the fields fields.conf marks with
	INDEXED_VALUE other than true (`indexed_value_false`: Splunk itself does not look their value
	up in the raw text). Taken over every stanza the app can see,
	not only the replayed ones, because a compact event without tenx_sourcetype gets the rules of
	its source and host stanzas when it is read. A '*' in the result means a name could not be
	listed, and no field comparison may restrict.
	"""
	transforms = transforms or {}
	out = set(keep_fields) | set(indexed_value_false)
	meta = set(METADATA_FIELDS) | set(keep_fields)
	for stanza in stanzas:
		for key, value in stanza.settings.items():
			value = str(value or '')
			if key.startswith('REPORT-'):
				for name in [n.strip() for n in value.split(',') if n.strip()]:
					t = transforms.get(name) or {}
					source_key = str(t.get('SOURCE_KEY', '_raw') or '_raw').strip()
					if source_key.startswith('MetaData:') or source_key in meta:
						out |= transform_outputs(t)
			elif key.startswith('EXTRACT-'):
				m = EXTRACT_IN.match(value)
				if m and m.group(2) in meta:
					out |= set(NAMED_GROUP.findall(m.group(1)))
		for key, value in stanza.rules.items():
			if EVAL_KEY.match(key):
				out.add(EVAL_KEY.match(key).group(1))
			elif LOOKUP_KEY.match(key):
				try:
					table, inputs, mode, outputs = parse_lookup(value)
				except ReplayError:
					continue
				if mode:
					out.update(evt for _, evt in outputs)
				else:
					cols = (lookup_fields or {}).get(table)
					if cols is None:
						out.add('*')
					else:
						out.update(c for c in cols if c not in set(col for col, _ in inputs))
	# Aliases do not see each other's output, so one pass over them is enough.
	for stanza in stanzas:
		for key, value in stanza.rules.items():
			if ALIAS_KEY.match(key):
				try:
					pairs = parse_aliases(value)
				except ReplayError:
					continue
				out.update(alias for orig, _, alias in pairs if orig in out or orig in METADATA_FIELDS
						   or orig.startswith('_') or orig.startswith('date_'))
	return sorted(out)


def narrowing_wanted(config, replay):
	"""
	Whether tenxreplay keeps the [tenx:narrowing] stanza the prefilter narrows field comparisons with:
	whenever some compact event carries tenx_sourcetype, whatever field_narrowing says. The prefilter
	reads the setting from the app's files on disk on every search, and this command reads it through
	splunkd, which does not see a file edited in local/ until a restart or reload; writing the list only
	while splunkd saw the setting on left `true` set that way with no list, and so with no narrowing.
	Otherwise an existing stanza is removed. `config` is not read.
	"""
	return bool(replay.per_sourcetype)


MAX_LISTED_SOURCES = 200


def sources_value(sources):
	"""
	The `sources` setting of a tenx_replay.conf stanza: the sources covered, or * past the cap
	or when a source name cannot be listed (a comma would split it when read back, and a
	control character does not survive the .conf file).
	"""
	if len(sources) > MAX_LISTED_SOURCES or any(',' in s or not safe_text(s) for s in sources if s):
		return '*'
	return ','.join(sources)


def uncovered(seen, covered):
	"""
	The (original sourcetype, source) pairs in `seen` that the written replay does not cover.
	`covered` maps a sourcetype to its `sources` setting as read back from tenx_replay.conf.
	A sourcetype the macro never takes (see usable_sourcetype) is never reported, so it cannot
	start a rebuild.
	"""
	out = []
	for st, source in seen:
		if not usable_sourcetype(st):
			continue
		if st not in covered:
			out.append((st, source))
			continue
		listed = covered_sources(covered[st])
		if listed.strip() != '*' and source not in set(x for x in listed.split(',') if x):
			out.append((st, source))
	return out


def keep_covered(present, covered):
	"""
	`present` plus every original sourcetype and source the written replay already covers.
	A rebuild looks back a limited time (7 days in the saved searches); without this, a
	sourcetype that stopped sending for longer would lose its replay for searches over its older
	events (on a test install whose sample events were older than 7 days, the hourly rebuild
	dropped two of five sourcetypes). A sourcetype covered with sources = * keeps its
	sourcetype stanza and [default]; its source stanzas come from what the lookback sees.
	"""
	seen = set((p[0], p[1]) for p in present)
	sourcetypes = set(p[0] for p in present)
	out = list(present)
	for st, listed in sorted(covered.items()):
		if not usable_sourcetype(st):
			continue
		listed = covered_sources(listed).strip()
		if listed == '*':
			if st not in sourcetypes:
				out.append((st, '', '') + tuple([0] * (len(present[0]) - 3) if present else ()))
			continue
		for source in [x for x in listed.split(',') if x]:
			if (st, source) not in seen:
				out.append((st, source, '') + tuple([0] * (len(present[0]) - 3) if present else ()))
	return out


def covered_sources(value):
	"""The `sources` of a covered sourcetype: `value` is the setting itself or the whole stanza."""
	return str((value.get('sources', '') if isinstance(value, dict) else value) or '')


# Units: one macro per original sourcetype, for the search rewrite
# ------------------------------------------------------------------
# `tx` runs the `tenx-replay` macro above: every covered sourcetype, every source:: and host::
# stanza (build_capped()). The search rewrite runs the units of the sourcetypes recorded for the
# indexes the search names, composed (compose_units()), or `tenx-replay` when it names none, or
# nothing at all when none is recorded (rewrite_replay()).
#
# A unit (build_unit()) is build() with only=True, with_tags=False and the sources and hosts
# recorded for its sourcetype: it replays the events of that sourcetype and no other, applies
# the [default] rules, its own stanza's, and those of the source:: and host:: stanzas matching a
# source or host recorded with the sourcetype, and clears the fields those stanzas set when the
# compact event was read. A source or host recorded with the sourcetype stays recorded until the
# sourcetype expires (past 200 values the list becomes *, every stanza), and a sourcetype seen for
# the first time has its sources and hosts read over all time (tenxreplay). So the one difference
# from `tenx-replay` is an event whose source or host the replay has not recorded yet: a new one,
# until the next "When New" rebuild (5 minutes) records it.

ALL = '*'
UNIT_PREFIX = 'tenx-replay-u'
FULL = '`tenx-replay`'
MAX_LISTED = MAX_LISTED_SOURCES


def unit_macro(sourcetype):
	"""The name of a sourcetype's unit: letters, digits and dashes whatever the sourcetype is called."""
	import hashlib
	return UNIT_PREFIX + hashlib.md5(sourcetype.encode('utf-8')).hexdigest()[:12]


def listed_value(values):
	"""A tenx_replay.conf list (sources, hosts, indexes): * past the cap or for a name that cannot be listed."""
	if values is ALL:
		return ALL
	values = sorted(v for v in values if v)
	if len(values) > MAX_LISTED or any(',' in v or not safe_text(v) or v == ALL for v in values):
		return ALL
	return ','.join(values)


def parse_listed(value):
	"""The set a tenx_replay.conf list holds, or ALL for *."""
	value = str(value or '').strip()
	if value == ALL:
		return ALL
	return set(v for v in value.split(',') if v)


def _merge(a, b):
	if a is ALL or b is ALL:
		return ALL
	out = set(a) | set(b)
	return ALL if len(out) > MAX_LISTED else out


def coverage(rows, covered=None):
	"""
	{original sourcetype: {'sources', 'hosts', 'indexes'}}, each a set or ALL: what the compact
	events in `rows` ((sourcetype, source, host, count, index) as tenxreplay's tstats returns
	them) carry, plus what tenx_replay.conf already lists for the sourcetype (`covered`, its
	stanzas as read back). A list stays ALL once it is: past 200 values, or a value that cannot
	be listed (listed_value()).
	"""
	out = {}

	def entry(st):
		return out.setdefault(st, {'sources': set(), 'hosts': set(), 'indexes': set()})

	for st, value in sorted((covered or {}).items()):
		if not usable_sourcetype(st):
			continue
		value = value if isinstance(value, dict) else {'sources': value}
		e = entry(st)
		for key in ('sources', 'hosts', 'indexes'):
			e[key] = _merge(e[key], parse_listed(value.get(key, '')))
	for row in rows:
		st = row[0]
		if not usable_sourcetype(st):
			continue
		e = entry(st)
		for key, value in (('sources', row[1]), ('hosts', row[2]), ('indexes', row[4] if len(row) > 4 else '')):
			if value:
				e[key] = _merge(e[key], ALL if (',' in value or not safe_text(value) or value == ALL) else set([value]))
	return out


def uncovered_values(rows, covered):
	"""
	The (sourcetype, kind, value) of `rows` (as for coverage()) that tenx_replay.conf does not
	list yet: a new host or index of a covered sourcetype (a new sourcetype or source is
	uncovered()'s). A list that is * covers everything.
	"""
	out = []
	for row in rows:
		st = row[0]
		if not usable_sourcetype(st) or st not in covered:
			continue
		value = covered[st] if isinstance(covered[st], dict) else {}
		for key, got in (('hosts', row[2]), ('indexes', row[4] if len(row) > 4 else '')):
			listed = parse_listed(value.get(key, ''))
			if got and listed is not ALL and got not in listed:
				out.append((st, key, got))
	return out


# Splunk refuses a search whose pipeline holds more than 1,000 commands ("The pipeline size for this search
# exceeds a search command limit : 1000"), counted at the top level: a foreach block counts once whatever it
# holds, and a subsearch is a search of its own (Splunk Enterprise 10.4.3 and 9.4.15: 1,000 top-level commands
# ran, 1,010 were refused; 600 with a foreach of 500 commands inside ran). It sets no limit on the length of a
# macro or of the search a macro expands to: a macro of 400,152 characters, written through REST and read back
# after a restart, and three chained macros of 454,221 characters together ran, on a search head over two
# indexers as well. `tx` holds about 40 top-level commands of its own around the replay, so the replay keeps to
# this many, which leaves room for the commands a search adds after `tx`.
REPLAY_MAX_COMMANDS = 900


def top_level_commands(text):
	"""The commands of a search text at its top level: one more than its pipes outside brackets and quotes."""
	depth, n, quoted, i = 0, 1, False, 0
	while i < len(text):
		ch = text[i]
		if quoted:
			if ch == '\\':
				i += 1
			elif ch == '"':
				quoted = False
		elif ch == '"':
			quoted = True
		elif ch == '[':
			depth += 1
		elif ch == ']':
			depth = max(depth - 1, 0)
		elif ch == '|' and depth == 0:
			n += 1
		i += 1
	return n


def over_limits(replay, limit):
	"""Whether a replay is longer than `limit` characters (replay_max_macro_chars; 0: no limit) or holds more
	top-level commands than REPLAY_MAX_COMMANDS."""
	text = replay.spl()
	return bool(limit and len(text) > limit) or top_level_commands(text) > REPLAY_MAX_COMMANDS


def _size(replay, limit):
	text = replay.spl()
	return '%d characters, %d commands; limits: replay_max_macro_chars = %s, %d commands' % (
		len(text), top_level_commands(text), limit or 'none', REPLAY_MAX_COMMANDS)


def build_unit(stanzas, sourcetype, seen, lookup_fields=None, keep_fields=(), rejected=None, bad_lookups=None,
			   transforms=None, limit=0, keep_by_sourcetype=None, typed=(), whole=True):
	"""
	The unit of one original sourcetype (see the notes above unit_macro()). `seen` is its entry of
	coverage(). Past `limit` characters (replay_max_macro_chars, 0 for none) or REPLAY_MAX_COMMANDS the
	unit replays nothing, with a warning: then its events are handled as `tx` handles them.
	keep_by_sourcetype as in build(): the unit keeps `keep_fields` and the indexed fields of this
	sourcetype's compact events.
	"""
	unit = build(stanzas, [(sourcetype, '', '')], lookup_fields, keep_fields, False, rejected, bad_lookups, transforms,
				 only=True, seen=seen, with_tags=False, keep_by_sourcetype=keep_by_sourcetype, typed=typed, whole=whole)
	if over_limits(unit, limit):
		cut = build(stanzas, [], only=True)
		cut.warnings.append('the unit of %r is over its limits (%s) and replays nothing' % (sourcetype, _size(unit, limit)))
		# What the sourcetype's stanza records still holds; LEFT_OUT_KEY says the unit replays nothing.
		cut.per_sourcetype = unit.per_sourcetype
		cut.replays_nothing = True
		return cut
	return unit


# The tenx_replay.conf key that says what leaves a sourcetype's events without its rules, for the
# warning the prefilter shows on `tx` (tenx_prefilter_parser.replay_left_out): 'tx' when the `tenx-replay`
# macro leaves it out (past replay_max_macro_chars, when set, or REPLAY_MAX_COMMANDS it keeps the busiest
# sourcetypes), 'unit' when its own unit is over those limits and replays nothing. Empty: neither.
LEFT_OUT_KEY = 'left_out'

# The tenx_replay.conf key that holds the top-level commands of a sourcetype's unit, for rewrite_replay() to
# keep a chain of units within REPLAY_MAX_COMMANDS.
COMMANDS_KEY = 'commands'

# The tenx_replay.conf key that is 1 once compact events of the sourcetype are indexed under it (transforms.conf
# [tenx-original-sourcetype]): the search rewrite then expands the events a search names it for.
RENAMED_KEY = 'renamed'


def left_out_value(in_macro, replays_nothing):
	"""The LEFT_OUT_KEY value of a sourcetype."""
	return ','.join(w for w, on in (('tx', not in_macro), ('unit', replays_nothing)) if on)


def unit_sourcetypes(present, last_seen=None, settings=None):
	"""
	The original sourcetypes that get a unit and a tenx_replay.conf stanza: every usable one of
	`present`, the busiest first, held to replay_max_sourcetypes: the same sourcetypes the `tenx-replay`
	macro holds unless its size limits leave some out (build_capped()). Each unit has its own limit
	(build_unit()), and a sourcetype the macro leaves out keeps its unit, so the search rewrite still gives
	its events their fields.
	"""
	settings = settings or DEFAULT_SETTINGS
	ranked = ranked_sourcetypes(present, last_seen)
	cap = settings['replay_max_sourcetypes']
	return ranked[:cap] if cap else ranked


def build_units(stanzas, cov, sourcetypes, lookup_fields=None, keep_fields=(), settings=None, rejected=None,
				bad_lookups=None, transforms=None, keep_by_sourcetype=None, typed=(), whole=True):
	"""{original sourcetype: its unit} for each of `sourcetypes` (those the `tenx-replay` macro covers)."""
	settings = settings or DEFAULT_SETTINGS
	return dict((st, build_unit(stanzas, st, cov.get(st) or {'sources': set(), 'hosts': set(), 'indexes': set()},
								lookup_fields, keep_fields, rejected, bad_lookups, transforms,
								settings['replay_max_macro_chars'], keep_by_sourcetype, typed, whole)) for st in sorted(sourcetypes))


def all_rules(replay, units):
	"""Every rule written into the macro or a unit, once, for failing_rules()."""
	out, seen = [], set()
	for r in [replay] + [units[st] for st in sorted(units)]:
		for rule in r.rules:
			if (rule['key'], rule['stanza']) not in seen:
				seen.add((rule['key'], rule['stanza']))
				out.append(rule)
	return out


def retire_units(no_op, retired, now, grace_days, cap):
	"""
	(the no-op units to keep {name: day retired}, the names to delete). `no_op` are the unit
	names that are the no-op unit after this rebuild, `retired` what tenx_replay.conf
	[tenx:retired] says about them. A unit never seen retired is retired today. Past `grace_days`
	(0: never) a unit is deleted; past `cap` kept (0: no cap) the oldest are deleted first.
	"""
	today = day_of(now)
	kept = {}
	for name in sorted(no_op):
		try:
			kept[name] = int(str(retired.get(name, '')).strip())
		except ValueError:
			kept[name] = today
	delete = []
	if grace_days:
		delete = sorted(n for n, day in kept.items() if now - day > grace_days * DAY)
		for name in delete:
			del kept[name]
	if cap and len(kept) > cap:
		oldest = sorted(kept, key=lambda n: (kept[n], n))[:len(kept) - cap]
		for name in oldest:
			del kept[name]
		delete = sorted(delete + oldest)
	return kept, delete


def no_op_unit():
	"""The unit written for a sourcetype the replay no longer covers: its events are left as `tx` leaves them."""
	return build([], [], only=True)


def compose_units(sourcetypes, tags=True):
	"""
	The search rewrite's replay for some original sourcetypes: their units in turn, then
	`tenx-replay-tags` unless `tags` is False. A unit sets tenx_rst on its own events and clears it on every other, so
	the value an earlier unit set is kept in tenx_rprev across the next and put back after it;
	while tenx_rst is clear, an event is left alone by every step of a unit, and is hidden from
	its extract by tenx_hide_others (which only the rewrite sets).
	"""
	sts = sorted(sourcetypes)
	parts = ['`%s`' % unit_macro(sts[0])]
	for st in sts[1:]:
		parts += ['eval tenx_rprev=%s' % RST, '`%s`' % unit_macro(st), 'eval %s=coalesce(%s, tenx_rprev)' % (RST, RST)]
	if len(sts) > 1:
		parts.append('fields - tenx_rprev')
	if tags:
		parts.append('`%s`' % TAGS_MACRO)
	return ' | '.join(parts)


# The search rewrite's `tenx-replay` for a search that reads no event type and no tag: its tags step closed.
FULL_WITHOUT_TAGS = 'eval %s=1 | %s | fields - %s' % (plan.NOTAGS, FULL, plan.NOTAGS)


def chained_commands(counts):
	"""The top-level commands of compose_units() over units of `counts` commands each, `tenx-replay-tags` included."""
	k = len(counts)
	return sum(counts) + 2 * (k - 1) + (1 if k > 1 else 0) + top_level_commands(' | '.join(TAGS_STEPS))


def _recorded_commands(value):
	"""A stanza's COMMANDS_KEY as a number, or None when it holds none."""
	try:
		n = int(str(value.get(COMMANDS_KEY, '') or '').strip())
	except ValueError:
		return None
	return n if n > 0 else None


def _index_regex(pattern):
	return re.compile('^' + '.*'.join(re.escape(p) for p in pattern.lower().split('*')) + '$')


def rewrite_replay(covered, indexes, tags=True):
	"""
	The replay steps for the search rewrite, or None for none, which leaves the rewrite without
	any replay step.

	covered   {original sourcetype: its tenx_replay.conf stanza (only 'indexes' is read)}, or None
	          when tenx_replay.conf could not be read.
	indexes   the index values the search names (TenxSearchAstNode.get_passing_specifiers():
	          [] for none, None when it cannot tell, wildcards allowed).
	tags      False for a search that reads no event type and no tag: no tags step runs.

	Unreadable: `tenx-replay`, which replays whatever the install has (and is the shipped
	extract alone where nothing carries tenx_sourcetype). No covered sourcetype: none. No index
	named, an index named that no stanza records, a wildcard, or every covered sourcetype
	recorded for the indexes named, none of them left out of `tenx-replay` (LEFT_OUT_KEY):
	`tenx-replay`. Otherwise the units of the sourcetypes recorded for those indexes, or
	`tenx-replay` when one of them has no working unit (its stanza says `unit =`), when their
	chain would hold more than REPLAY_MAX_COMMANDS top-level commands, or when a stanza does not
	say how many its unit holds (COMMANDS_KEY).

	Correct results first: the record of indexes lags the data (the next "When New" rebuild,
	5 minutes; longer while a rebuild fails), and an index it does not know may hold events of
	any covered sourcetype. Only the full macro cannot miss them; the units, and the text with
	no replay, can. So an index the record does not know never gets less than `tenx-replay`, on an
	install where any compact event carries tenx_sourcetype.
	"""
	replay = _rewrite_replay(covered, indexes, tags)
	if tags or replay is None:
		return replay
	return FULL_WITHOUT_TAGS if replay == FULL else replay


def _rewrite_replay(covered, indexes, tags):
	"""rewrite_replay() without the steps of a search that reads no event type and no tag."""
	if covered is None:
		return FULL
	sts = sorted(st for st in covered if usable_sourcetype(st))
	if not sts:
		return None
	if not indexes:
		return FULL
	names = [str(i).lower() for i in indexes if str(i)]
	known = set()
	for st in sts:
		value = covered[st] if isinstance(covered[st], dict) else {}
		listed = parse_listed(value.get('indexes', ''))
		if listed is not ALL:
			known.update(ix.lower() for ix in listed)
	# The negative record ([tenx:nocarrier]): compact indexes with no carrier at the last rebuild.
	none = parse_listed((covered.get(NOCARRIER_STANZA) or {}).get('indexes', '') if isinstance(
		covered.get(NOCARRIER_STANZA), dict) else '')
	none = set() if none is ALL else set(ix.lower() for ix in none) - known
	if not names:
		return FULL
	for n in names:
		if '*' in n:
			# resolved against both lists; matching neither is unknown
			r = _index_regex(n)
			if not any(r.match(k) for k in known) and not any(r.match(k) for k in none):
				return FULL
		elif n not in known and n not in none:
			return FULL
	rx = [_index_regex(n) for n in names]
	chosen = []
	for st in sts:
		value = covered[st] if isinstance(covered[st], dict) else {}
		listed = parse_listed(value.get('indexes', ''))
		if listed is ALL or not listed or any(r.match(ix.lower()) for ix in listed for r in rx):
			if 'unit' in value and str(value.get('unit') or '') != unit_macro(st):
				return FULL
			chosen.append(st)
	if not chosen:
		return None
	# `tenx-replay` leaves out the sourcetypes past its size limits; their units replay them.
	left_out = any('tx' in str((covered[st] if isinstance(covered[st], dict) else {}).get(LEFT_OUT_KEY) or '').split(',')
				   for st in chosen)
	if len(chosen) == len(sts) and not left_out:
		return FULL
	# Splunk refuses a search past its command limit, and a chain of units has none of its own: a chain past
	# REPLAY_MAX_COMMANDS, or of a unit whose size the record does not hold, is `tenx-replay`, which keeps to it.
	counts = [_recorded_commands(covered[st] if isinstance(covered[st], dict) else {}) for st in chosen]
	if None in counts or chained_commands(counts) > REPLAY_MAX_COMMANDS:
		return FULL
	return compose_units(chosen, tags)


# Settings of the field replay in tenx_config.conf [config]; see README/tenx_config.conf.spec.
DEFAULT_SETTINGS = {
	# More distinct original sourcetypes than this are not replayed (the busiest are kept).
	'replay_max_sourcetypes': 200,
	# The macro is cut down until its definition is at most this many characters; 0, no limit. Splunk sets
	# no limit on a macro's length (see REPLAY_MAX_COMMANDS), so by default the macro holds every sourcetype
	# that has a unit, held to REPLAY_MAX_COMMANDS.
	'replay_max_macro_chars': 0,
	# A sourcetype no compact event has carried for this many days loses its replay; 0 never.
	'replay_expire_days': 400,
	# A unit that has been the no-op unit for this many days is deleted; 0 never. (A compiled alert
	# naming the unit runs without its replay until then, and "macro cannot be found" after.) The
	# no-op units kept are also held to replay_max_sourcetypes, the oldest
	# deleted first. 90 days: a unit only becomes the no-op after replay_expire_days without data
	# or when replay_max_sourcetypes pushes its sourcetype out; a quarter covers a sourcetype that
	# comes back after a seasonal gap or a migration, and its unit is then rewritten in place.
	'replay_unit_grace_days': 90,
}
DAY = 86400


def replay_settings(content):
	"""The replay settings from the [config] stanza's content, defaults for anything unreadable."""
	out = dict(DEFAULT_SETTINGS)
	for key, default in DEFAULT_SETTINGS.items():
		try:
			out[key] = max(int(str((content or {}).get(key, default)).strip()), 0)
		except ValueError:
			out[key] = default
	return out


def day_of(epoch):
	"""The start of the UTC day holding `epoch`: last_seen is kept per day so the stanza changes at most daily."""
	return int(epoch) // DAY * DAY


def keep_present(recorded, covered, expired, counts, now):
	"""
	(covered, expired) after the check that the expired sourcetypes have no compact event left:
	`counts` {sourcetype: compact events of any date}. One that still has some is covered again,
	its last_seen today, so its replay and its unit stay while its events do; the rest expire.
	"""
	covered, gone = dict(covered), []
	for st in expired:
		if int(counts.get(st, 0) or 0) > 0:
			value = dict(recorded.get(st) or {})
			value['last_seen'] = str(day_of(now))
			covered[st] = value
		else:
			gone.append(st)
	return covered, gone


# [tenx:sampled] key: the indexed field names counted on the compact events (counted_value).
COUNTED_KEY = 'counted'
# A count reads the compact events indexed from this long before the last count, for events that became searchable
# after it read them.
COUNT_OVERLAP_SECONDS = 3600


def parse_counted(value, events):
	"""
	The count record that counted_value() wrote: {'through': epoch, 'names': {name: the original sourcetypes whose
	compact events carry it}, 'any': the names some compact event carries, 'sts': the original sourcetypes counted}.
	Every name counted is listed, with no sourcetype when none carries it. None when there is none, when it does not
	parse, or when it was counted with another `tenx-events` definition (`events` is the digest of the current one).
	"""
	try:
		record = json.loads(value)
		if record.get('events') != events:
			return None
		names = dict((str(n), set(str(s) for s in sts)) for n, sts in record['names'].items())
		return {'through': int(record['through']), 'names': names,
				'any': set(str(n) for n in record['any']) & set(names), 'sts': set(str(s) for s in record['sts'])}
	except (TypeError, ValueError, KeyError, AttributeError):
		return None


def merge_counted(record, names, carried, by_st):
	"""
	`record` (None: an empty one) with one count of `names` added: `carried`, the names some compact event of that
	count carries, and `by_st`, {original sourcetype: the names its compact events of that count carry}. Nothing is
	removed, so counts over consecutive index-time ranges give what one count over all of them gives.
	"""
	record = record or {}
	out = {'through': record.get('through'), 'names': dict((n, set(s)) for n, s in (record.get('names') or {}).items()),
		   'any': set(record.get('any') or ()), 'sts': set(record.get('sts') or ())}
	for name in names:
		out['names'].setdefault(name, set())
	out['any'].update(n for n in carried if n in out['names'])
	for st, found in by_st.items():
		out['sts'].add(st)
		for name in found:
			out['names'].setdefault(name, set()).add(st)
	return out


def counted_fields(record):
	"""(the names some compact event carries, {original sourcetype counted: the names its compact events carry})."""
	by_st = dict((st, set()) for st in record['sts'])
	for name, sts in record['names'].items():
		for st in sts:
			by_st.setdefault(st, set()).add(name)
	return set(record['any']), by_st


def counted_value(record, through, events):
	"""The [tenx:sampled] counted value: `record`, counted up to `through`, with the `tenx-events` of digest `events`."""
	return json.dumps({'through': int(through), 'events': events, 'any': sorted(record['any']), 'sts': sorted(record['sts']),
					   'names': dict((n, sorted(s)) for n, s in record['names'].items())},
					  sort_keys=True, separators=(',', ':'))


def counted_changed(have, want):
	"""
	Whether the counted value `want` replaces `have`: its names or sourcetypes differ, or it is of another UTC day.
	While the counts find nothing new the record changes at most daily.
	"""
	try:
		a, b = json.loads(have), json.loads(want)
		return day_of(a['through']) != day_of(b['through']) or dict(a, through=0) != dict(b, through=0)
	except (TypeError, ValueError, KeyError):
		return True


def index_time_terms(earliest, latest):
	"""
	The search terms for an index-time range: _index_earliest (and _index_latest unless the range
	has no end). An epoch (as the search's time range gives it) is written as whole seconds,
	widened to hold the whole range; a relative time (-7d, -10m@m) as it is.
	"""
	def value(v, widen):
		v = str(v).strip()
		try:
			f = float(v)
		except ValueError:
			if not re.match(r'^[-+@A-Za-z0-9]+$', v):
				raise ValueError('not a time: %r' % v)
			return v
		return str(int(math.ceil(f) if widen else math.floor(f)))
	terms = '_index_earliest=%s' % value(earliest, False)
	if latest not in (None, '', 'now'):
		terms += ' _index_latest=%s' % value(latest, True)
	return terms


def expire_covered(covered, now, days):
	"""
	(covered without the expired sourcetypes, the expired ones). A sourcetype expires when its
	stanza's last_seen is more than `days` days before `now`. A stanza without last_seen (one
	written by hand, for example) does not expire; the next write gives it one.
	"""
	if not days:
		return dict(covered), []
	kept, expired = {}, []
	for st, value in covered.items():
		last = value.get('last_seen') if isinstance(value, dict) else None
		try:
			last = int(str(last).strip()) if last not in (None, '') else None
		except ValueError:
			last = None
		if last is not None and now - last > days * DAY:
			expired.append(st)
		else:
			kept[st] = value
	return kept, sorted(expired)


def last_seen_of(present, covered, now):
	"""
	{original sourcetype: the day it was last seen} for the stanzas to write: today for one with
	events in this lookback (count > 0), else what its stanza holds, else today.
	"""
	today, out = day_of(now), {}
	for p in present:
		st, count = p[0], (p[3] if len(p) > 3 else 0)
		stored = covered.get(st, {}).get('last_seen') if isinstance(covered.get(st), dict) else None
		if count:
			out[st] = today
		elif st not in out:
			out[st] = int(stored) if str(stored or '').strip().isdigit() else today
	return out


def ranked_sourcetypes(present, last_seen=None):
	"""
	The original sourcetypes of `present` ((sourcetype, source, host, count) tuples), the ones
	worth keeping first: those with events in the lookback by event count, then those kept from
	earlier rebuilds by last_seen, newest first, then by name.
	"""
	counts = {}
	for p in present:
		if usable_sourcetype(p[0]):
			counts[p[0]] = counts.get(p[0], 0) + (int(p[3]) if len(p) > 3 and p[3] else 0)
	last_seen = last_seen or {}
	return sorted(counts, key=lambda st: (-counts[st], -int(last_seen.get(st) or 0), st))


def _listed(names, n=20):
	return ', '.join(names[:n]) + (' and %d more' % (len(names) - n) if len(names) > n else '')


def build_capped(stanzas, present, lookup_fields=None, keep_fields=(), settings=None, last_seen=None,
				 rejected=None, bad_lookups=None, transforms=None, keep_by_sourcetype=None, select=False, recorded=None,
				 typed=(), whole=True):
	"""
	build(), held to replay_max_sourcetypes, to replay_max_macro_chars when it is set, and to
	REPLAY_MAX_COMMANDS. Past the sourcetype cap the least busy sourcetypes are left out. Past a size
	limit, first the source and host stanzas are limited to those matching a source or host seen
	(select_stanzas all_shared=False), then sourcetypes are left out, least busy first; if even the
	shared rules alone do not fit, the macro is the shipped one. Every step is a warning on the result,
	and `dropped` lists the sourcetypes left out.
	"""
	settings = settings or DEFAULT_SETTINGS
	ranked = ranked_sourcetypes(present, last_seen)
	notes, dropped = [], []
	notes.extend('original sourcetype %r is not written into the macro' % st
				 for st in sorted(set(p[0] for p in present if not usable_sourcetype(p[0]))))
	cap = settings['replay_max_sourcetypes']
	if cap and len(ranked) > cap:
		dropped = ranked[cap:]
		ranked = ranked[:cap]
		notes.append('%d original sourcetypes over replay_max_sourcetypes = %d are not replayed: %s'
					 % (len(dropped), cap, _listed(dropped)))

	def attempt(names, all_shared):
		keep = set(names)
		return build(stanzas, [p for p in present if p[0] in keep], lookup_fields, keep_fields, all_shared,
					 rejected, bad_lookups, transforms, keep_by_sourcetype=keep_by_sourcetype, select=select,
					 recorded=recorded, typed=typed, whole=whole)

	replay = attempt(ranked, True)
	limit = settings['replay_max_macro_chars']
	if over_limits(replay, limit):
		notes.append('the macro is over its limits (%s): source and host stanzas are limited to those matching a '
					 'source or host seen in the lookback' % _size(replay, limit))
		replay = attempt(ranked, False)
		cut = []
		while over_limits(replay, limit) and ranked:
			cut.append(ranked.pop())
			replay = attempt(ranked, False)
		if cut:
			dropped += cut
			notes.append('%d more original sourcetypes are not replayed to stay within the macro\'s limits: %s'
						 % (len(cut), _listed(cut)))
		if over_limits(replay, limit):
			notes.append('the rules of [default], source:: and host:: stanzas alone are over the macro\'s limits; '
						 'the shipped macro is written and nothing is replayed')
			dropped = ranked_sourcetypes(present, last_seen)
			replay = build(stanzas, [], lookup_fields, keep_fields, transforms=transforms,
						   keep_by_sourcetype=keep_by_sourcetype)
	replay.warnings[:0] = notes
	replay.dropped = dropped
	return replay


# Checks against the running Splunk. tenxreplay supplies `run`, a function that runs one search
# (a oneshot job over REST) and returns None when it ran cleanly or the error Splunk reported
# (see dry_run_error()); everything here is pure so it can be tested with a fake reply.


def dry_run_error(status, body):
	"""
	None when a oneshot search job ran cleanly, else the error text. `status` is the HTTP status
	of the POST to search/jobs and `body` its JSON reply (text or parsed). Observed on Splunk
	Enterprise 10.4.3: an unparseable search, an unknown eval function, wrong arguments,
	and a lookup whose definition or file is missing all come back as HTTP 200 with a message of
	type FATAL, e.g. {"messages":[{"type":"FATAL","text":"Error in 'EvalCommand': The
	'nosuchfunction' function is unsupported or undefined."}]}. A 4xx or 5xx status, or an
	ERROR message, is read as a failure too.
	"""
	import json
	if isinstance(body, (bytes, str)):
		try:
			body = json.loads(body or '{}')
		except ValueError:
			body = {}
	body = body or {}
	texts = [str(m.get('text', '')) for m in body.get('messages', []) or []
			 if str(m.get('type', '')).upper() in ('FATAL', 'ERROR')]
	if status >= 400:
		return '; '.join(texts) or 'HTTP %d' % status
	return '; '.join(texts) or None


def failing_rules(rules, run):
	"""
	{(rule key, stanza name): error} of the rules whose test search fails. All tests run in one
	search; when it fails, the set is split in two until each failing rule is found alone, so
	k bad rules among n cost about k log2(n) searches.
	"""
	bad = {}

	def check(chunk):
		if not chunk:
			return
		error = run('| makeresults | ' + ' | '.join(r['test'] for r in chunk))
		if error is None:
			return
		if len(chunk) == 1:
			bad[(chunk[0]['key'], chunk[0]['stanza'])] = error
			return
		check(chunk[:len(chunk) // 2])
		check(chunk[len(chunk) // 2:])

	check(list(rules))
	return bad


def _readable_by_everyone(entry):
	acl = entry.get('acl') or {}
	if str(acl.get('sharing', 'global')) not in ('global', 'system'):
		return False
	read = (acl.get('perms') or {}).get('read')
	return read is None or '*' in read


def lookup_problems(definitions, table_files, collections):
	"""
	{lookup definition: reason} for the lookups a search through `tx` may not be able to run.
	The replay runs each automatic lookup as an explicit `lookup` command in every user's
	search; where raw Splunk skips an automatic lookup it cannot run (with a warning), the
	command fails the search. So a lookup is written only when its definition is shared with
	every app and readable by every role, and its table exists: the CSV file for a file lookup
	(also readable by every role), the collection for a KV store lookup.

	definitions   REST entries of data/transforms/lookups (name, content, acl)
	table_files   REST entries of data/lookup-table-files, all apps
	collections   REST entries of storage/collections/config, all apps
	"""
	files = dict((e.get('name'), e) for e in table_files)
	stores = set(e.get('name') for e in collections)
	out = {}
	for entry in definitions:
		name, content = entry.get('name'), entry.get('content') or {}
		if not _readable_by_everyone(entry):
			out[name] = 'the definition is not shared with every app and readable by every role'
		elif content.get('filename'):
			table = files.get(content.get('filename'))
			if table is None:
				out[name] = 'its file %s does not exist' % content.get('filename')
			elif not _readable_by_everyone(table):
				out[name] = 'its file %s is not readable by every role' % content.get('filename')
		elif str(content.get('external_type', '')).lower() == 'kvstore' or content.get('collection'):
			if content.get('collection') not in stores:
				out[name] = 'its KV store collection %s does not exist' % content.get('collection')
	return out


def _dry_events(sts):
	"""
	The made-up events of a dry run: one expanded event per original sourcetype in `sts`, one
	without tenx_sourcetype, and, when there is a sourcetype, two events of the first that arrived
	whole, one read under the compact sourcetype and one under that sourcetype itself, so the
	blocks for whole events run too. The rewrite's hide flag is on.
	"""
	n = len(sts) + 1
	which = ', '.join('tenx_n==%d, %s' % (i + 1, spl_string(st)) for i, st in enumerate(sts))
	head = ('| makeresults count=%d | streamstats count AS tenx_n | eval tenx_sourcetype=case(%s, true(), null()), '
			'tenx_compact_raw="tenx dry run compact", _raw="tenx dry run", sourcetype="tenx_encoded", '
			'source="tenx_dry_run", host="tenx_dry_run", %s=1' % (n + 2 if sts else n, which or 'false(), null()', HIDE))
	if sts:
		head += (' | eval tenx_sourcetype=if(tenx_n>%d, %s, tenx_sourcetype), tenx_compact_raw=if(tenx_n>%d, '
				 '"tenx dry run whole", tenx_compact_raw), _raw=if(tenx_n>%d, "tenx dry run whole", _raw), '
				 'sourcetype=if(tenx_n==%d, %s, sourcetype)' % (n, spl_string(sts[0]), n, n, n + 2, spl_string(sts[0])))
	return head


def macro_dry_run(replay):
	"""
	A search that runs the whole generated definition on the made-up events of _dry_events(), so
	every block of the macro runs. tenxreplay writes the macro only when this runs cleanly.
	"""
	return '%s | %s | stats count' % (_dry_events(sorted(replay.per_sourcetype)), replay.spl())


def units_dry_run(units):
	"""
	A search that runs the given units ({sourcetype: Replay}) composed as the search rewrite
	composes them (compose_units(), with the rewrite's hide flag on), then `tenx-replay-tags`, on
	the made-up events of _dry_events(), so every block of every unit runs.
	"""
	sts = sorted(units)
	parts = [units[sts[0]].spl()]
	for st in sts[1:]:
		parts += ['eval tenx_rprev=%s' % RST, units[st].spl(), 'eval %s=coalesce(%s, tenx_rprev)' % (RST, RST)]
	parts += ['fields - tenx_rprev'] + list(TAGS_STEPS)
	return '%s | %s | stats count' % (_dry_events(sts), ' | '.join(parts))


def failing_units(units, run, limit=262144):
	"""
	{sourcetype: error} of the units whose dry run fails. Units are run together in searches of
	at most about `limit` characters and REPLAY_MAX_COMMANDS top-level commands; a failing search is
	split in two until each failing unit is found alone.
	"""
	bad = {}

	def check(sts):
		if not sts:
			return
		error = run(units_dry_run(dict((st, units[st]) for st in sts)))
		if error is None:
			return
		if len(sts) == 1:
			bad[sts[0]] = error
			return
		check(sts[:len(sts) // 2])
		check(sts[len(sts) // 2:])

	batch, size, commands = [], 0, 0
	for st in sorted(units):
		n, c = len(units[st].spl()), top_level_commands(units[st].spl()) + 3
		if batch and (size + n > limit or commands + c > REPLAY_MAX_COMMANDS):
			check(batch)
			batch, size, commands = [], 0, 0
		batch.append(st)
		size += n
		commands += c
	check(batch)
	return bad


def shared_globally(entries):
	"""
	(the REST entries of props stanzas shared with every app, the names of those that are not).
	An entry without an acl (the [default] stanza read through properties/) is kept.
	"""
	kept, skipped = [], []
	for entry in entries:
		sharing = str((entry.get('acl') or {}).get('sharing', 'global'))
		(kept if sharing in ('global', 'system') else skipped).append(entry)
	return kept, sorted(e.get('name', '') for e in skipped)
