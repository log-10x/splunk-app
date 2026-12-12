"""
Tenx Alert Compiler Module
==========================

Compiles a human-authored search into native Splunk SPL **once, at save time**, so a
scheduled alert on 10x compact data runs as an ordinary saved search - no browser hook,
no per-run Python proxy.

Why save-time and not dispatch-time
-----------------------------------
The interactive path (tenx_search_hook.js -> /tenx-search) rewrites SPL in the browser
before it is dispatched. An alert is a saved search the scheduler runs server-side, so no
browser is involved and that hook never fires. Splunk exposes no supported pre-dispatch
SPL rewrite hook for the scheduler, and automatic search-time config (props.conf EVAL/LOOKUP)
can deliver decoded *fields* but cannot make plain keyword search match compact `_raw`.
The clean answer is to compile the search once, when the alert is created or updated, and
store the compiled SPL in savedsearches.conf. The scheduler then runs a plain, supported
saved search.

This module is the compile step. The /tenx-alert REST handler (tenx_alert_handler.py), the
Compile Alert view and the recompile pass over existing alerts are built on it.

What it produces
----------------
compile(user_search) returns an AlertCompileResult classifying the search into one of:

- NATIVE:       the search touches 10x-compact data and was compiled to a native
                hash-prefilter + inflate pipeline. This is the common case - an alert over
                a message type or a field. Store `compiled_search`. Flagged needs_review
                when the compile is storable but not fully trustworthy (see below).
- PASSTHROUGH:  the search does not touch compact data; it is stored unchanged.
- RETRYABLE:    a transient DML lookup failure (e.g. a busy indexer) - not a permanent
                problem with the search. Nothing is stored; the save layer should retry
                rather than drop or overwrite a live alert.
- REJECTED:     the search could not be parsed/resolved, or cannot be compiled safely
                (unparseable, or too complex for the builder to modify - see resolve_state
                COMPLEX). Nothing is stored; the caller should
                surface the reason. A search this compiler rejects can still be scheduled
                manually via the `| tenxsearch` generating command (see tenxsearch.py) -
                that path is correct but proxies a nested job and is materially slower, so
                it is a human's call to make, not something this compiler auto-applies.

A NATIVE (or PASSTHROUGH) result is flagged needs_review, rather than rejected outright,
whenever the compile is storable but the compiler cannot fully vouch for it: an empty or
truncated hash prefilter, a string-valued field condition, a search with no hash prefilter
at all (full sourcetype scan, including a search whose every keyword is negated), or a
passthrough that still selects a configured compact source. See AlertCompileResult and
TenxAlertCompiler._compile_native for the exact cases.

Purity / testability
---------------------
The compiler itself holds no Splunk connection. All Splunk coupling lives in the injected
TenxSearchBuilder (its search_manager performs SPL parsing and the DML hash lookup). In
production that manager talks to Splunk; in tests it is a local double backed by the demo
template CSV, so compile() is exercised end to end without a live instance.

See Also
--------
- tenx_search_builder.py: TenxSearchBuilder.build() - the reused compile core.
- tenxsearch.py:          the generating command used for the escape hatch.
- SAVE_TIME_ALERTS.md in the app repository: how compiled alerts work.
"""

import logging

logger = logging.getLogger(__name__)

import re
import fnmatch

from enum import Enum, auto

from tenx_search_builder import ResolvedState


class AlertStrategy(Enum):
	"""How a search was (or could not be) compiled for use as a scheduled alert."""
	NATIVE = auto()        # compiled to a native hash-prefilter + inflate pipeline
	PASSTHROUGH = auto()   # not on compact data - stored unchanged
	RETRYABLE = auto()     # transient failure (e.g. DML lookup timed out) - retry, don't drop
	REJECTED = auto()      # could not parse/resolve, or cannot be compiled safely - do not store


# The review reasons, one code each.
REVIEW_NOT = 'not'
REVIEW_LOOKUP_CUT = 'lookup_cut'
REVIEW_NO_PREFILTER = 'no_prefilter'
REVIEW_NO_KEYWORDS = 'no_keywords'
REVIEW_NO_TEMPLATE = 'no_template'
REVIEW_FIELD_CONDITION = 'field_condition'
REVIEW_NAMES_COMPACT = 'names_compact'
REVIEW_READS_COMPACT = 'reads_compact'

# The reason given when the compile raised; the exception goes to the log only.
COMPILE_FAILED = "the search could not be compiled; the detail is in the app's log"


# Strategies whose compiled_search is safe to persist into savedsearches.conf.
# RETRYABLE and REJECTED are NOT storable: RETRYABLE means "keep the existing alert and retry
# later", REJECTED means "surface the reason and store nothing".
_STORABLE = (AlertStrategy.NATIVE, AlertStrategy.PASSTHROUGH)


class AlertCompileResult:
	"""
	Result of compiling one search for save-time use.

	Attributes
	----------
	strategy : AlertStrategy
	compiled_search : str or None
		The SPL to persist. None only when strategy is REJECTED.
	original_search : str
		The search as the user authored it (kept so the alert can be recompiled later
		when new templates arrive, and so the UI can show the human original).
	state : ResolvedState or None
		The underlying resolution state, for logging/debugging.
	needs_review : bool
		True when a human should confirm before the compiled search is applied - the escape
		hatch is slower, and some searches are stored/flagged despite the builder not being
		able to compile them with full confidence.
	reason : str or None
		Human-readable explanation, set whenever the outcome is not a clean compile.
	review_codes : tuple of str
		One code per review reason (the REVIEW_* constants), sorted: what a confirmation covers
		(tenx_alert_persist.confirmation).
	replayed : bool
		True when every compiled search in compiled_search runs the field replay of a covered original
		sourcetype (tenx_search_builder.BuildResult.replayed).
	"""
	def __init__(self, strategy, compiled_search, original_search, state=None, needs_review=False, reason=None,
				 review_codes=(), replayed=False):
		self.strategy = strategy
		self.compiled_search = compiled_search
		self.original_search = original_search
		self.state = state
		self.needs_review = needs_review
		self.reason = reason
		self.review_codes = tuple(sorted(set(review_codes)))
		self.replayed = replayed
		# build: the builder's BuildResult it was classified from, None when the builder did not return one.
		self.build = None

	@property
	def storable(self):
		"""Whether compiled_search is safe to write into a saved search."""
		return self.strategy in _STORABLE

	def __repr__(self):
		return "AlertCompileResult(strategy={}, storable={}, needs_review={}, reason={!r})".format(
			self.strategy.name, self.storable, self.needs_review, self.reason)


def _normalize_native(resolved_search):
	"""
	Normalizes a natively-compiled search into a saved-search value.

	The builder joins commands with a leading ' | ', so its output begins with '| search ...'.
	Splunk puts `search ` in front of a saved search's text when it dispatches it (the scheduler,
	and the saved search's dispatch endpoint), unless the text begins with a pipe. So the first
	`search` command is written as its bare terms: kept as 'search ...', the job ran
	'search search ...', the word "search" became a term every event had to hold, and the alert
	found nothing (Splunk 9.4.15, 10.4.3 and 10.6.0.5: 0 events where `tx` found 50). Strip the
	leading pipe and the command only when the first command is the `search` command, matched as a
	whole token (followed by whitespace, '(' or end), so a leading-pipe generating command whose
	name merely starts with "search" (e.g. `searchtxn`) is never corrupted; a `search` with no
	terms keeps its pipe. Inner '| search' re-narrow clauses are left untouched.
	"""
	stripped = resolved_search.strip()

	if stripped.startswith('|'):
		remainder = stripped[1:].lstrip()
		match = re.match(r'search(?=\s|\(|$)\s*', remainder, re.IGNORECASE)

		if match:
			terms = remainder[match.end():]

			if terms and not terms.startswith('|'):
				return terms

	return stripped


# Specifier assignments of the form `sourcetype=<value>` / `source=<value>` (quoted or not).
# Only a real '=' (not '!=', '<=', '>=') is captured, so exclusions are not treated as targeting.
_SPECIFIER_RE = re.compile(r'(?<![!<>])\b(?:sourcetype|source)\s*=\s*(?:"([^"]*)"|([^\s"()]+))', re.IGNORECASE)


def _specifier_values(original_search):
	"""Returns the sourcetype/source values a search selects on (may contain glob chars)."""
	return [quoted or unquoted for quoted, unquoted in _SPECIFIER_RE.findall(original_search or '')]


def _referenced_tenx_sources(original_search, tenx_config):
	"""
	Returns the configured 10x sourcetypes/sources a search selects on.

	Safety net: the builder silently passes a search through unchanged when it cannot
	confidently determine that the search targets compact data (an ambiguous
	'sourcetype=a OR sourcetype=b', a wildcard 'sourcetype=tenx_*', or a shape its grammar
	cannot fully parse). For an alert that is dangerous - it would run un-inflated against
	compact events. When such a passthrough still selects a known compact sourcetype/source,
	we flag it for review rather than storing it blind.

	Matching is glob-aware and case-insensitive: a configured compact name is flagged when the
	value the user selected on equals it OR is a glob that matches it (so 'sourcetype=tenx_*'
	flags 'tenx_encoded'). It over-flags rather than under-flags - the safe bias for alerts.
	"""
	if not original_search or not tenx_config:
		return []

	values = [value.lower() for value in _specifier_values(original_search)]

	if not values:
		return []

	configured = list(tenx_config.get('tenx_source_types') or []) + list(tenx_config.get('tenx_sources') or [])

	matched = set()

	for name in configured:
		if not name:
			continue

		low = name.lower()

		for value in values:
			# exact, or the user's (possibly wildcarded) value matches the configured name
			if value == low or fnmatch.fnmatch(low, value):
				matched.add(name)
				break

	return sorted(matched)


# The `NOT` boolean operator is uppercase in SPL; a lowercase "not" or a quoted "NOT" is a term.
_NOT_RE = re.compile(r'\bNOT\b')


def _has_negation(original_search):
	"""
	Whether a search uses the `NOT` boolean operator outside quotes.

	The builder keeps negation and applies it after expansion, where the words are back, so
	a negated alert compiles correctly. What it cannot do is use the exclusion to narrow the
	compact events first (the prefilter is a superset, and the complement of a superset is
	not one), so the compiled alert scans wider than the positive form would. Flagged for
	review on that account. Quoted spans are removed first so a literal "NOT" inside a
	phrase is not mistaken for the operator.
	"""
	if not original_search:
		return False

	unquoted = re.sub(r'"[^"]*"', ' ', original_search)

	return bool(_NOT_RE.search(unquoted))



class TenxAlertCompiler:
	"""
	Compiles human-authored searches into save-time alert SPL.

	Holds a TenxSearchBuilder (which owns all Splunk coupling via its search_manager). The
	compiler adds only the save-time policy on top of the builder's resolution.
	"""
	def __init__(self, builder):
		self.builder = builder
		# What it compiles is stored as a saved search, whose text Splunk token-substitutes on
		# dispatch: the builder writes each `$` of a template hash as `$$` (hash_predicate).
		try:
			builder.saved_search = True
		except AttributeError:
			pass

	def compile(self, user_search, app=None):
		"""
		Compiles user_search for use as a scheduled alert. `app`: the app the alert lives in, whose
		namespace the search is parsed in, so its macros are the ones the alert runs with.

		Returns an AlertCompileResult. Never raises: a compiler-internal failure is reported
		as a REJECTED result rather than propagated, so a bad single alert can't abort a
		bulk migration.
		"""
		original = (user_search or "").strip()

		if not original:
			return AlertCompileResult(
				AlertStrategy.REJECTED, None, user_search or "",
				reason="empty search")

		try:
			result = self.builder.build(original, app) if app else self.builder.build(original)
		except Exception as e:
			logger.warning("Alert compile failed for {!r} - {!r}.".format(original, e), exc_info=1)
			return AlertCompileResult(AlertStrategy.REJECTED, None, original, reason=COMPILE_FAILED)

		compiled = self._classify(original, result)
		compiled.build = result
		return compiled

	def _classify(self, original, result):
		"""The AlertCompileResult of a search the builder built (see compile)."""
		state = result.state

		if state == ResolvedState.SUCCESS:
			if result.engaged or result.nested_engaged:
				return self._compile_native(original, result)

			return self._compile_passthrough(original, result)

		if state == ResolvedState.COMPLEX:
			# Do not auto-fall-back to `| tx`: it re-runs the same builder logic on
			# the same search, so a shape too complex for this compiler is generally too
			# complex for that command too, and it carries its own cost (a nested proxied
			# job, no streaming). Surface the reason; a human can still choose to schedule
			# `| tx <search>` manually, understanding that trade-off.
			return AlertCompileResult(
				AlertStrategy.REJECTED, None, original, state,
				reason=("search is too complex to compile into a native saved search; "
						"rewrite it, or schedule it manually via the `| tx` "
						"generating command (correct, and slower: it proxies a nested job)"))

		# A transient DML lookup failure is not a permanent problem with the search: the save
		# layer should retry rather than drop or overwrite a live alert.
		if state == ResolvedState.FAILURE and result.retryable:
			return AlertCompileResult(
				AlertStrategy.RETRYABLE, None, original, state,
				reason="template lookup failed (transient); retry, and keep the existing alert")

		# FAILURE (unparseable), PENDING or anything unexpected: do not persist a broken search.
		# When splunkd itself refused to parse it, its own words are the reason.
		return AlertCompileResult(
			AlertStrategy.REJECTED, None, original, state,
			reason=getattr(result, 'parse_error', None) or "could not resolve search (state {})".format(
				state.name if state is not None else "unknown"))

	def _compile_native(self, original, result):
		"""
		Builds a NATIVE result for a search that engaged 10x compilation, guarding constructs
		the builder mis-handles (or under-informs about) on compact data.

		Everything the builder cannot fully vouch for is NATIVE + needs_review: the compile
		is genuinely storable, but a human should confirm it before scheduling.
		"""
		compiled = _normalize_native(result.resolved)
		replayed = bool(getattr(result, 'replayed', False))
		review_reasons = []
		codes = []

		if _has_negation(original):
			codes.append(REVIEW_NOT)
			# Correct, and wider than it looks: the exclusion is applied after expansion, so
			# it does not narrow the compact events the way the positive terms do.
			review_reasons.append(
				"this alert uses NOT; the exclusion is applied after expansion, so the compact "
				"events are prefiltered by the positive terms only and the search scans wider "
				"than the same alert without the exclusion")

		if result.dml_truncated:
			codes.append(REVIEW_LOOKUP_CUT)
			# The builder leaves a keyword whose lookup was cut short out of the prefilter
			# entirely (a cut hash list can be relied on neither way), so the compiled search
			# is correct and wider than it could be.
			review_reasons.append(
				"the template lookup for at least one keyword was cut short (it ran out of time, "
				"or matched more message types than can be fetched); that keyword is left out of "
				"the prefilter, so the compiled search is correct but scans wider. Compiling again "
				"on a less busy instance may restore it")

		# The prefilter reasons are about the leading search, which runs as written when only a search nested
		# after it reads compact events.
		if result.engaged:
			review_reasons.extend(self._prefilter_reasons(result, codes))

		# Field conditions filter post-inflate on the fields the decoded text gets from the event's
		# own extraction (key=value pairs and JSON) and, for XML text, from spath. That works, but
		# it depends on the decoded events actually carrying these as extractable fields: a field
		# that only a field alias, calculated field or lookup of the original sourcetype gives is
		# not there, and the alert would silently never fire. Flag for a human to confirm against
		# real data rather than certifying it clean.
		if result.field_terms:
			codes.append(REVIEW_FIELD_CONDITION)
			review_reasons.append(
				"filters on field condition(s) {} using the fields extracted from the decoded event "
				"text (key=value pairs, JSON, XML paths); confirm the decoded events carry them, "
				"or the alert will not fire".format(", ".join(result.field_terms)))

		if review_reasons:
			return AlertCompileResult(
				AlertStrategy.NATIVE, compiled, original, result.state,
				needs_review=True, reason="; ".join(review_reasons), review_codes=codes, replayed=replayed)

		return AlertCompileResult(AlertStrategy.NATIVE, compiled, original, result.state, replayed=replayed)

	@staticmethod
	def _prefilter_reasons(result, codes):
		"""The review reasons about the leading search's prefilter; their codes are added to `codes`."""
		if result.no_prefilter:
			codes.append(REVIEW_NO_PREFILTER)
			return ["none of this alert's keywords restricts the compact events (each is negated, "
				"could be text printed from a timestamp, or its template lookup was cut short), so the compiled search scans the entire "
				"compact sourcetype on every run and applies the keywords after expansion"]

		if not result.has_search_terms:
			# No keyword search terms at all (a field-only search like 'status=500', or no
			# filter beyond sourcetype) means no DML probe ever ran, so the compiled search
			# carries no hash prefilter - it scans the entire compact sourcetype every run.
			codes.append(REVIEW_NO_KEYWORDS)
			return ["this alert has no keyword search terms, so the compiled search has no hash "
				"prefilter and scans the entire compact sourcetype on every run"]

		if result.no_dml_results:
			codes.append(REVIEW_NO_TEMPLATE)
			return ["no message type currently matches these terms; this alert will only fire "
				"if a term appears as a variable value, not as template text. Confirm "
				"that is the intent, or recompile once a matching template exists"]

		return []

	def _compile_passthrough(self, original, result):
		"""
		Builds a PASSTHROUGH result for a search that resolved cleanly without engaging 10x.

		Usually that means the search doesn't target compact data and needs no rewriting - store
		what the user wrote. But the builder also passes a search through when it CANNOT
		confidently tell it targets compact data; if such a passthrough still selects a
		configured compact sourcetype/source, flag it rather than storing an alert that would run
		un-inflated.
		"""
		config = getattr(self.builder, 'tenx_config', None)
		referenced = _referenced_tenx_sources(original, config)

		if referenced:
			return AlertCompileResult(
				AlertStrategy.PASSTHROUGH, original, original, result.state,
				needs_review=True, review_codes=(REVIEW_NAMES_COMPACT,),
				reason=("search selects compact sourcetype/source {} but could not be compiled "
						"for expansion (too ambiguous to resolve safely); review before scheduling "
						"- it would otherwise alert on un-inflated compact events").format(
							", ".join(referenced)))

		# Names no sourcetype or source: an alert over an index holding compact events would read
		# their compact text on every run. Flagged the same way when the probe finds any.
		import tenx_search_builder
		probe, message = tenx_search_builder.compact_probe(result, config)
		manager = getattr(self.builder, 'search_manager', None)
		if probe is not None and hasattr(manager, 'run_probe'):
			rows = manager.run_probe(probe, '0', 'now')
			if rows:
				return AlertCompileResult(
					AlertStrategy.PASSTHROUGH, original, original, result.state,
					needs_review=True, reason=message(rows, refused=False), review_codes=(REVIEW_READS_COMPACT,))

		return AlertCompileResult(AlertStrategy.PASSTHROUGH, original, original, result.state)
