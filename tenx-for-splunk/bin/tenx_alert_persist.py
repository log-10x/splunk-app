"""
Tenx Alert Persist Module
=========================

Pure decision logic for the /tenx-alert save-time compile handler: given an
AlertCompileResult (from tenx_alert_compiler) and the caller's intent, decide what the
handler should do - apply the compiled search to a saved search, return a candidate for a
human to confirm, ask the caller to retry, or reject.

This module holds NO Splunk connection and imports nothing from splunk.* - all Splunk I/O
(reading the request, writing saved/searches) lives in tenx_alert_handler. Keeping the
decision logic here means it is unit-testable offline, exactly like the compiler itself.

Actions
-------
- APPLY:  the compiled search is storable and either clean or the caller confirmed a
          needs_review candidate, in this request or earlier for the same search and review reasons
          (CONFIRMED_REVIEW_KEY). The handler should write it to saved/searches.
- REVIEW: storable but needs_review and the caller did not confirm. The handler returns the
          candidate WITHOUT writing it, so a human can confirm first.
- RETRY:  a transient DML failure (RETRYABLE). The handler keeps the existing alert and the
          caller should retry the compile later - do NOT overwrite a live alert.
- REJECT: the search could not be compiled safely (REJECTED). Nothing is written; the reason
          is surfaced.

See Also
--------
- tenx_alert_compiler.py: produces the AlertCompileResult this module dispatches on.
- tenx_alert_handler.py:  the REST handler that performs the actual saved/searches write.
- SAVE_TIME_ALERTS.md in the app repository: how compiled alerts work.
"""

import hashlib
import re

from tenx_alert_compiler import (AlertStrategy, REVIEW_NOT, REVIEW_LOOKUP_CUT, REVIEW_NO_PREFILTER, REVIEW_NO_KEYWORDS,
	REVIEW_NO_TEMPLATE, REVIEW_FIELD_CONDITION)


# A saved search that decodes at runtime through one of the app's generating commands:
#   | tenxsearch searchstring="<search>" [| <rest of the pipeline>]
#   | tx <search> [| <rest of the pipeline>]
# The search with the rest of its pipeline is the human search; recompiling it migrates the
# saved search from the per-run command to a native compiled saved search.
_TENXSEARCH_RE = re.compile(
	r'\A\s*\|\s*tenxsearch\s+searchstring\s*=\s*"((?:[^"\\]|\\.)*)"\s*(\|.*)?\Z',
	re.IGNORECASE | re.DOTALL)
_TX_RE = re.compile(r'\A\s*\|\s*tx\s+(.*\S)\s*\Z', re.IGNORECASE | re.DOTALL)


def _command_search(search):
	"""
	The human search of a saved search written with `| tenxsearch` or `| tx`, or None.
	"""
	search = search or ''

	match = _TENXSEARCH_RE.match(search)

	if match:
		# unescape the SPL string literal: \" -> " and \\ -> \
		human = match.group(1).replace('\\"', '"').replace('\\\\', '\\')
		rest = (match.group(2) or '').strip()

		return human + ' ' + rest if rest else human

	match = _TX_RE.match(search)

	return match.group(1) if match else None


# Handler-control form keys that must NOT be forwarded as saved-search attributes.
# `search` is replaced by the compiled SPL; `name` is the target stanza; `confirm` gates
# needs_review application; `action` selects recompile vs compile; `app`/`owner` name the namespace
# the saved search is written in; `method`/`output_mode` are transport, not alert config.
CONTROL_KEYS = frozenset(['search', 'name', 'confirm', 'action', 'method', 'output_mode', 'app', 'owner'])

# The saved-search attribute under which we stash the human-authored original, so the alert
# can be recompiled later (when new templates arrive) and the UI can show what the user typed.
ORIGINAL_SEARCH_KEY = 'tenx_original_search'

# A fingerprint of the compiled SPL we last wrote into this alert's `search`. The recompile pass
# uses it to tell its own output apart from an operator's manual edit: if the live `search` no
# longer equals this fingerprint, a human changed it, and recompile must NOT overwrite that.
COMPILED_SEARCH_KEY = 'tenx_compiled_search'

# The review its owner confirmed for this alert: the search it was compiled from and the review
# codes of that compile (confirmation). A recompile of the same search whose review codes are among
# them is applied; a new code waits for the owner to confirm again.
CONFIRMED_REVIEW_KEY = 'tenx_confirmed_review'

# Set on a saved search by the Compile Scheduled Searches pass (tenx_compile_pass): AUTO_APPLIED when the pass
# compiled it, AUTO_OFF when the pass leaves it as written (set by its restore, or by a person).
AUTO_COMPILE_KEY = 'tenx_auto_compile'
AUTO_APPLIED = 'applied'
AUTO_OFF = 'off'

# Set by the same pass: the text_digest of the search the saved search's app ships for it (the `search` of its
# stanza in the app's default/savedsearches.conf) when the pass compiled it, empty when the app ships none.
SHIPPED_KEY = 'tenx_shipped_search'

# The review codes the pass applies without a person. Each names a cost of a compile that returns the events
# the search returns: an exclusion, a cut lookup or a missing keyword makes the compiled search read more compact
# events, and a word no template carries is matched as a variable value until a template carries it.
AUTO_CODES = frozenset([REVIEW_NOT, REVIEW_LOOKUP_CUT, REVIEW_NO_PREFILTER, REVIEW_NO_KEYWORDS, REVIEW_NO_TEMPLATE])
# A field condition depends on the expanded event carrying the field. The pass applies it only where the compiled
# search runs the field replay, which gives the expanded event the extractions, aliases, calculated fields and
# lookups of its original sourcetype; without it, a field only those rules give is absent and the search finds
# nothing. A PASSTHROUGH that names or reads compact events (names_compact, reads_compact) would run on the
# compact text, and is never applied by the pass.
AUTO_REPLAYED_CODES = frozenset([REVIEW_FIELD_CONDITION])


def auto_applicable(result):
	"""Whether the Compile Scheduled Searches pass may apply a storable result without a person (see AUTO_CODES)."""
	if not result.storable:
		return False
	if not result.needs_review:
		return True
	codes = set(result.review_codes)
	allowed = AUTO_CODES | (AUTO_REPLAYED_CODES if getattr(result, 'replayed', False) else frozenset())
	return bool(codes) and codes <= allowed


# Action constants (plain strings so payloads/logs are readable and tests are obvious).
APPLY = 'apply'
REVIEW = 'review'
RETRY = 'retry'
REJECT = 'reject'


class PersistDecision:
	"""
	What the handler should do with a compile result.

	Attributes
	----------
	action : str
		One of APPLY / REVIEW / RETRY / REJECT.
	status : int
		The HTTP status the handler should return.
	applied : bool
		Whether the compiled search will be written to a saved search.
	payload : dict
		The JSON body the handler returns to the caller.
	"""
	def __init__(self, action, status, applied, payload):
		self.action = action
		self.status = status
		self.applied = applied
		self.payload = payload

	def __repr__(self):
		return "PersistDecision(action={!r}, status={}, applied={})".format(
			self.action, self.status, self.applied)


def _base_payload(result):
	"""The result fields every response echoes back, so callers/UI can render the outcome."""
	return {
		'strategy': result.strategy.name,
		'storable': result.storable,
		'needs_review': result.needs_review,
		'reason': result.reason,
		'compiled_search': result.compiled_search,
		'original_search': result.original_search,
	}


def _search_digest(original_search):
	return hashlib.sha256((original_search or '').strip().encode('utf-8')).hexdigest()[:16]


def confirmation(result):
	"""The CONFIRMED_REVIEW_KEY value for a confirmed needs_review result: '<search digest>:<codes>'."""
	return '%s:%s' % (_search_digest(result.original_search), ','.join(result.review_codes))


def confirmed_codes(value, original_search):
	"""The review codes `value` (a CONFIRMED_REVIEW_KEY value) confirmed for this search, or None."""
	digest, _, codes = (value or '').strip().partition(':')
	if not digest or digest != _search_digest(original_search):
		return None
	return frozenset(c for c in codes.split(',') if c)


def decide(result, confirm=False, confirmed=None):
	"""
	Decide what to do with a compile result.

	confirm=True means the caller has already seen a needs_review candidate and wants it
	applied anyway (the "Confirm and save" button on the Alerts page). It has no effect on a clean
	compile (already applied) or on RETRYABLE/REJECTED (never applied).

	confirmed: the review codes confirmed earlier for this search (confirmed_codes), or None. A
	needs_review result whose codes are all among them is applied as if confirmed in this request.

	Returns a PersistDecision. Only action == APPLY should trigger a saved/searches write;
	for every other action the handler writes nothing.
	"""
	if result.strategy == AlertStrategy.REJECTED:
		payload = _base_payload(result)
		payload['applied'] = False
		# 422: the request was well-formed but the search cannot be compiled into a
		# schedulable alert. The caller surfaces reason (and may fall back to | tenxsearch).
		return PersistDecision(REJECT, 422, False, payload)

	if result.strategy == AlertStrategy.RETRYABLE:
		payload = _base_payload(result)
		payload['applied'] = False
		# 503: transient - keep the existing alert untouched and retry later.
		return PersistDecision(RETRY, 503, False, payload)

	# From here the result is storable (NATIVE or PASSTHROUGH).
	codes = set(getattr(result, 'review_codes', ()) or ())
	if result.needs_review and not confirm and confirmed is not None and codes and codes <= set(confirmed):
		confirm = True

	if result.needs_review and not confirm:
		payload = _base_payload(result)
		payload['applied'] = False
		# 200: a valid candidate is returned, but NOT written - a human confirms first.
		return PersistDecision(REVIEW, 200, False, payload)

	payload = _base_payload(result)
	payload['applied'] = True
	return PersistDecision(APPLY, 200, True, payload)


def build_saved_search_data(form, result):
	"""
	Build the form data for the saved/searches write from the caller's request form and the
	compile result.

	Every non-control key the caller sent (cron_schedule, alert_type, actions,
	dispatch.earliest_time, ...) is forwarded verbatim as a saved-search attribute, so the
	handler is agnostic to the exact alert schema. `search` is set to the COMPILED SPL.

	The 10x metadata (human original + compiled fingerprint) is NOT included here: the
	saved/searches EAI endpoint rejects unknown arguments ("Argument ... is not supported by
	this handler"), so it is written separately as raw stanza keys via configs/conf-savedsearches
	(see build_tenx_metadata and the handler's write_tenx_metadata). `name` is likewise excluded -
	it identifies the stanza (URL for update / added by the handler for create), not an attribute.
	"""
	data = {}

	for key, value in form.items():
		if key in CONTROL_KEYS:
			continue
		data[key] = value

	data['search'] = result.compiled_search

	return data


def build_tenx_metadata(original_search, compiled_search, confirmed=None, auto=None, shipped=None):
	"""
	The payload that stashes the alert's 10x metadata: the human-authored original (for
	recompilation and UI display) and a fingerprint of the compiled SPL we wrote (for drift
	detection). Written via configs/conf-savedsearches - a raw conf write that accepts arbitrary
	stanza keys, because the saved/searches EAI endpoint rejects unknown arguments. Both keys
	read back on the saved-search content, so the recompile pass can recover them. confirmed, when
	given, is written as CONFIRMED_REVIEW_KEY ('' clears it), auto as AUTO_COMPILE_KEY and shipped as SHIPPED_KEY.
	"""
	data = {ORIGINAL_SEARCH_KEY: original_search, COMPILED_SEARCH_KEY: compiled_search}
	if confirmed is not None:
		data[CONFIRMED_REVIEW_KEY] = confirmed
	if auto is not None:
		data[AUTO_COMPILE_KEY] = auto
	if shipped is not None:
		data[SHIPPED_KEY] = shipped
	return data


def text_digest(search):
	"""A digest of a search's text with its white space runs taken as one space (SHIPPED_KEY)."""
	return hashlib.sha256(' '.join((search or '').split()).encode('utf-8')).hexdigest()[:16]


def written_as_shipped(saved_search):
	"""Whether the live search is the shipped text SHIPPED_KEY records, as written."""
	recorded = (saved_search.get(SHIPPED_KEY) or '').strip()
	return bool(recorded) and text_digest(saved_search.get('search')) == recorded


def shipped_update(saved_search, shipped):
	"""
	The new text `shipped` its app now ships for a search the Compile Scheduled Searches pass compiled, or None.
	A text is new when it differs from the one SHIPPED_KEY records, and the saved search is either the compile of
	that recorded text, unedited, or that text as written; a search a person edited keeps the person's text.
	"""
	recorded = (saved_search.get(SHIPPED_KEY) or '').strip()
	if ((saved_search.get(AUTO_COMPILE_KEY) or '').strip() != AUTO_APPLIED or not recorded
			or not (shipped or '').strip() or text_digest(shipped) == recorded):
		return None
	compiled_from_it = not is_drifted(saved_search) and text_digest(saved_search.get(ORIGINAL_SEARCH_KEY)) == recorded
	return shipped if compiled_from_it or written_as_shipped(saved_search) else None


def restored_update(saved_search, shipped):
	"""
	The new text `shipped` its app now ships for a search the pass's restore put back as shipped (AUTO_OFF, with
	SHIPPED_KEY), or None: when it differs from the recorded text and the live search is still that text.
	"""
	recorded = (saved_search.get(SHIPPED_KEY) or '').strip()
	if ((saved_search.get(AUTO_COMPILE_KEY) or '').strip() != AUTO_OFF or not (shipped or '').strip()
			or text_digest(shipped) == recorded or not written_as_shipped(saved_search)):
		return None
	return shipped


def is_drifted(saved_search):
	"""
	Whether an operator has manually edited a previously-compiled alert's search away from what
	the compiler last wrote.

	True only when there IS a stored compiled fingerprint and the live search differs from it -
	i.e. a human changed a search we own. A legacy `| tenxsearch` alert (no fingerprint yet) is
	NOT drift: it has never been compiled, so the recompile pass should migrate it. Recompile
	must skip a drifted alert rather than clobber the human's edit.
	"""
	fingerprint = (saved_search.get(COMPILED_SEARCH_KEY) or '').strip()
	return bool(fingerprint) and (saved_search.get('search') or '') != fingerprint


# The first `search` command as versions before 1.2.2 stored it, followed by the search's terms.
_LEADING_SEARCH_RE = re.compile(r'search(?=\s|\(|$)\s*', re.IGNORECASE)


def repaired_search(saved_search):
	"""
	The stored search of an alert this app compiled before 1.2.2, in the form that runs, or None.

	Those versions stored a native compile as 'search <terms> | ...'. Splunk puts `search ` in
	front of a saved search's text when it runs it (the scheduler and the saved search's dispatch
	endpoint), so the job ran 'search search <terms> ...', the word "search" became a term every
	event had to hold, and the alert found nothing (Splunk 9.4.15, 10.4.3 and 10.6.0.5). The form
	that runs is the same text without that first `search`, which is what the compiler now writes.
	Only an alert the compiler wrote and nobody edited since (its search equals the stored
	fingerprint) is repaired; an alert whose first command is not `search`, or a `search` with no
	terms, is left as it is.
	"""
	fingerprint = (saved_search.get(COMPILED_SEARCH_KEY) or '').strip()
	live = (saved_search.get('search') or '').strip()

	if not fingerprint or live != fingerprint:
		return None

	match = _LEADING_SEARCH_RE.match(live)

	if not match:
		return None

	terms = live[match.end():]

	if not terms or terms.startswith('|'):
		return None

	return terms


def recompile_source(saved_search):
	"""
	Given a saved-search stanza (a dict with at least 'search', and optionally the stored
	ORIGINAL_SEARCH_KEY), return the human-authored search the recompile pass should re-compile,
	or None if this saved search is not one the alert compiler manages.

	Two managed shapes, in priority order:
	- A stored `tenx_original_search`: a search /tenx-alert already compiled. Recompiling it
	  picks up template hashes that appeared since it was saved (a better hash prefilter), or the
	  output of an updated builder.
	- A `| tenxsearch searchstring="..."` or `| tx ...` saved search: the search with the rest
	  of its pipeline is the human search; recompiling migrates it from the per-run generating
	  command to a native compiled saved search.

	A stored original wins over a tenxsearch match (an already-migrated alert keeps its original
	as the source of truth even if its compiled body still mentions tenxsearch for some reason).
	"""
	original = (saved_search.get(ORIGINAL_SEARCH_KEY) or '').strip()

	if original:
		return original

	return _command_search(saved_search.get('search'))


def is_legacy_tenxsearch(saved_search):
	"""
	Whether a saved search is a `| tenxsearch` or `| tx` alert with no stored original yet -
	i.e. recompiling it is a migration (proxy -> native), not a refresh of an existing compile.
	"""
	return (not (saved_search.get(ORIGINAL_SEARCH_KEY) or '').strip()
		and _command_search(saved_search.get('search')) is not None)
