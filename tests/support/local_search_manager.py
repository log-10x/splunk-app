"""
Offline test doubles for the Splunk-coupled parts of the 10x search path.

The alert compiler reuses TenxSearchBuilder, whose search_manager makes two Splunk
round-trips: parsing SPL into a command list, and looking up template hashes in the DML
store. These doubles reproduce both locally so the compiler can be tested end to end
without a live Splunk instance.

LocalSplParser.parse_search_string
    Mimics /services/search/parser for the single-search + simple-pipeline shapes that
    alerts use. It splits on top-level pipes (respecting quotes and bracket depth) and
    returns command dicts shaped like the endpoint's output. It does NOT split subsearches
    out of the leading search command the way Splunk's parser does - subsearches need the
    real endpoint - so tests here avoid them.

CsvTemplateStore / LocalSearchManager.run_dml_search
    Reproduce `search sourcetype=tenx_dml_pure <words>` against a set of templates. The
    searchable "pure" line is built with the app's own TenxDMLBuilder, so what we match
    against is exactly what Splunk would index. dml_search is the user's own conjunction
    (space-separated terms, implicit AND - matching what TenxSearchCommand.resolve() sends
    the DML probe since the OR-vs-AND fix), so a hash matches only when ALL given words are
    present as whole tokens - lenient relative to Splunk's segment tokenizer, but
    deterministic and sufficient for asserting which hashes a search resolves to.
"""
import csv
import re

import tenx_consts
import tenx_dml_builder


def split_pipes(spl):
	"""
	Splits an SPL string on top-level '|' separators.

	Ignores pipes inside double-quoted strings and inside '[...]' subsearch brackets, and
	honours backslash escaping inside quotes. Returns the stripped, non-empty segments.
	"""
	parts = []
	buf = []
	depth = 0
	in_quote = False
	escaped = False

	for ch in spl:
		if escaped:
			buf.append(ch)
			escaped = False
			continue

		if ch == '\\':
			buf.append(ch)
			escaped = True
			continue

		if ch == '"':
			in_quote = not in_quote
			buf.append(ch)
			continue

		if not in_quote and ch == '[':
			depth += 1
			buf.append(ch)
			continue

		if not in_quote and ch == ']':
			depth = max(0, depth - 1)
			buf.append(ch)
			continue

		if not in_quote and ch == '|' and depth == 0:
			parts.append(''.join(buf))
			buf = []
			continue

		buf.append(ch)

	parts.append(''.join(buf))

	return [part.strip() for part in parts if part.strip()]


class LocalSplParser:
	"""Local stand-in for TenxSearchManager.parse_search_string."""

	# {app or None for every app: {macro name: definition}}: the macros parse_search_string expands, as
	# splunkd's parser expands the ones the namespace it is called in can see. A call to a macro with no
	# definition is left as written, or with strict_macros fails the parse the way splunkd refuses it.
	macros = {}
	strict_macros = False
	last_parse_error = None

	def expand(self, search, app=None):
		definitions = dict(self.macros.get(None, {}))
		definitions.update(self.macros.get(app, {}) if app else {})
		missing = []

		def one(match):
			if match.group(1) in definitions:
				return definitions[match.group(1)]
			missing.append(match.group(1))
			return match.group(0)

		for _ in range(5):
			# Quoted text is left alone, as splunkd leaves the macro calls in a map command's search="...".
			expanded = re.sub(r'"(?:\\.|[^"\\])*"|`([^`]+)`', lambda m: one(m) if m.group(1) else m.group(0), search)
			if expanded == search:
				break
			search = expanded

		return search, missing

	def parse_search_string(self, search, parse_only=False, app=None):
		search, missing = self.expand(search, app)

		if missing and self.strict_macros:
			self.last_parse_error = "The search specifies a macro '%s' that cannot be found." % missing[0]
			return None

		commands = []

		for part in split_pipes(search):
			tokens = part.split(None, 1)

			if not tokens:
				continue

			name = tokens[0].lower()
			rawargs = tokens[1] if len(tokens) > 1 else ''

			command = {'command': name, 'rawargs': rawargs, 'args': {}}

			if name == 'search':
				# Splunk returns the search body under args.search as a list the builder
				# concatenates; a single element preserving the full body is compatible for
				# non-subsearch inputs.
				command['args'] = {'search': [rawargs]}

			commands.append(command)

		return {'commands': commands}


class CsvTemplateStore:
	"""
	A DML template store backed by (hash, pattern) pairs, matching the way Splunk's
	tenx_dml_pure sourcetype answers keyword searches.
	"""

	def __init__(self, templates, timestamp_placeholder=None, variable_separator=None):
		config = tenx_consts.DEFAULT_CONFIG

		builder = tenx_dml_builder.TenxDMLBuilder(
			timestamp_placeholder=timestamp_placeholder or config['timestamp_placeholder'],
			variable_separator=variable_separator or config['variable_separator'])

		# Pre-build the searchable "pure" line for each template and tokenize it, approximating
		# Splunk's segment-based keyword matching (whole tokens, not substrings, so a search for
		# "count" does not match a template containing "account").
		self._token_sets = [
			(pattern_hash, self._tokenize(builder.build_pure_dml_line(pattern_hash, pattern)))
			for pattern_hash, pattern in templates
		]

	@staticmethod
	def _tokenize(text):
		return set(token for token in re.split(r'[^a-z0-9]+', text.lower()) if token)

	@staticmethod
	def _word_matches(word, tokens):
		if word.endswith('*'):
			prefix = word[:-1]
			return True if not prefix else any(token.startswith(prefix) for token in tokens)

		return word in tokens

	@classmethod
	def from_csv(cls, path):
		"""Loads templates from a demo/export CSV (columns _KEY/pattern_hash and pattern)."""
		templates = []

		# utf-8-sig strips a leading BOM if the export has one.
		with open(path, newline='', encoding='utf-8-sig') as handle:
			reader = csv.DictReader(handle)

			for row in reader:
				pattern_hash = row.get('_KEY') or row.get('pattern_hash')
				pattern = row.get('pattern', '')

				if pattern_hash:
					templates.append((pattern_hash, pattern))

		return cls(templates)

	def matching_hashes(self, dml_search):
		"""
		Returns the hashes whose pure line contains ALL the given words as tokens (AND
		semantics, matching Splunk's implicit AND for space-separated search terms).

		dml_search is the user's own conjunction, as sent by TenxSearchCommand.resolve().

		Scope: this double models implicit-AND multi-word conjunctions only. It does not
		recognize bare AND/OR/NOT as SPL boolean operators - real Splunk would, but here
		"payment OR failed" is treated as three required literal tokens ("payment", "or",
		"failed"), not a disjunction. Don't assert hash-set content against this double for
		a search containing an explicit boolean keyword.
		"""
		words = [word.strip('"').strip().lower() for word in dml_search.split() if word.strip('"').strip()]

		if not words:
			return []

		hits = [pattern_hash for pattern_hash, tokens in self._token_sets
				if all(self._word_matches(word, tokens) for word in words)]

		return sorted(set(hits))


class LocalSearchManager(LocalSplParser):
	"""
	Drop-in TenxSearchManager for the compiler tests.

	Provides the two methods TenxSearchBuilder needs off a search_manager for the
	non-subsearch path: parse_search_string (from LocalSplParser) and run_dml_search.
	"""

	def __init__(self, template_store, fail_dml=False, truncate_dml=False, timestamp_formats=()):
		self.store = template_store
		# What get_timestamp_formats answers: the strftime formats of the stored templates, or
		# None to exercise the path where they could not be read.
		self.timestamp_formats = timestamp_formats
		# When True, run_dml_search returns (None, False) to exercise the compile-time DML
		# failure path (which the builder surfaces as ResolvedState.FAILURE, retryable).
		self.fail_dml = fail_dml
		# When True, run_dml_search reports truncated=True alongside real matches, to
		# exercise the "hash set may be incomplete" needs_review path.
		self.truncate_dml = truncate_dml

	def get_timestamp_formats(self, max_time_ms=2000, poll_interval_ms=50):
		return None if self.timestamp_formats is None else list(self.timestamp_formats)

	# What run_probe answers: the rows of the compact-events probe (tenx_search_builder.
	# unnamed_compact_probe), none by default; probes records each probe search it was given.
	probe_rows = ()

	def run_probe(self, search, earliest='0', latest='now', max_time_ms=5000, poll_interval_ms=50):
		self.probes = getattr(self, 'probes', []) + [search]
		return None if self.probe_rows is None else list(self.probe_rows)

	def run_dml_search(self, dml_search, max_time_ms=2000, poll_interval_ms=50):
		if self.fail_dml:
			return None, False

		return self.store.matching_hashes(dml_search), self.truncate_dml
