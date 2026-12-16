"""
Tenx DML Builder Module
======================

This module provides the core logic for parsing 10x template patterns into a format
that can be stored in Splunk's KV store and used for search-time event inflation.

Template Format
---------------
10x templates use `$` as the variable separator. Variables appear as:
- `$` - Simple variable placeholder (replaced by var1, var2, etc.)
- `$(format)` - Timestamp variable with Java SimpleDateFormat pattern
- `$(epoch)`, `$(epochNano)`, `$(+%s)`, `$(+%s.%N)` - the source text was already an epoch; the value is written back as it is

Example template:
    `$INFO [main] MyService - User $ performed $ at $(yyyy-MM-dd'T'HH:mm:ss.SSS'Z')`

This would be split into:
- part_0: "" (empty, template starts with variable)
- pattern_parts: ["INFO [main] MyService - User ", " performed ", " at __TENX_TS__"]
- pattern_terminator: "" (empty, template ends with timestamp)
- timestamp_format: "%Y-%m-%dT%H:%M:%S.%3QZ" (converted to Splunk strftime)

Timestamp Conversion
-------------------
Java SimpleDateFormat patterns are converted to Splunk strftime format:
- yyyy -> %Y (4-digit year)
- MM -> %m (2-digit month)
- dd -> %d (day of month)
- HH -> %H (24-hour)
- mm -> %M (minute)
- ss -> %S (second)
- SSS -> %3Q (milliseconds)
- Z -> %z (timezone)
- 'text' -> text (Java single-quoted literals are emitted as they are, so the
  'T' and 'Z' in an ISO-8601 pattern come through as T and Z, not as pattern
  letters); '' -> a literal single quote

Usage
-----
    builder = TenxDMLBuilder(
        timestamp_placeholder='__TENX_TS__',
        variable_separator='$'
    )

    # Parse template into KV store format
    record = builder.build_kv_record_data('abc123', '$INFO User $ logged in')

    # Build searchable DML line
    dml_line = builder.build_pure_dml_line('abc123', '$INFO User $ logged in')

See Also
--------
- macros.conf: The tenx-inflate macro that uses this data at search time
- tenx_dml_to_kv.py: Alert action that calls this builder
- collections.conf: KV store schema definition
"""

import datetime
import functools
import hashlib
import json
import logging
import re

try:
	import zoneinfo
except ImportError:
	zoneinfo = None

logger = logging.getLogger(__name__)


# Timestamp formats whose value is the source text itself (format spec S4.4), and the
# timestamp_format the KV record carries for them. The inflate macro checks for it.
# +%s.%f (engine 1.1.181): seconds since the epoch, a dot and 1 to 9 fraction digits, the value the text as read.
EPOCH_FORMATS = frozenset(('epoch', 'epochNano', '+%s', '+%s.%N', '+%s.%f'))
EPOCH_PASSTHROUGH = '__TENX_EPOCH__'


def convert_timestamp_segment(char, count):
	"""
	Convert a single Java SimpleDateFormat pattern character to Splunk strftime format.

	This function handles the conversion of individual timestamp format characters
	from Java's SimpleDateFormat notation to Splunk's strftime notation. The conversion
	is not always exact due to differences between the two format systems.

	Args:
		char (str): A single character from Java SimpleDateFormat pattern.
			Common values: y (year), M (month), d (day), H (hour), m (minute),
			s (second), S (subsecond), z/Z (timezone)
		count (int): Number of consecutive occurrences of the character.
			Affects output format (e.g., 'yy' vs 'yyyy')

	Returns:
		str: The equivalent Splunk strftime format string, or None if not recognized.

	Examples:
		>>> convert_timestamp_segment('y', 4)  # yyyy
		'%Y'
		>>> convert_timestamp_segment('M', 2)  # MM
		'%m'
		>>> convert_timestamp_segment('S', 3)  # SSS (milliseconds)
		'%3Q'

	Note:
		Some conversions are approximate as Splunk strftime has limitations:
		- No non-zero-padded variants for day/month/hour/minute/second
		- Limited timezone format options
	"""
	# Year: yy -> %y (2-digit); y, yyy and yyyy print the full year in Java
	if char == 'y':
		if count == 2:
			return '%y'
		return '%Y'

	# Month: MMMM -> %B (full name), MMM -> %b (abbrev), MM/M -> %m (numeric)
	if char == 'M':
		if count >= 4:
			return '%B'
		if count == 3:
			return '%b'
		# A single letter prints no leading zero; Splunk's %-m does the same.
		return '%m' if count == 2 else '%-m'

	# Week in year
	if char == 'w':
		return '%V'  # Note: Splunk always zero-pads

	# Day in year
	if char == 'D':
		return '%j' if count >= 3 else '%-j'

	# Day in month
	if char == 'd':
		return '%d' if count >= 2 else '%-d'

	# Day name: EEEE -> %A (full), E/EE/EEE -> %a (abbreviated)
	if char == 'E':
		if count >= 4:
			return '%A'
		return '%a'

	# AM/PM marker
	if char == 'a':
		return '%p'

	# Hour in day (0-23): H or k
	if char == 'H' or char == 'k':
		return '%H' if count >= 2 else '%-H'

	# Hour in am/pm (0-11): K or h
	if char == 'K' or char == 'h':
		return '%I' if count >= 2 else '%-I'

	# Minute in hour
	if char == 'm':
		return '%M' if count >= 2 else '%-M'

	# Second in minute
	if char == 's':
		return '%S' if count >= 2 else '%-S'

	# Subsecond (milliseconds/microseconds): SSS -> %3Q, SSSSSS -> %6Q
	if char == 'S':
		return '%' + str(count) + 'Q'

	# Timezone: z -> abbreviated name (PST), Z -> RFC 822 (+0800)
	if char == 'z':
		return '%Z'  # Note: Only abbreviated form supported

	if char == 'Z':
		return '%z'

	# ISO 8601 timezone: X -> +08, XX -> +0800, XXX -> +08:00
	if char == 'X':
		if count == 1:
			return '%:::z'
		return '%:z'

	# Return None for unrecognized characters (will be handled by caller)
	return None


def to_splunk_time_format(s):
	"""
	Returns a Splunk strftime compatible time format string.

	Java SimpleDateFormat quoting is honoured: text between single quotes is
	literal and is emitted as it is rather than converted, and '' is a literal
	single quote. So yyyy-MM-dd'T'HH:mm:ss.SSS'Z' becomes %Y-%m-%dT%H:%M:%S.%3QZ,
	with the T and the Z carried through as the characters they are. Without
	this the quotes were passed through and the letters inside them converted,
	so 'Z' came out as '%z' and rendered as a quoted numeric offset in the
	viewer's timezone instead of the Z that was in the event.

	An unterminated quote is treated as literal to the end of the pattern. Java
	rejects such a pattern outright; this runs inside an alert action, where a
	template that reaches the KV store with a literal tail beats one that never
	reaches it at all.
	"""
	if not s:
		return ""

	if s in EPOCH_FORMATS:
		# The source text was already an epoch, and the compact value is that text (format
		# spec S4.4). The inflate macro writes the value back as it is.
		return EPOCH_PASSTHROUGH

	result = ''
	current_alpha = ''
	current_alpha_count = 0
	in_quote = False

	def flush_alpha():
		nonlocal result, current_alpha, current_alpha_count
		if current_alpha_count > 0:
			segment = convert_timestamp_segment(current_alpha, current_alpha_count)
			# Handle unrecognized timestamp characters - keep them as-is
			result += segment if segment is not None else (current_alpha * current_alpha_count)
			current_alpha = ''
			current_alpha_count = 0

	i = 0
	while i < len(s):
		char = s[i]

		if char == "'":
			# '' is a literal single quote whether or not a quoted section is open
			if i + 1 < len(s) and s[i + 1] == "'":
				flush_alpha()
				result += "'"
				i += 2
				continue
			flush_alpha()
			in_quote = not in_quote
			i += 1
			continue

		if in_quote:
			# Literal text: nothing converts, but % still has to be escaped for strftime
			result += '%%' if char == '%' else char
			i += 1
			continue

		if char == current_alpha:
			current_alpha_count += 1
			i += 1
			continue

		flush_alpha()

		if char.isalpha():
			current_alpha = char
			current_alpha_count = 1
		elif char == '%':
			result += '%%'  # Splunk strftime timestamp parts with %, so for actual % we need to use %%
		else:
			result += char
		i += 1

	flush_alpha()

	return result


RECORD_PATTERN_HASH = "pattern_hash"
RECORD_PATTERN = "pattern"
RECORD_PATTERN_PARTS = "pattern_parts"
RECORD_PART_0 = "part_0"
RECORD_PATTERN_TERMINATOR = "pattern_terminator"
RECORD_TIMESTAMP_FORMAT = "timestamp_format"
RECORD_EXPAND_UNSAFE = "expand_unsafe"
RECORD_PATTERN_SEARCH = "pattern_search"
# The hour (epoch seconds // 3600, as text) in which Consume KV last wrote the record. The `tx`
# prefilter reads only the records of recent hours when it holds an earlier answer for its words
# (tenx_prefilter_parser.cache_hours); collections.conf indexes the field.
RECORD_STORED_HOUR = "stored_hour"

RECORD_HEADERS = [
	RECORD_PATTERN_HASH, RECORD_PATTERN, RECORD_PATTERN_PARTS, RECORD_PART_0, RECORD_PATTERN_TERMINATOR, RECORD_TIMESTAMP_FORMAT,
	RECORD_EXPAND_UNSAFE, RECORD_PATTERN_SEARCH
]

# Reasons this app cannot reconstruct a pattern's original text. Stored on the record and
# read by the inflate macro, which then leaves the compact event alone instead of printing
# text that is wrong.
UNSAFE_BACK_REFERENCE = "back-reference"
UNSAFE_MULTIPLE_TIMESTAMPS = "multiple-timestamps"
# The stored text does not give its template hash (tenx_template_hash.py), so it is not the text
# the Receiver used for the key's events.
UNSAFE_HASH_MISMATCH = "hash-mismatch"

# A template in the labelled encoding, stored in tenx_dml under its id as the events name it, beside the plain
# templates; template_encoding tells the two apart, and every reader branches on it.
RECORD_TEMPLATE_ENCODING = "template_encoding"
ENCODING_LABELLED = "labelled"
LABEL_PARTS = "label_parts"
LABEL_TIMESTAMP_FORMAT = RECORD_TIMESTAMP_FORMAT
# The zone a labelled template's timestamp is written in, as the template record names it; absent for UTC.
LABEL_TIMESTAMP_ZONE = "timestamp_zone"
# The zone's offsets from UTC, which tenx-inflate adds to the epoch before it writes the timestamp: one value per
# ZONE_BUCKET_SECONDS from the epoch's start, each "<second in the bucket>:<offset in seconds>" from the second it
# applies, separated by spaces, the first at second 0. Absent when this search head cannot read the zone.
LABEL_TIMESTAMP_OFFSETS = "timestamp_offsets"
ZONE_BUCKET_SECONDS = 31536000
# The offsets reach into the year 2100; a later timestamp in a zone keeps its compact event.
ZONE_BUCKETS = 131
LABEL_ID_DIGITS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
LABEL_ID_LENGTH = 10
LABEL_TIMESTAMP = -1


def labelled_template_text(template):
	"""The template's JSON text, with no white space and no character escaped that JSON does not require."""
	return json.dumps(template, separators=(',', ':'), ensure_ascii=False)


def labelled_id_text(template, timestamp_format=None, timestamp_zone=None):
	"""
	The text a labelled template's id is the hash of: its JSON text, then a line feed and the timestamp format when
	it has one, then a line feed and the timestamp zone when it has one.
	"""
	text = labelled_template_text(template)
	if timestamp_format is not None:
		text += '\n' + timestamp_format
	if timestamp_zone is not None:
		text += '\n' + timestamp_zone
	return text


def labelled_template_id(template, timestamp_format=None, timestamp_zone=None):
	"""The first 10 base62 digits, least significant first, of the SHA-256 of labelled_id_text."""
	value = int.from_bytes(hashlib.sha256(labelled_id_text(template, timestamp_format, timestamp_zone).encode('utf-8')).digest(), 'big')
	digits = []
	for _ in range(LABEL_ID_LENGTH):
		value, digit = divmod(value, 62)
		digits.append(LABEL_ID_DIGITS[digit])
	return ''.join(digits)


def labelled_template_valid(template):
	"""A list of literal texts and pair references (an index, or -1 for the timestamp), text first and last."""
	if not isinstance(template, list) or len(template) % 2 != 1:
		return False
	for i, part in enumerate(template):
		if i % 2 == 0 and not isinstance(part, str):
			return False
		if i % 2 == 1 and (isinstance(part, bool) or not isinstance(part, int) or part < LABEL_TIMESTAMP):
			return False
	return True


def labelled_record(template_id, template, timestamp_format=None, timestamp_zone=None):
	"""
	The tenx_dml record of a labelled template: each part is the reference before a literal text, a colon and that
	text, the first with no reference, so no stored value is empty. timestamp_format is the template record's; the
	record holds it as Splunk's strftime reads it. timestamp_zone is the template record's, kept with its offsets
	when this host can read it.
	"""
	parts = [':' + template[0]] + ['%d:%s' % (template[i], template[i + 1]) for i in range(1, len(template), 2)]
	record = {
		"_key": template_id,
		RECORD_PATTERN_HASH: template_id,
		RECORD_TEMPLATE_ENCODING: ENCODING_LABELLED,
		LABEL_PARTS: parts,
	}
	if timestamp_format:
		record[LABEL_TIMESTAMP_FORMAT] = to_splunk_time_format(timestamp_format)
	if timestamp_zone:
		record[LABEL_TIMESTAMP_ZONE] = timestamp_zone
		offsets = zone_offsets(timestamp_zone)
		if offsets is not None:
			record[LABEL_TIMESTAMP_OFFSETS] = list(offsets)
	return record


# A zone id as java.time writes a fixed offset: +hh:mm or +hh:mm:ss, alone or after UTC, GMT or UT.
FIXED_ZONE = re.compile(r'(?:UTC|GMT|UT)?([+-])(\d{2}):(\d{2})(?::(\d{2}))?')
# A region zone id, such as America/New_York or Etc/GMT+5.
REGION_ZONE = re.compile(r'[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*')
ZONE_STEP_SECONDS = 6 * 3600
UNIX_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def read_zone(name):
	"""
	The tzinfo of a zone id, or None when this host cannot read it. A region zone comes from Python's zoneinfo,
	which reads the operating system's zone files or the tzdata package.
	"""
	fixed = FIXED_ZONE.fullmatch(name)
	if fixed:
		seconds = int(fixed.group(2)) * 3600 + int(fixed.group(3)) * 60 + int(fixed.group(4) or 0)
		if seconds > 18 * 3600:
			return None
		return datetime.timezone(datetime.timedelta(seconds=-seconds if fixed.group(1) == '-' else seconds))
	if zoneinfo is None or not REGION_ZONE.fullmatch(name):
		return None
	try:
		return zoneinfo.ZoneInfo(name)
	except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
		return None


@functools.lru_cache(maxsize=None)
def zone_offsets(name):
	"""
	The timestamp_offsets of a zone id (LABEL_TIMESTAMP_OFFSETS), or None when this host cannot read the zone. A
	change of offset is found by probing every ZONE_STEP_SECONDS and then narrowing to the second.
	"""
	zone = read_zone(name) if isinstance(name, str) else None
	if zone is None:
		return None

	def offset(second):
		return int((UNIX_EPOCH + datetime.timedelta(seconds=second)).astimezone(zone).utcoffset().total_seconds())

	if isinstance(zone, datetime.timezone):
		return ('0:%d' % offset(0),) * ZONE_BUCKETS
	result = []
	for bucket in range(ZONE_BUCKETS):
		start = bucket * ZONE_BUCKET_SECONDS
		last = start + ZONE_BUCKET_SECONDS - 1
		current = offset(start)
		marks = ['0:%d' % current]
		second = start
		while second < last:
			probe = min(second + ZONE_STEP_SECONDS, last)
			if offset(probe) == current:
				second = probe
				continue
			while probe - second > 1:
				middle = (second + probe) // 2
				if offset(middle) == current:
					second = middle
				else:
					probe = middle
			current = offset(probe)
			marks.append('%d:%d' % (probe - start, current))
			second = probe
		result.append(' '.join(marks))
	return tuple(result)


def is_labelled(record):
	"""Whether a stored tenx_dml record holds a labelled template."""
	return isinstance(record, dict) and record.get(RECORD_TEMPLATE_ENCODING) == ENCODING_LABELLED


class TenxDMLBuilder:
	"""
	Class for converting a 10x pattern into various models to store in splunk
	"""

	def __init__(self, timestamp_placeholder, variable_separator, escape_character='/'):
		self.timestamp_placeholder = timestamp_placeholder
		self.variable_separator = variable_separator
		self.escape_character = escape_character

	def build_pure_dml_line(self, key, pattern):
		"""
		Returns a line to store in the pure dml sourcetype.

		The line format is "<pattern key>\t<processed pattern>", where the processed pattern is
		just the pattern, stripped from variables separators and new lines, which might hinder
		actual search.

		The delimiter is a tab, not a space. This line is how a search term becomes a template
		hash: the sourcetype extracts the hash from the front of it, and the hash is then used
		to prefilter the compact events. A template hash is not an identifier-shaped string. On
		the E21 capture, its 2,991 hashes drew on 85 distinct printable characters between
		ordinal 32 and 125, and 345 of them contained a space, so a space delimiter cannot
		mark where the hash ends. None contained a tab, a newline or a carriage return.

		The "$0(" escape (a plain variable immediately followed by a literal '(', see
		build_kv_record_data) is stripped as a pair, so the escape digit doesn't linger as a
		stray "0" in the searchable preview text. Only a real, unescaped "$0(" marker is
		collapsed this way - an escaped literal "$0(" occurring in the raw source text is left
		alone, matching how build_kv_record_data decides what counts as escaped.
		"""
		return key + "\t" + self.build_search_text(pattern)

	def build_search_text(self, pattern):
		"""
		Returns the pattern's searchable text: the pattern with its variable separators and
		the "$0(" escape digit removed and its line breaks turned into spaces. This is the text
		a search term is matched against to find the templates that carry it.
		"""
		normalized = self._collapse_dollar_zero_escape(pattern)

		return normalized.replace(self.variable_separator, "").replace("\r\n", " ").replace("\n", " ").replace("\r", " ")

	def _collapse_dollar_zero_escape(self, pattern):
		"""
		Removes the disambiguation '0' from every real (unescaped) "<variable_separator>0("
		occurrence, leaving an escaped (literal) occurrence of the same three characters
		untouched. Tracks escape_character state the same way build_kv_record_data does, so
		the two functions agree on what counts as "escaped".
		"""
		sep = self.variable_separator
		esc = self.escape_character
		pattern_length = len(pattern)
		result = []
		currently_escaping = False
		index = 0

		while index < pattern_length:
			current_char = pattern[index]

			if current_char == esc:
				currently_escaping = not currently_escaping
				result.append(current_char)
				index += 1
				continue

			if current_char == sep:
				if currently_escaping:
					currently_escaping = False
				elif index < pattern_length - 2 and pattern[index+1] == '0' and pattern[index+2] == '(':
					result.append(sep + '(')
					index += 3
					continue

			result.append(current_char)
			index += 1

		return ''.join(result)

	def scan_expand_unsafe(self, base_pattern):
		"""
		Returns a comma-separated list of reasons this pattern cannot be expanded back to its
		original text, or "" when it can.

		Two things defeat reconstruction, and both are silent: the search still returns a
		result, just not the line that went in. Rather than print wrong text, the record is
		marked and the macro leaves the compact event as it is.

		* A back-reference. The Receiver writes "<sep><digit>" when it reuses an earlier
		  variable's value instead of encoding it again. This app has no value to put there,
		  and the parser reads the digit as literal text. The Receiver setting
		  varMaxRecurIndexes: 0 stops them being produced; this catches the ones produced
		  anyway. The one exception is "<sep>0(", which is not a back-reference at all but
		  the escape for a plain variable followed by a literal "(".
		* More than one timestamp. The record carries a single timestamp_format, so a pattern
		  with two slots can only render one of them. The Receiver setting maxPerObject: 1
		  keeps it to one; this catches the rest.

		Escaping is tracked exactly as build_kv_record_data and _collapse_dollar_zero_escape
		track it, so an escaped literal "$5" in the source text is not read as a
		back-reference.
		"""
		sep = self.variable_separator
		esc = self.escape_character
		pattern_length = len(base_pattern)
		currently_escaping = False
		timestamps = 0
		back_reference = False
		index = 0

		while index < pattern_length:
			current_char = base_pattern[index]

			if current_char == esc:
				currently_escaping = not currently_escaping
				index += 1
				continue

			if current_char == sep:
				if currently_escaping:
					currently_escaping = False
					index += 1
					continue

				following = base_pattern[index+1] if index + 1 < pattern_length else ''

				if following == '(':
					timestamps += 1
					index += 2
					while index < pattern_length and base_pattern[index] != ')':
						index += 1
					index += 1
					continue

				if following == '0' and index + 2 < pattern_length and base_pattern[index+2] == '(':
					index += 3
					continue

				if following.isdigit():
					back_reference = True

			index += 1

		reasons = []

		if back_reference:
			reasons.append(UNSAFE_BACK_REFERENCE)

		if timestamps > 1:
			reasons.append(UNSAFE_MULTIPLE_TIMESTAMPS)

		return ",".join(reasons)

	def build_kv_record_data(self, pattern_hash, base_pattern):
		"""
		Returns the record we place in the KV store for the event pattern.

		The record comprises of several parts:
		* pattern				- The raw pattern provided. While this isn't currently used in the decoding
								  process, we save it for future use.
		* pattern_parts			- The parts of the pattern after splitting it with variable_separator, excluding
								  the first and last parts. If the pattern has 2 parts or less, this is an empty list.
		* part_0				- The first part of the pattern. If the pattern is only 1 part long, this is empty
		* pattern_terminator	- The last part of the pattern, empty when the pattern ends with a variable or is empty
		* timestamp_format		- The format for the timestamp of this pattern, used with Splunk's strftime to render
								  the actual timestamp for each individual event.
		"""
		pattern_parts = []
		current_part = ''
		currently_escaping = False
		timestamp_format = None

		pattern_length = len(base_pattern)
		index = 0

		# Spliting the pattern based on the variable separator
		#
		while index < pattern_length:
			current_char = base_pattern[index]

			if current_char == self.escape_character:
				if currently_escaping:
					current_part += current_char

				currently_escaping = not currently_escaping

			elif current_char == self.variable_separator:
				if currently_escaping:
					current_part += current_char
					currently_escaping = False

				else:
					if index < pattern_length - 2 and base_pattern[index+1] == '(':
						# Timestamp are special variables, which are encoded in the form of $(<timestamp>)
						# We replace the value with a place holder, and extract the format for use in the macro.
						#
						current_part += self.timestamp_placeholder
						timestamp_start = index + 2

						while base_pattern[index] != ')' and index < pattern_length:
							index += 1

						timestamp_end = index

						timestamp_format = base_pattern[timestamp_start:timestamp_end]

					elif index < pattern_length - 2 and base_pattern[index+1] == '0' and base_pattern[index+2] == '(':
						# A plain (non-timestamp) variable whose value is immediately followed by a
						# literal '(' is encoded as "$0(" rather than bare "$(", so it isn't misread
						# as the start of a timestamp specifier. The '0' carries no value of its own
						# (offset 0 always means "a new variable", never a back-reference) - skip it
						# so it isn't glued onto the next pattern part as literal text.
						#
						pattern_parts.append(current_part)
						current_part = ''
						index += 1

					else:
						# Really a variable at this point, so we split.
						#
						pattern_parts.append(current_part)
						current_part = ''

			else:
				current_part += current_char

			index += 1

		# Even if empty, we append the current part, as if we did a simple 'pattern.split(self.value_separator)'
		#
		pattern_parts.append(current_part)

		timestamp_format = to_splunk_time_format(timestamp_format)
		part_0 = ""

		if timestamp_format:
			actual_parts = pattern_parts[:-1]
		else:
			actual_parts = pattern_parts[1:-1]

			if len(pattern_parts) >= 2:
				part_0 = pattern_parts[0]

		pattern_terminator = pattern_parts[-1]

		return {
			RECORD_PATTERN_HASH: pattern_hash,
			RECORD_PATTERN: base_pattern,
			RECORD_PATTERN_PARTS: actual_parts,
			RECORD_PART_0: part_0,
			RECORD_PATTERN_TERMINATOR: pattern_terminator,
			RECORD_TIMESTAMP_FORMAT: timestamp_format,
			RECORD_EXPAND_UNSAFE: self.scan_expand_unsafe(base_pattern),
			RECORD_PATTERN_SEARCH: self.build_search_text(base_pattern)
		}
