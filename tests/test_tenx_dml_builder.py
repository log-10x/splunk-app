"""
Unit tests for tenx_dml_builder module.

Tests the template parsing and timestamp conversion logic without requiring Splunk.
"""
import sys
import os

# Add the bin directory to path so we can import the modules
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'tenx-for-splunk', 'bin'))

import pytest
from tenx_dml_builder import (
	EPOCH_PASSTHROUGH,
	convert_timestamp_segment,
	to_splunk_time_format,
	TenxDMLBuilder,
	RECORD_PATTERN_HASH,
	RECORD_PATTERN,
	RECORD_PATTERN_PARTS,
	RECORD_PART_0,
	RECORD_PATTERN_TERMINATOR,
	RECORD_TIMESTAMP_FORMAT,
	RECORD_EXPAND_UNSAFE
)


class TestConvertTimestampSegment:
	"""Tests for convert_timestamp_segment function."""

	def test_year_4_digit(self):
		assert convert_timestamp_segment('y', 4) == '%Y'

	def test_year_2_digit(self):
		assert convert_timestamp_segment('y', 2) == '%y'

	def test_month_full_name(self):
		assert convert_timestamp_segment('M', 4) == '%B'

	def test_month_abbreviated(self):
		assert convert_timestamp_segment('M', 3) == '%b'

	def test_month_numeric(self):
		assert convert_timestamp_segment('M', 2) == '%m'
		assert convert_timestamp_segment('M', 1) == '%-m'

	def test_day_of_month(self):
		assert convert_timestamp_segment('d', 2) == '%d'
		assert convert_timestamp_segment('d', 1) == '%-d'

	def test_a_single_letter_prints_no_leading_zero(self):
		# Java prints d, H, h, m, s and M without padding; Splunk's %- forms do the same.
		assert [convert_timestamp_segment(c, 1) for c in 'dHkhKmsMD'] == \
			['%-d', '%-H', '%-H', '%-I', '%-I', '%-M', '%-S', '%-m', '%-j']
		assert [convert_timestamp_segment(c, 2) for c in 'dHhmsM'] == ['%d', '%H', '%I', '%M', '%S', '%m']

	def test_year_letters(self):
		# Only yy is the two-digit year; y, yyy and yyyy print it in full.
		assert [convert_timestamp_segment('y', n) for n in (1, 2, 3, 4)] == ['%Y', '%y', '%Y', '%Y']

	def test_day_name_full(self):
		assert convert_timestamp_segment('E', 4) == '%A'

	def test_day_name_abbreviated(self):
		assert convert_timestamp_segment('E', 3) == '%a'
		assert convert_timestamp_segment('E', 1) == '%a'

	def test_hour_24(self):
		assert convert_timestamp_segment('H', 2) == '%H'
		assert convert_timestamp_segment('k', 2) == '%H'

	def test_minute(self):
		assert convert_timestamp_segment('m', 2) == '%M'

	def test_second(self):
		assert convert_timestamp_segment('s', 2) == '%S'

	def test_milliseconds(self):
		assert convert_timestamp_segment('S', 3) == '%3Q'

	def test_microseconds(self):
		assert convert_timestamp_segment('S', 6) == '%6Q'

	def test_hour_12_lowercase_h(self):
		# Java: h is the 12-hour clock, K is the 0-11 variant. The branch read
		# "K or H", and H had already been consumed by the 24-hour case above, so
		# the 12-hour branch never fired and h fell through as unrecognised.
		assert convert_timestamp_segment('h', 2) == '%I'
		assert convert_timestamp_segment('K', 2) == '%I'

	def test_hour_24_unaffected_by_the_12_hour_branch(self):
		assert convert_timestamp_segment('H', 2) == '%H'
		assert convert_timestamp_segment('k', 2) == '%H'

	def test_timezone_abbreviated(self):
		assert convert_timestamp_segment('z', 1) == '%Z'

	def test_timezone_rfc822(self):
		assert convert_timestamp_segment('Z', 1) == '%z'

	def test_am_pm(self):
		assert convert_timestamp_segment('a', 1) == '%p'

	def test_week_in_year(self):
		assert convert_timestamp_segment('w', 2) == '%V'

	def test_day_in_year(self):
		assert convert_timestamp_segment('D', 3) == '%j'

	def test_unrecognized_returns_none(self):
		assert convert_timestamp_segment('x', 1) is None
		assert convert_timestamp_segment('Q', 1) is None


class TestToSplunkTimeFormat:
	"""Tests for to_splunk_time_format function."""

	def test_empty_string(self):
		assert to_splunk_time_format('') == ''

	def test_none_returns_empty(self):
		assert to_splunk_time_format(None) == ''

	def test_epoch_formats_pass_the_value_through(self):
		# Format spec S4.4: the source text was already an epoch and the value is that text.
		for fmt in ('epoch', 'epochNano', '+%s', '+%s.%N', '+%s.%f'):
			assert to_splunk_time_format(fmt) == EPOCH_PASSTHROUGH

	def test_bsd_syslog_day_keeps_its_space_padding(self):
		# Sep  5: the engine writes MMM  d (two spaces) for one-digit days.
		assert to_splunk_time_format('MMM  d HH:mm:ss') == '%b  %-d %H:%M:%S'
		assert to_splunk_time_format('MMM dd HH:mm:ss') == '%b %d %H:%M:%S'

	def test_simple_date(self):
		result = to_splunk_time_format('yyyy/MM/dd')
		assert result == '%Y/%m/%d'

	def test_simple_time(self):
		result = to_splunk_time_format('HH:mm:ss')
		assert result == '%H:%M:%S'

	def test_date_with_time(self):
		result = to_splunk_time_format('yy/MM/dd HH:mm:ss')
		assert result == '%y/%m/%d %H:%M:%S'

	def test_percent_escaping(self):
		result = to_splunk_time_format('yyyy%MM%dd')
		assert result == '%Y%%%m%%%d'

	def test_quoted_literal_is_emitted_without_its_quotes(self):
		# Java single quotes delimit literal text. The letter inside is not a
		# pattern letter and the quotes themselves do not reach strftime.
		assert to_splunk_time_format("yyyy-MM-dd'T'HH:mm:ss") == '%Y-%m-%dT%H:%M:%S'

	def test_iso8601_with_quoted_zulu(self):
		# The module docstring's own example, and the pattern the E21 Splunk
		# licence run found stored as %Y-%m-%d'T'%H:%M:%S.%3Q'%z'. That form
		# rendered 2025-10-02T06:35:34.470Z as 2025-10-02'T'06:35:34.470'+0000',
		# with the quotes in the output and the literal Z turned into an offset.
		assert to_splunk_time_format("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'") == '%Y-%m-%dT%H:%M:%S.%3QZ'

	def test_iso8601_with_nine_fraction_digits(self):
		# The most common stored form in that run carried nine fraction digits.
		assert to_splunk_time_format("yyyy-MM-dd'T'HH:mm:ss.SSSSSSSSS'Z'") == '%Y-%m-%dT%H:%M:%S.%9QZ'

	def test_quoted_pattern_letter_is_not_converted(self):
		# A quoted letter that would otherwise be a pattern letter stays literal.
		assert to_splunk_time_format("'y'yyyy") == 'y%Y'
		assert to_splunk_time_format("HH'H'") == '%HH'

	def test_unquoted_zulu_is_still_an_offset(self):
		# Only quoting changes. A bare Z is still the RFC 822 offset it always was.
		assert to_splunk_time_format("yyyy-MM-dd HH:mm:ss Z") == '%Y-%m-%d %H:%M:%S %z'

	def test_doubled_quote_is_a_literal_quote(self):
		# Java: '' is a single quote, inside or outside a quoted section.
		assert to_splunk_time_format("HH 'o''clock' a") == "%H o'clock %p"
		assert to_splunk_time_format("HH''mm") == "%H'%M"

	def test_percent_inside_quoted_literal_is_still_escaped(self):
		assert to_splunk_time_format("yyyy'%'MM") == '%Y%%%m'

	def test_unterminated_quote_is_literal_to_the_end(self):
		# Java would reject this pattern. Here it degrades to a literal tail
		# rather than failing the alert action that fills the KV store.
		assert to_splunk_time_format("yyyy'T") == '%YT'



class TestTwelveHourPatterns:
	"""The engine ships 12-hour patterns; they have to survive conversion."""

	def test_us_style_12_hour_with_meridiem(self):
		# "MMM dd, yyyy h:mm:ss a" is in the engine's shipped pattern list.
		assert to_splunk_time_format('MMM dd, yyyy h:mm:ss a') == '%b %d, %Y %-I:%M:%S %p'


class TestTenxDMLBuilder:
	"""Tests for TenxDMLBuilder class."""

	@pytest.fixture
	def builder(self):
		return TenxDMLBuilder(
			timestamp_placeholder='__TENX_TS__',
			variable_separator='$'
		)

	def test_build_pure_dml_line_simple(self, builder):
		result = builder.build_pure_dml_line('abc123', '$INFO User $ logged in')
		assert result == 'abc123\tINFO User  logged in'

	def test_build_pure_dml_line_no_variables(self, builder):
		result = builder.build_pure_dml_line('xyz', 'Static message')
		assert result == 'xyz\tStatic message'

	def test_a_lone_carriage_return_separates_words_too(self, builder):
		# engine 1.1.181 keeps a lone CR inside a multi-line event's template
		assert builder.build_pure_dml_line('key', 'a\rb\r\tc') == 'key\ta b \tc'

	def test_build_pure_dml_line_newlines_removed(self, builder):
		result = builder.build_pure_dml_line('key', 'Line1\nLine2\r\nLine3')
		assert result == 'key\tLine1 Line2 Line3'

	def test_build_kv_record_simple_pattern(self, builder):
		result = builder.build_kv_record_data('hash1', '$INFO User $ logged in')

		assert result[RECORD_PATTERN_HASH] == 'hash1'
		assert result[RECORD_PATTERN] == '$INFO User $ logged in'
		assert result[RECORD_PART_0] == ''
		assert result[RECORD_PATTERN_PARTS] == ['INFO User ']
		assert result[RECORD_PATTERN_TERMINATOR] == ' logged in'
		assert result[RECORD_TIMESTAMP_FORMAT] == ''

	def test_build_kv_record_with_timestamp(self, builder):
		result = builder.build_kv_record_data(
			'hash2',
			'$(yyyy-MM-dd HH:mm:ss) INFO User $ logged in'
		)

		assert result[RECORD_PATTERN_HASH] == 'hash2'
		assert result[RECORD_TIMESTAMP_FORMAT] == '%Y-%m-%d %H:%M:%S'
		assert '__TENX_TS__' in result[RECORD_PATTERN_TERMINATOR] or any(
			'__TENX_TS__' in part for part in result[RECORD_PATTERN_PARTS]
		)

	def test_build_kv_record_iso8601_quoted_timestamp(self, builder):
		# End to end through the template parser: the quoted T and Z survive the
		# $(...) extraction and come out of the record as plain characters.
		result = builder.build_kv_record_data(
			'hash_iso',
			"$(yyyy-MM-dd'T'HH:mm:ss.SSS'Z')\tinfo\tTraces\t$"
		)

		assert result[RECORD_TIMESTAMP_FORMAT] == '%Y-%m-%dT%H:%M:%S.%3QZ'
		assert "'" not in result[RECORD_TIMESTAMP_FORMAT]

	def test_build_kv_record_pattern_starts_with_text(self, builder):
		result = builder.build_kv_record_data('hash3', 'Starting text $ middle $ end')

		assert result[RECORD_PART_0] == 'Starting text '
		assert result[RECORD_PATTERN_PARTS] == [' middle ']
		assert result[RECORD_PATTERN_TERMINATOR] == ' end'

	def test_build_kv_record_multiple_variables(self, builder):
		result = builder.build_kv_record_data('hash4', '$A$B$C$D$')

		# Pattern: $A$B$C$D$ splits into ['', 'A', 'B', 'C', 'D', '']
		# part_0 = '', pattern_parts = ['A', 'B', 'C', 'D'], terminator = ''
		assert result[RECORD_PART_0] == ''
		assert result[RECORD_PATTERN_TERMINATOR] == ''
		assert len(result[RECORD_PATTERN_PARTS]) == 4

	def test_build_kv_record_no_variables(self, builder):
		result = builder.build_kv_record_data('hash5', 'Just static text')

		assert result[RECORD_PATTERN_HASH] == 'hash5'
		assert result[RECORD_PATTERN] == 'Just static text'
		assert result[RECORD_PATTERN_TERMINATOR] == 'Just static text'

	def test_build_kv_record_epoch_timestamp(self, builder):
		result = builder.build_kv_record_data('hash6', '$(epoch) Event occurred')

		assert result[RECORD_TIMESTAMP_FORMAT] == EPOCH_PASSTHROUGH

	def test_escaped_variable_separator(self, builder):
		# Test that /$ is treated as literal $
		result = builder.build_kv_record_data('hash7', 'Price is /$100 for $')

		assert result[RECORD_PATTERN] == 'Price is /$100 for $'
		# The escaped $ should not be treated as a variable separator


class TestDollarZeroEscape:
	"""
	Tests for the "$0(" escape: a plain (non-timestamp) variable whose value is immediately
	followed by a literal '(' in the source text is encoded as "$0(" rather than bare "$(",
	so it isn't misread as the start of a "$(<timestamp>)" specifier. Offset 0 always means
	"a new variable" (never a back-reference), so the '0' carries no value of its own and
	must not leak into the reassembled text.
	"""

	@pytest.fixture
	def builder(self):
		return TenxDMLBuilder(
			timestamp_placeholder='__TENX_TS__',
			variable_separator='$'
		)

	def test_dollar_zero_does_not_leak_into_terminator(self, builder):
		result = builder.build_kv_record_data('h1', 'status$0(pending)')

		assert result[RECORD_PART_0] == 'status'
		assert result[RECORD_PATTERN_PARTS] == []
		assert result[RECORD_PATTERN_TERMINATOR] == '(pending)'
		assert result[RECORD_TIMESTAMP_FORMAT] == ''

	def test_dollar_zero_reassembles_correctly(self, builder):
		result = builder.build_kv_record_data('h1', 'status$0(pending)')

		reassembled = result[RECORD_PART_0] + '200' + ''.join(result[RECORD_PATTERN_PARTS]) + result[RECORD_PATTERN_TERMINATOR]

		assert reassembled == 'status200(pending)'

	def test_dollar_zero_mid_pattern(self, builder):
		# the escape can occur on ANY variable in the pattern, not just the last one
		result = builder.build_kv_record_data('h2', 'a$0(b)c$d')

		assert result[RECORD_PART_0] == 'a'
		assert result[RECORD_PATTERN_PARTS] == ['(b)c']
		assert result[RECORD_PATTERN_TERMINATOR] == 'd'

	def test_dollar_zero_is_not_confused_with_a_real_timestamp(self, builder):
		# bare "$(" must still be read as a timestamp specifier, unaffected by the $0 fix
		result = builder.build_kv_record_data('h3', '$(epoch) Event occurred')

		assert result[RECORD_TIMESTAMP_FORMAT] == EPOCH_PASSTHROUGH

	def test_dollar_followed_by_literal_digit_zero_then_other_text_is_still_a_variable(self, builder):
		# "$0x" ('(' does not follow) is just a plain variable; the literal "0x" is ordinary text
		result = builder.build_kv_record_data('h4', 'a$0x')

		assert result[RECORD_PART_0] == 'a'
		assert result[RECORD_PATTERN_TERMINATOR] == '0x'

	def test_pure_dml_line_strips_the_escape_digit_too(self, builder):
		result = builder.build_pure_dml_line('h1', 'status$0(pending)')

		assert result == 'h1\tstatus(pending)'

	def test_pure_dml_line_leaves_an_escaped_dollar_zero_alone(self, builder):
		# an escaped "$" immediately followed by literal "0(" is real source text, not the
		# disambiguation marker - build_kv_record_data preserves it verbatim (via its own
		# escape-tracking), and build_pure_dml_line must agree, not silently drop the '0'.
		escaped_builder = TenxDMLBuilder(
			timestamp_placeholder='__TENX_TS__',
			variable_separator='$',
			escape_character='/'
		)

		result = escaped_builder.build_pure_dml_line('h1', 'a/$0(b)c')

		assert result == 'h1\ta/0(b)c'

	def test_pure_dml_line_dollar_zero_still_collapses_after_an_escaped_dollar(self, builder):
		# a genuine (unescaped) $0( elsewhere in the same pattern must still collapse, even
		# when an escaped literal $ also appears earlier in the pattern.
		escaped_builder = TenxDMLBuilder(
			timestamp_placeholder='__TENX_TS__',
			variable_separator='$',
			escape_character='/'
		)

		result = escaped_builder.build_pure_dml_line('h1', '/$100 then status$0(pending)')

		assert result == 'h1\t/100 then status(pending)'

	def test_multiple_dollar_zero_escapes_in_one_pattern(self, builder):
		result = builder.build_kv_record_data('h5', 'a$0(b)c$0(d)e')

		assert result[RECORD_PART_0] == 'a'
		assert result[RECORD_PATTERN_PARTS] == ['(b)c']
		assert result[RECORD_PATTERN_TERMINATOR] == '(d)e'

	def test_dollar_zero_escape_at_start_of_pattern(self, builder):
		result = builder.build_kv_record_data('h6', '$0(x)')

		assert result[RECORD_PART_0] == ''
		assert result[RECORD_PATTERN_PARTS] == []
		assert result[RECORD_PATTERN_TERMINATOR] == '(x)'


class TestTenxDMLBuilderCustomConfig:
	"""Tests for TenxDMLBuilder with custom configuration."""

	def test_custom_timestamp_placeholder(self):
		builder = TenxDMLBuilder(
			timestamp_placeholder='<<TS>>',
			variable_separator='$'
		)
		result = builder.build_kv_record_data('h1', '$(yyyy) Event')

		# Check that custom placeholder is used
		assert '<<TS>>' in result[RECORD_PATTERN_TERMINATOR] or any(
			'<<TS>>' in str(part) for part in result[RECORD_PATTERN_PARTS]
		)

	def test_custom_variable_separator(self):
		builder = TenxDMLBuilder(
			timestamp_placeholder='__TS__',
			variable_separator='@'
		)
		result = builder.build_pure_dml_line('key', '@INFO User @ logged in')

		# @ should be removed like $ normally is
		assert result == 'key\tINFO User  logged in'

	def test_custom_escape_character(self):
		builder = TenxDMLBuilder(
			timestamp_placeholder='__TS__',
			variable_separator='$',
			escape_character='\\'
		)
		# With \ as escape, \$ should be literal $
		result = builder.build_kv_record_data('h2', 'Price is \\$100 for $')

		# The result should have the escaped $ preserved
		assert result[RECORD_PATTERN] == 'Price is \\$100 for $'


class TestPureDmlLineDelimiter:
	"""
	The pure line is how a search term becomes a template hash, so where the hash ends has to
	be unambiguous. A template hash is not identifier-shaped: on the E21 capture the 2,991
	hashes used 85 distinct printable characters and 345 of them contained a space. A space
	delimiter cannot mark the end of a hash that contains spaces, and the extraction that read
	one resolved almost nothing.
	"""

	@pytest.fixture
	def builder(self):
		return TenxDMLBuilder(
			timestamp_placeholder='__TENX_TS__',
			variable_separator='$'
		)

	def test_delimiter_is_a_tab(self, builder):
		line = builder.build_pure_dml_line('abc', 'some text')

		assert line.split('\t', 1)[0] == 'abc'

	def test_a_hash_full_of_punctuation_survives(self, builder):
		# Taken from the E21 capture, where hashes like this are the common case.
		awkward = '-C}eem@/@?F'
		line = builder.build_pure_dml_line(awkward, 'INFO started')

		assert line.split('\t', 1)[0] == awkward

	def test_a_hash_containing_a_space_survives(self, builder):
		# 345 of 2,991 hashes on that capture contain one. This is the case a space
		# delimiter cannot represent at all.
		spaced = 'ab cd ef'
		line = builder.build_pure_dml_line(spaced, 'INFO started')

		assert line.split('\t', 1)[0] == spaced

	def test_the_template_never_introduces_a_tab(self, builder):
		# The extraction reads to the first tab, so exactly one may appear in the line.
		line = builder.build_pure_dml_line('h', 'Line1\nLine2\r\nLine3')

		assert line.count('\t') == 1


class TestExpandUnsafeDetection:
	"""
	A pattern this app cannot reconstruct is marked rather than expanded wrongly.

	Both causes are prevented at the Receiver, by varMaxRecurIndexes: 0 and maxPerObject: 1,
	so a correctly configured deployment marks nothing. These tests are the falsifier for
	that claim: they pin what counts as unsafe and, just as importantly, what does not.
	"""

	@pytest.fixture
	def builder(self):
		return TenxDMLBuilder(
			timestamp_placeholder='__TENX_TS__',
			variable_separator='$'
		)

	def test_plain_variable_is_safe(self, builder):
		assert builder.scan_expand_unsafe('pod-$-$ started') == ''

	def test_single_timestamp_is_safe(self, builder):
		assert builder.scan_expand_unsafe('$(yyyy-MM-dd HH:mm:ss) INFO $') == ''

	def test_dollar_zero_paren_is_the_escape_not_a_back_reference(self, builder):
		# "$0(" is a plain variable followed by a literal "(", not an offset.
		assert builder.scan_expand_unsafe('method $0(arg) called') == ''

	def test_back_reference_is_unsafe(self, builder):
		assert builder.scan_expand_unsafe('[KAFKA_PORT_$_TCP_PORT, $1]') == 'back-reference'

	def test_every_back_reference_offset_is_caught(self, builder):
		for digit in '123456789':
			assert builder.scan_expand_unsafe('a $ b $%s' % digit) == 'back-reference'

	def test_escaped_dollar_before_a_digit_is_literal_text(self, builder):
		# A price in the log line is escaped by the engine, so it is not an offset.
		assert builder.scan_expand_unsafe('price was /$5 today') == ''

	def test_two_timestamps_are_unsafe(self, builder):
		pattern = '[$(yyyy-MM-dd HH:mm:ss,SSS)] INFO Kafka startTimeMs: $(+%s)'
		assert builder.scan_expand_unsafe(pattern) == 'multiple-timestamps'

	def test_both_reasons_are_reported(self, builder):
		pattern = '$(yyyy) $1 $(HH)'
		assert builder.scan_expand_unsafe(pattern) == 'back-reference,multiple-timestamps'

	def test_record_carries_the_reason(self, builder):
		record = builder.build_kv_record_data('hash1', '[PORT_$_TCP, $1]')
		assert record[RECORD_EXPAND_UNSAFE] == 'back-reference'

	def test_record_is_empty_for_a_safe_pattern(self, builder):
		record = builder.build_kv_record_data('hash2', 'pod-$ started')
		assert record[RECORD_EXPAND_UNSAFE] == ''


class TestLabelledTemplates:
	"""A template in the labelled encoding: its id, its check, and the record Consume KV stores for it."""

	# Ids as the engine computes them (SHA-256 of the template's UTF-8 JSON text, base62 digits least significant first).
	@pytest.mark.parametrize('template,template_id', [
		(['a'], 'u1jRvp2kZ5'),
		(['x=', 0, ' y ', -1, 'é\t'], '6Ii0MrHbPb'),
	])
	def test_the_id_is_the_engines(self, template, template_id):
		import tenx_dml_builder as b
		assert b.labelled_template_id(template) == template_id

	def test_the_id_of_a_template_with_a_timestamp_format_hashes_the_template_a_line_feed_and_the_format(self):
		import tenx_dml_builder as b
		assert b.labelled_id_text(['', -1, ' x=', 0, ''], 'MMM dd HH:mm:ss') == '["",-1," x=",0,""]\nMMM dd HH:mm:ss'
		assert b.labelled_template_id(['', -1, ' x=', 0, ''], 'MMM dd HH:mm:ss') == '1WTnHPgUJE'
		assert b.labelled_template_id(['', -1, ' x=', 0, '']) == 'YiwUEf1bBz'

	def test_the_text_has_no_white_space_and_escapes_only_what_json_requires(self):
		import tenx_dml_builder as b
		assert b.labelled_template_text(['a "b"/é', 3, '\x01\n']) == '["a \\"b\\"/é",3,"\\u0001\\n"]'

	@pytest.mark.parametrize('template', [['a'], ['a', 0, 'b'], ['', -1, '', 12, '']])
	def test_text_and_references_alternate(self, template):
		import tenx_dml_builder as b
		assert b.labelled_template_valid(template)

	@pytest.mark.parametrize('template', [[], 'a', ['a', 0], [0], ['a', 'b', 'c'], ['a', -2, 'b'], ['a', True, 'b'],
		['a', 1.0, 'b'], ['a', 0, 1], None])
	def test_anything_else_is_not_a_labelled_template(self, template):
		import tenx_dml_builder as b
		assert not b.labelled_template_valid(template)

	def test_each_part_is_the_reference_before_its_text(self):
		import tenx_dml_builder as b
		record = b.labelled_record('Q7f2Ab9Zx0', ['', -1, ' ', 0, ':', 0, ''])
		assert record == {'_key': 'Q7f2Ab9Zx0', 'pattern_hash': 'Q7f2Ab9Zx0', 'template_encoding': 'labelled',
			'label_parts': [':', '-1: ', '0::', '0:']}
		assert b.is_labelled(record) and not b.is_labelled({'pattern': 'x'})

	def test_the_record_holds_the_timestamp_format_as_splunk_reads_it(self):
		import tenx_dml_builder as b
		record = b.labelled_record('Q7f2Ab9Zx0', ['', -1, ''], "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'")
		assert record['timestamp_format'] == '%Y-%m-%dT%H:%M:%S.%3QZ'
		assert b.labelled_record('Q7f2Ab9Zx0', ['', -1, ''], 'epoch')['timestamp_format'] == '__TENX_EPOCH__'

	def test_the_id_of_a_template_with_a_zone_hashes_a_line_feed_and_the_zone_after_the_format(self):
		import tenx_dml_builder as b
		template = ['', -1, ' x=', 0, '']
		assert b.labelled_id_text(template, 'MMM dd HH:mm:ss', 'America/New_York') == (
			'["",-1," x=",0,""]\nMMM dd HH:mm:ss\nAmerica/New_York')
		# ids as the engine's LabelLayout computes them
		assert b.labelled_template_id(template, 'MMM dd HH:mm:ss', 'America/New_York') == 'hYxeVpIPOx'
		assert b.labelled_template_id(['', -1, ' devname=', 0, ''], 'MMM dd HH:mm:ss', 'America/New_York') == '70MOI44tXW'
		assert b.labelled_template_id(template, 'MMM dd HH:mm:ss') == '1WTnHPgUJE'

	def test_the_record_holds_the_zone_and_its_offsets(self):
		import tenx_dml_builder as b
		record = b.labelled_record('Q7f2Ab9Zx0', ['', -1, ''], 'MMM dd HH:mm:ss', 'America/New_York')
		assert record['timestamp_zone'] == 'America/New_York'
		assert record['timestamp_offsets'] == list(b.zone_offsets('America/New_York'))
		assert 'timestamp_zone' not in b.labelled_record('Q7f2Ab9Zx0', ['', -1, ''], 'MMM dd HH:mm:ss')

	@pytest.mark.parametrize('epoch,offset', [
		(1786390605, -14400),
		(1793511000, -14400),
		(1793512799, -14400),
		(1793512800, -18000),
		(1772953199, -18000),
		(1772953200, -14400),
		(0, -18000),
		(4131215999, -18000),
	])
	def test_the_offsets_give_the_zones_offset_at_each_instant(self, epoch, offset):
		import tenx_dml_builder as b
		bucket = b.zone_offsets('America/New_York')[epoch // b.ZONE_BUCKET_SECONDS]
		second = epoch % b.ZONE_BUCKET_SECONDS
		marks = [tuple(int(n) for n in mark.split(':')) for mark in bucket.split(' ')]
		assert marks[0][0] == 0 and [m[0] for m in marks] == sorted(m[0] for m in marks)
		assert [o for start, o in marks if start <= second][-1] == offset

	@pytest.mark.parametrize('zone,seconds', [
		('+05:30', 19800), ('-03:00', -10800), ('UTC+01:00', 3600), ('GMT-09:30', -34200), ('+05:45:30', 20730),
	])
	def test_a_fixed_offset_zone_has_one_offset(self, zone, seconds):
		import tenx_dml_builder as b
		assert set(b.zone_offsets(zone)) == {'0:%d' % seconds}

	@pytest.mark.parametrize('zone', ['Nowhere/Zone', '../../etc/passwd', 'America', '+19:00', '', 'America/New York'])
	def test_a_zone_that_cannot_be_read_has_no_offsets(self, zone):
		import tenx_dml_builder as b
		assert b.zone_offsets(zone) is None

	def test_without_zone_data_no_region_zone_is_read(self, monkeypatch):
		import tenx_dml_builder as b
		monkeypatch.setattr(b, 'zoneinfo', None)
		assert b.read_zone('America/New_York') is None and b.read_zone('+05:30') is not None

	def test_a_host_with_no_zone_files_and_no_tzdata_package_reads_no_region_zone(self):
		# Windows has no zone files; zoneinfo then reads only the tzdata package
		import importlib.util
		import zoneinfo
		import tenx_dml_builder as b
		if importlib.util.find_spec('tzdata') is not None:
			pytest.skip('the tzdata package is installed')
		path = zoneinfo.TZPATH
		zoneinfo.reset_tzpath(to=[])
		zoneinfo.ZoneInfo.clear_cache()
		try:
			assert b.read_zone('America/New_York') is None
		finally:
			zoneinfo.reset_tzpath(to=path)
			zoneinfo.ZoneInfo.clear_cache()
