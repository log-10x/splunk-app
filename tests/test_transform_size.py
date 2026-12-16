"""
Splunk refuses to compile a search-time REGEX past a size ("regular expression is too large") and then skips its
transform. In Splunk 10.4.3 a codes transform of 500 codes compiled (18,849 characters, 504 capture groups) and one of
520 codes did not (19,600 characters, 524 groups). Every REGEX the app ships stays well under both.
"""
import configparser
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TRANSFORMS = os.path.join(ROOT, 'tenx-for-splunk', 'default', 'transforms.conf')
MAX_CHARACTERS = 15000
MAX_GROUPS = 400


def capture_groups(regex):
	"""The capture groups of a PCRE regex: ( not followed by ?, and the named forms, outside a class and an escape."""
	n, i, in_class = 0, 0, False
	while i < len(regex):
		c = regex[i]
		if c == '\\':
			i += 2
			continue
		if in_class:
			if c == ']':
				in_class = False
		elif c == '[':
			in_class = True
			if regex[i + 1:i + 2] == ']':
				i += 1
		elif c == '(':
			rest = regex[i + 1:i + 4]
			if rest.startswith('?('):
				# a condition, (?(2)... or (?(DEFINE)...: its reference is no group
				i = regex.index(')', i + 3) + 1
				continue
			if not rest.startswith('?') or rest.startswith(("?<", "?'", '?P<')) and not rest.startswith(('?<=', '?<!')):
				n += 1
		i += 1
	return n


def regexes():
	conf = configparser.RawConfigParser(strict=False, interpolation=None)
	conf.optionxform = str
	conf.read(TRANSFORMS, encoding='utf-8')
	return [(s, conf.get(s, 'REGEX')) for s in conf.sections() if conf.has_option(s, 'REGEX')]


def test_the_counter_counts_capture_groups_only():
	assert capture_groups(r'(a)(?:b)(?<n>c)(?=(d))[(]\((?<=e)(?P<m>f)(?(2)|(g))(?(DEFINE)(h))') == 6


@pytest.mark.parametrize('name,regex', regexes())
def test_every_regex_compiles_in_splunk_with_room_to_spare(name, regex):
	assert len(regex) <= MAX_CHARACTERS, (name, len(regex))
	assert capture_groups(regex) <= MAX_GROUPS, (name, capture_groups(regex))
