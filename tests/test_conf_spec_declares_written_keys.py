"""
Every stanza and key the app writes into a conf file, or reads from tenx_config.conf, is declared in
README/<conf>.conf.spec, so `splunk btool check` reports none of them as invalid.

The tenx_replay.conf writes are read from bin/tenxreplay.py itself: each REST write to the conf, the
stanza it names and the keys of the body it sends.
"""
import ast
import glob
import os
import re

import tenx_alert_persist
import tenx_compile_pass
import tenx_consts
import tenx_replay_builder as builder

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = os.path.join(ROOT, 'tenx-for-splunk')
BIN = os.path.join(APP, 'bin')

# A stanza named by a variable: an original sourcetype.
SOURCETYPE = '<sourcetype>'
# Keys taken from a value the code builds at run time.
DYNAMIC = '<dynamic>'


def spec(name):
	"""{stanza as written in the spec: [key patterns]} of README/<name>.conf.spec."""
	stanzas, current = {}, None
	for line in open(os.path.join(APP, 'README', name + '.conf.spec'), encoding='utf-8'):
		m = re.match(r'^\[(.+)\]\s*$', line)
		if m:
			current = stanzas.setdefault(m.group(1), [])
			continue
		m = re.match(r'^([^\s#*\[][^\s=]*)\s*=', line)
		if m and current is not None:
			current.append(m.group(1))
	return stanzas


def pattern(text):
	"""A spec stanza or key as a regex: each <...> part matches any text."""
	return re.compile('^' + ''.join('.+' if p.startswith('<') else re.escape(p)
									for p in re.split(r'(<[^>]+>)', text) if p) + '$')


def declares(stanzas, key):
	return any(pattern(k).match(key) for k in stanzas)


def wildcard_stanza(stanzas):
	return next(s for s in stanzas if s.startswith('<') and s.endswith('>'))


class Writes:
	"""The tenx_replay.conf writes of bin/tenxreplay.py: [(function, stanza, set of keys)]."""

	def __init__(self, path):
		self.tree = ast.parse(open(path, encoding='utf-8').read())
		self.constants = dict((t.id, n.value.value) for n in self.tree.body if isinstance(n, ast.Assign)
							  and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str)
							  for t in n.targets if isinstance(t, ast.Name))
		self.writes, self.unread = [], []
		for fn in ast.walk(self.tree):
			if isinstance(fn, ast.FunctionDef):
				self._function(fn)

	def value(self, node):
		"""The string a key or stanza expression names, or None when it is not a constant."""
		if isinstance(node, ast.Constant) and isinstance(node.value, str):
			return node.value
		if isinstance(node, ast.Name):
			return self.constants.get(node.id)
		if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == 'builder':
			found = getattr(builder, node.attr, None)
			return found if isinstance(found, str) else None
		return None

	def _key(self, node):
		return self.value(node) or DYNAMIC

	def _function(self, fn):
		dicts, bases, paths = {}, {}, {}
		for node in ast.walk(fn):
			if isinstance(node, ast.Assign) and len(node.targets) == 1:
				target = node.targets[0]
				if isinstance(target, ast.Name):
					keys = self._literal(node.value)
					if keys is not None:
						dicts.setdefault(target.id, set()).update(keys)
					elif self._is_dict_call(node.value):
						dicts.setdefault(target.id, set()).update(self._kwargs(node.value))
						for arg in node.value.args:
							bases.setdefault(target.id, []).append(arg)
					if 'conf-%s' in ast.unparse(node.value):
						paths[target.id] = node.value
				elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
					dicts.setdefault(target.value.id, set()).add(self._key(target.slice))
			elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'update'
				  and isinstance(node.func.value, ast.Name)):
				dicts.setdefault(node.func.value.id, set()).update(self._kwargs(node))
		for name, args in bases.items():
			for arg in args:
				dicts[name].update(dicts.get(arg.id, {DYNAMIC}) if isinstance(arg, ast.Name) else {DYNAMIC})
		for node in ast.walk(fn):
			if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == '_rest'
					and node.args):
				continue
			path = paths.get(node.args[0].id, node.args[0]) if isinstance(node.args[0], ast.Name) else node.args[0]
			text = ast.unparse(path)
			if 'conf-%s' not in text or 'CONF' not in text or len(node.args) < 2:
				continue
			stanza, keys = self._body(node.args[1], dicts)
			if stanza is None:
				quoted = [c for c in ast.walk(path) if isinstance(c, ast.Call) and ast.unparse(c.func).endswith('quote')]
				stanza = (self.value(quoted[0].args[0]) or SOURCETYPE) if quoted else None
			if stanza is None:
				self.unread.append((fn.name, text))
			else:
				self.writes.append((fn.name, stanza, keys))

	def _literal(self, node):
		if isinstance(node, ast.Dict):
			return set(self._key(k) for k in node.keys)
		return None

	@staticmethod
	def _is_dict_call(node):
		return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'dict'

	def _kwargs(self, call):
		return set(k.arg for k in call.keywords if k.arg)

	def _body(self, node, dicts):
		"""(the stanza named by a name key or None, the keys) of a write's body."""
		stanza, keys = None, set()
		if isinstance(node, ast.Dict):
			for k, v in zip(node.keys, node.values):
				if self.value(k) == 'name':
					stanza = self.value(v) or SOURCETYPE
				else:
					keys.add(self._key(k))
		elif self._is_dict_call(node):
			for kw in node.keywords:
				if kw.arg == 'name':
					stanza = self.value(kw.value) or SOURCETYPE
				elif kw.arg:
					keys.add(kw.arg)
			for arg in node.args:
				keys |= dicts.get(arg.id, {DYNAMIC}) if isinstance(arg, ast.Name) else {DYNAMIC}
		elif isinstance(node, ast.Name):
			keys |= dicts.get(node.id, {DYNAMIC})
		else:
			keys.add(DYNAMIC)
		return stanza, keys


WRITES = Writes(os.path.join(BIN, 'tenxreplay.py'))


def reserved_stanzas():
	"""The tenx_replay.conf stanzas tenx_replay_builder reserves: every *_STANZA name that starts with tenx:."""
	return sorted(v for k, v in vars(builder).items() if k.endswith('_STANZA') and isinstance(v, str)
				  and v.startswith('tenx:'))


class TestTenxReplayConf:
	def test_every_write_names_its_stanza(self):
		assert WRITES.writes and not WRITES.unread, WRITES.unread
		written = set(s for _, s, _ in WRITES.writes)
		assert SOURCETYPE in written and builder.SAMPLED_STANZA in written, written

	def test_every_reserved_stanza_is_declared_by_name(self):
		declared = spec('tenx_replay')
		names = set(reserved_stanzas()) | set(s for _, s, _ in WRITES.writes if s != SOURCETYPE)
		missing = sorted(n for n in names if n not in declared)
		assert not missing, missing

	def test_every_key_written_is_declared_in_its_stanza(self):
		declared = spec('tenx_replay')
		missing = []
		for fn, stanza, keys in WRITES.writes:
			patterns = declared.get(wildcard_stanza(declared) if stanza == SOURCETYPE else stanza, [])
			for key in keys:
				if key == DYNAMIC:
					if not any('<' in p for p in patterns):
						missing.append((fn, stanza, key))
				elif not declares(patterns, key):
					missing.append((fn, stanza, key))
		assert not missing, missing

	def test_retired_unit_names_match_the_declared_key(self):
		now = 1765584000
		kept, _ = builder.retire_units({builder.unit_macro('XmlWinEventLog'), builder.unit_macro('app:kv')}, {}, now,
									   builder.DEFAULT_SETTINGS['replay_unit_grace_days'],
									   builder.DEFAULT_SETTINGS['replay_max_sourcetypes'])
		patterns = spec('tenx_replay')[builder.RETIRED_STANZA]
		assert kept and all(declares(patterns, k) for k in kept), (kept, patterns)


def conf_calls(conf):
	"""(file, line, argument count, keyword names) of each call in bin/ whose first argument names conf-<conf>."""
	out = []
	for path in sorted(glob.glob(os.path.join(BIN, '*.py'))):
		for node in ast.walk(ast.parse(open(path, encoding='utf-8').read())):
			if isinstance(node, ast.Call) and node.args and 'conf-' + conf in ast.unparse(node.args[0]):
				out.append((os.path.basename(path), node.lineno, len(node.args), [k.arg for k in node.keywords]))
	return out


class TestTenxConfigConf:
	def test_the_app_only_reads_tenx_config_conf(self):
		calls = conf_calls('tenx_config')
		assert calls
		writes = [c for c in calls if c[2] > 1 or set(c[3]) & {'data', 'body', 'method'}]
		assert not writes, writes

	def test_every_setting_read_is_declared(self):
		declared = spec('tenx_config')['config']
		read = set(k for k, v in tenx_consts.DEFAULT_CONFIG.items() if not isinstance(v, list))
		read |= set(builder.DEFAULT_SETTINGS)
		for path in glob.glob(os.path.join(BIN, '*.py')):
			for node in ast.walk(ast.parse(open(path, encoding='utf-8').read())):
				if (isinstance(node, ast.Call) and ast.unparse(node.func).endswith('conf_setting') and len(node.args) == 3
						and isinstance(node.args[1], ast.Constant) and node.args[1].value == 'config'
						and isinstance(node.args[2], ast.Constant)):
					read.add(node.args[2].value)
		assert 'field_narrowing' in read
		missing = sorted(k for k in read if not declares(declared, k))
		assert not missing, missing


class TestSavedSearchesConf:
	def test_every_key_written_is_declared(self):
		declared = spec('savedsearches')
		patterns = declared[wildcard_stanza(declared)]
		written = set(tenx_alert_persist.build_tenx_metadata('a', 'b', 'c', 'd', 'e'))
		written |= set(tenx_compile_pass._cleared())
		missing = sorted(k for k in written if not declares(patterns, k))
		assert written and not missing, missing
