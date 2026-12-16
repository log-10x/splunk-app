"""
The README section "Who Reads the Templates" against the conf files: it names every collection and lookup that
holds template text, states their shipped read access, and its local.meta stanzas keep admin and sc_admin reading
and writing as shipped.
"""
import configparser
import os
import re

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
APP = os.path.join(ROOT, 'tenx-for-splunk')
ADMINS = ['admin', 'sc_admin']


def conf(name):
	parser = configparser.RawConfigParser(strict=False, interpolation=None)
	parser.optionxform = str
	parser.read(os.path.join(APP, 'default', name))
	return parser


def meta_stanzas(text):
	"""Stanza name -> {key: value} of a .meta file; the app stanza is ''."""
	stanzas, current = {}, None
	for line in text.splitlines():
		line = line.strip()
		if not line or line.startswith('#'):
			continue
		header = re.match(r'^\[(.*)\]$', line)
		if header:
			current = stanzas.setdefault(header.group(1), {})
		elif current is not None and '=' in line:
			key, value = line.split('=', 1)
			current[key.strip()] = value.strip()
	return stanzas


def roles(access, kind):
	found = re.search(kind + r'\s*:\s*\[([^\]]*)\]', access)
	return [r.strip() for r in found.group(1).split(',')] if found else None


def effective(stanzas, kind, name, key):
	"""The setting an object takes from default.meta: its own stanza, else its type's, else the app's."""
	for stanza in ('%s/%s' % (kind, name), kind, ''):
		if key in stanzas.get(stanza, {}):
			return stanzas[stanza][key]
	return None


def section():
	text = open(os.path.join(APP, 'README.md'), encoding='utf-8').read()
	return text.split('### Who Reads the Templates\n', 1)[1].split('\n### ', 1)[0]


def template_objects():
	"""(kind, name) of every collection that stores template text, plain or labelled, and of every lookup on one."""
	collections = conf('collections.conf')
	holding = [c for c in collections.sections() if collections.has_option(c, 'field.pattern')]
	transforms = conf('transforms.conf')
	lookups = [t for t in transforms.sections() if transforms.get(t, 'collection', fallback=None) in holding]
	return [('collections', c) for c in holding] + [('transforms', t) for t in lookups]


SHIPPED = meta_stanzas(open(os.path.join(APP, 'metadata', 'default.meta'), encoding='utf-8').read())
STEP = meta_stanzas(re.search(r'```ini\n(.*?)```', section(), re.S).group(1))


def test_the_objects_holding_template_text_are_the_four_the_readme_names():
	assert sorted(template_objects()) == [('collections', 'tenx_dml'), ('collections', 'tenx_dml_refused'),
										  ('transforms', 'tenx-dml-lookup'), ('transforms', 'tenx-dml-refused-lookup')]
	flat = re.sub(r'\s+', ' ', section())
	for _, name in template_objects():
		assert '`%s`' % name in flat, name


EVERY_ROLE = [('collections', 'tenx_dml'), ('transforms', 'tenx-dml-lookup')]
ADMINS_ONLY = [('collections', 'tenx_dml_refused'), ('transforms', 'tenx-dml-refused-lookup')]


def test_every_object_holding_template_text_has_its_read_access_named():
	assert sorted(EVERY_ROLE + ADMINS_ONLY) == sorted(template_objects())


@pytest.mark.parametrize('kind,name', EVERY_ROLE)
def test_every_role_reads_the_store_tx_expands_from(kind, name):
	assert roles(effective(SHIPPED, kind, name, 'access'), 'read') == ['*']


@pytest.mark.parametrize('kind,name', ADMINS_ONLY)
def test_admin_and_sc_admin_alone_read_the_refused_records(kind, name):
	assert roles(effective(SHIPPED, kind, name, 'access'), 'read') == ADMINS


def test_tx_reads_no_refused_record():
	tx_paths = ('tenx_prefilter.py', 'tenx_prefilter_parser.py', 'tenx_job_field.py', 'tenxsearch.py', 'tx.py',
				'tenx_search_builder.py', 'tenx_search_manager.py', 'tenx_search_handler.py')
	for name in tx_paths:
		text = open(os.path.join(APP, 'bin', name), encoding='utf-8').read()
		assert 'tenx_dml_refused' not in text and 'tenx-dml-refused-lookup' not in text, name
	macros = open(os.path.join(APP, 'default', 'macros.conf'), encoding='utf-8').read()
	assert 'tenx_dml_refused' not in macros and 'tenx-dml-refused-lookup' not in macros


def test_the_lookups_are_shared_with_every_app_and_the_template_collection_replicates():
	for kind, name in template_objects():
		if kind == 'transforms':
			assert effective(SHIPPED, kind, name, 'export') == 'system', name
	collections = conf('collections.conf')
	replicated = [c for c in collections.sections() if collections.get(c, 'replicate', fallback='false') == 'true']
	assert replicated == ['tenx_dml']
	assert collections.get('tenx_dml', 'field.template_encoding') == 'string'
	assert 'template_encoding' in conf('transforms.conf').get('tenx-dml-lookup', 'fields_list').split(',')


@pytest.mark.parametrize('kind,name', template_objects())
def test_the_local_meta_step_keeps_the_admin_roles_and_the_shipped_writes_and_sharing(kind, name):
	if '%s/%s' % (kind, name) not in STEP:
		return
	stanza = STEP['%s/%s' % (kind, name)]
	read = roles(stanza['access'], 'read')
	assert read[:2] == ADMINS and '*' not in read
	assert roles(stanza['access'], 'write') == roles(effective(SHIPPED, kind, name, 'access'), 'write') == ADMINS
	assert stanza.get('export') == effective(SHIPPED, kind, name, 'export')


def test_the_local_meta_step_names_the_objects_every_role_reads_and_no_other():
	named = set(STEP)
	assert set('%s/%s' % o for o in EVERY_ROLE) <= named <= set('%s/%s' % o for o in template_objects())


def test_the_rest_paths_name_the_collection_and_its_lookup():
	flat = re.sub(r'\s+', ' ', section())
	assert '/servicesNS/nobody/tenx-for-splunk/storage/collections/config/tenx_dml/acl' in flat
	assert '/servicesNS/nobody/tenx-for-splunk/data/transforms/lookups/tenx-dml-lookup/acl' in flat


def test_the_repository_readme_links_the_section():
	text = open(os.path.join(ROOT, 'README.md'), encoding='utf-8').read()
	assert 'tenx-for-splunk/README.md#who-reads-the-templates' in text
