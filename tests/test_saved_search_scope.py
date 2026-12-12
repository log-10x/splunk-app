"""
A saved search is written through the namespace of its own scope: nobody's, in the app that holds it, for a search
shared with its app or with every app; its owner's for a private one. Compile Scheduled Searches, its restore,
Recompile Compiled Alerts and the /tenx-alert endpoint each write a shared search itself, and a private copy and a
shared search of one name are two searches.
"""
import json
import urllib.error

import pytest

import tenx_alert_handler
import tenx_alert_persist as persist
import tenx_alert_recompile
import tenx_compile_pass as cp
from tenx_alert_compiler import AlertCompileResult, AlertStrategy
from test_compile_pass import FIELD, NEWER, Splunk, compiler_for, run, stanza
from test_tenx_alert_handler import MockConn, TestApplyPartialFailure, _handler

CONF = '/configs/conf-savedsearches/'
SAVED = '/saved/searches/'


def urls(splunk):
	return [url for url, _ in splunk.posts]


@pytest.mark.parametrize('sharing, app, namespace', [
	('app', 'search', '/servicesNS/nobody/search'),
	('global', 'Splunk_SA_CIM', '/servicesNS/nobody/Splunk_SA_CIM'),
	('user', 'search', '/servicesNS/sc_admin/search'),
])
def test_the_pass_and_its_restore_write_through_the_namespace_of_the_search_scope(sharing, app, namespace):
	splunk = Splunk([stanza('Logons', FIELD, app=app, owner='sc_admin', sharing=sharing)])

	_, rows = run(splunk)

	assert rows['Logons']['action'] == cp.COMPILED and rows['Logons']['sharing'] == sharing
	assert urls(splunk) == [namespace + CONF + 'Logons', namespace + SAVED + 'Logons']
	s = splunk.stanzas[0]
	assert s['search'] != FIELD and s[persist.ORIGINAL_SEARCH_KEY] == FIELD and len(splunk.stanzas) == 1
	splunk.posts = []

	_, restored = cp.restore(splunk)

	assert [r['action'] for r in restored] == [cp.RESTORED]
	assert urls(splunk) == [namespace + SAVED + 'Logons', namespace + CONF + 'Logons']
	assert s['search'] == FIELD and s[persist.AUTO_COMPILE_KEY] == persist.AUTO_OFF


def test_a_private_copy_and_a_shared_search_of_one_name_are_two_searches():
	private = 'index=wineventlog sourcetype=tenx_encoded EventCode=4625'
	splunk = Splunk([stanza('Logons', FIELD, app='search', owner='sc_admin', sharing='app'),
		stanza('Logons', private, app='search', owner='sc_admin', sharing='user')])
	assert len(cp.listed(splunk.stanzas)[0]) == 2

	_, rows = cp.compile_scheduled(splunk, compiler_for(), now=1797000000)

	assert sorted((r['sharing'], r['action']) for r in rows) == [('app', cp.COMPILED), ('user', cp.COMPILED)]
	assert urls(splunk) == ['/servicesNS/nobody/search' + CONF + 'Logons', '/servicesNS/nobody/search' + SAVED + 'Logons',
		'/servicesNS/sc_admin/search' + CONF + 'Logons', '/servicesNS/sc_admin/search' + SAVED + 'Logons']
	shared, mine = splunk.stanzas
	assert shared[persist.ORIGINAL_SEARCH_KEY] == FIELD and mine[persist.ORIGINAL_SEARCH_KEY] == private

	_, restored = cp.restore(splunk)

	assert len(restored) == 2 and [s['search'] for s in splunk.stanzas] == [FIELD, private]


def test_recompile_compiled_alerts_writes_a_shared_search_through_nobody():
	cart = 'index=wineventlog sourcetype=tenx_encoded cartstore EventCode=4624'
	splunk = Splunk([stanza('Cart', cart, app='search', owner='sc_admin', sharing='app')])
	run(splunk)
	splunk.posts = []

	summary = tenx_alert_recompile.recompile_all(splunk, tenx_alert_recompile.ALL_OWNERS, compiler_for(templates=NEWER))

	assert summary['recompiled'] == 1 and '"~h_cart2"' in splunk.stanzas[0]['search']
	assert urls(splunk) == ['/servicesNS/nobody/search' + CONF + 'Cart', '/servicesNS/nobody/search' + SAVED + 'Cart']


class Lookup(object):
	"""GET of one saved search: the entry given, or 404."""
	def __init__(self, entry=None):
		self.entry = entry

	def get(self, url, params=None):
		self.url = url
		if self.entry is None:
			raise urllib.error.HTTPError(url, 404, 'Not Found', {}, None)
		return {'entry': [self.entry]}


@pytest.mark.parametrize('entry, namespace', [
	({'name': 'n', 'acl': {'owner': 'sc_admin', 'app': 'search', 'sharing': 'app'}}, ('nobody', 'search')),
	({'name': 'n', 'acl': {'owner': 'sc_admin', 'app': 'Splunk_SA_CIM', 'sharing': 'global'}}, ('nobody', 'Splunk_SA_CIM')),
	({'name': 'n', 'acl': {'owner': 'sc_admin', 'app': 'search', 'sharing': 'user'}}, ('sc_admin', 'search')),
	(None, ('sc_admin', 'search')),
], ids=['app', 'global', 'private', 'new'])
def test_the_namespace_of_an_existing_saved_search(entry, namespace):
	conn = Lookup(entry)
	assert tenx_alert_recompile.saved_search_namespace(conn, 'sc_admin', 'n', 'search') == namespace
	assert conn.url == '/servicesNS/sc_admin/search/saved/searches/n'


def test_the_endpoint_writes_an_existing_shared_search_through_nobody(monkeypatch):
	import tenx_alert_compiler
	result = AlertCompileResult(AlertStrategy.NATIVE, 'NATIVE', 'sourcetype=tenx_encoded x')
	monkeypatch.setattr(tenx_alert_compiler, 'TenxAlertCompiler', lambda builder: type('C', (), {
		'compile': lambda self, source, app=None: result})())
	monkeypatch.setattr(tenx_alert_handler.tenx_util, 'get_tenx_config', lambda **k: {})
	conn = MockConn(entries=[{'name': 'n', 'acl': {'owner': 'sc_admin', 'app': 'search', 'sharing': 'app'}}])
	monkeypatch.setattr(tenx_alert_handler.tenx_util, 'ServerConnection', lambda **k: conn)
	request = json.loads(TestApplyPartialFailure()._in_string([('search', result.original_search), ('name', 'n')]))
	request['ns'] = {'app': 'search', 'user': 'sc_admin'}

	out = _handler().handle(json.dumps(request))

	assert out['payload']['applied'] is True
	assert [c[1] for c in conn.calls if c[0] == 'POST'] == [
		'/servicesNS/nobody/search/saved/searches/n', '/servicesNS/nobody/search/configs/conf-savedsearches/n']
