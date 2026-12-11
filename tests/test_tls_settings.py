"""
Requests to splunkd follow server.conf's certificate settings (bin/tenx_tls.py). Checked against a local
HTTPS server with certificates made here by openssl: the request goes through, or fails before any request
is sent, as the settings say, for the three cases (check off; check on with a CA file; check on with none),
the host name check and the name lists; and the settings are read from Splunk's merged server.conf, from the
files when that cannot be read, and as "check everything" when neither can.
"""
import http.server
import os
import shutil
import ssl
import subprocess
import sys
import threading
import types

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, os.path.join(ROOT, 'tenx-for-splunk', 'bin'))
import tenx_tls
import tenx_job_field
import tenx_prefilter
import tenx_util

S, P = tenx_tls.SSL, tenx_tls.PYTHON


def settings(**values):
	"""Settings with keys given as sslConfig names, or python_<name> for pythonSslClientConfig."""
	out = dict.fromkeys(tenx_tls.KEYS)
	for name, value in values.items():
		out[(P, name[len('python_'):]) if name.startswith('python_') else (S, name)] = value
	return out


@pytest.fixture(scope='module')
def pki(tmp_path_factory):
	if shutil.which('openssl') is None:
		pytest.skip('openssl not found')
	d = str(tmp_path_factory.mktemp('pki'))
	run = lambda *a: subprocess.run(['openssl'] + list(a), cwd=d, check=True, capture_output=True)
	run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=Test Root',
		'-keyout', 'ca.key', '-out', 'ca.pem', '-addext', 'basicConstraints=critical,CA:TRUE',
		'-addext', 'keyUsage=critical,keyCertSign,cRLSign')
	run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=Other Root',
		'-keyout', 'other.key', '-out', 'other.pem', '-addext', 'basicConstraints=critical,CA:TRUE')
	for name, san in (('ip', 'IP:127.0.0.1'), ('dns', 'DNS:splunk.example')):
		run('req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=SplunkServer-%s' % name,
			'-keyout', name + '.key', '-out', name + '.csr')
		with open(os.path.join(d, name + '.ext'), 'w') as f:
			f.write('subjectAltName=%s\nbasicConstraints=CA:FALSE\n' % san)
		run('x509', '-req', '-in', name + '.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial',
			'-days', '2', '-out', name + '.pem', '-extfile', name + '.ext')
	return d


class Handler(http.server.BaseHTTPRequestHandler):
	seen = []

	def log_message(self, *args):
		pass

	def do_GET(self):
		Handler.seen.append(self.headers.get('Authorization'))
		body = b'{"entry": [{"content": {"custom.tenx_wild_search": "x"}}]}'
		self.send_response(200)
		self.send_header('Content-Length', str(len(body)))
		self.end_headers()
		self.wfile.write(body)


class Server(http.server.ThreadingHTTPServer):
	def handle_error(self, request, client_address):
		pass


@pytest.fixture(params=['ip', 'dns'])
def server(request, pki):
	httpd = Server(('127.0.0.1', 0), Handler)
	ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
	ctx.load_cert_chain(os.path.join(pki, request.param + '.pem'), os.path.join(pki, request.param + '.key'))
	httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
	threading.Thread(target=httpd.serve_forever, daemon=True).start()
	Handler.seen = []
	yield request.param, 'https://127.0.0.1:%d' % httpd.server_address[1]
	httpd.shutdown()
	httpd.server_close()


@pytest.fixture(autouse=True)
def fresh_context():
	tenx_tls.reset()
	yield
	tenx_tls.reset()


def use(monkeypatch, values):
	tenx_tls.reset()
	monkeypatch.setattr(tenx_tls, 'read_settings', lambda: (values, 'test'))


def read_job(uri):
	return tenx_job_field.read_job(uri, 'secret-session-key', '123.4')


class TestRequests:
	def test_check_off_reaches_any_certificate(self, monkeypatch, server):
		use(monkeypatch, settings(sslVerifyServerCert='false'))
		assert read_job(server[1]) == {'custom.tenx_wild_search': 'x'}
		assert Handler.seen == ['Splunk secret-session-key']

	def test_check_on_with_the_ca_file(self, monkeypatch, pki, server):
		use(monkeypatch, settings(sslVerifyServerCert='true', sslRootCAPath=os.path.join(pki, 'ca.pem')))
		assert read_job(server[1])
		assert Handler.seen == ['Splunk secret-session-key']

	def test_check_on_with_another_ca_sends_nothing(self, monkeypatch, pki, server):
		use(monkeypatch, settings(sslVerifyServerCert='true', sslRootCAPath=os.path.join(pki, 'other.pem')))
		with pytest.raises(ssl.SSLError):
			read_job(server[1])
		assert Handler.seen == []

	def test_check_on_with_no_ca_uses_the_default_store(self, monkeypatch, server):
		use(monkeypatch, settings(sslVerifyServerCert='true'))
		with pytest.raises(ssl.SSLError):
			read_job(server[1])
		assert Handler.seen == []

	def test_legacy_ca_file_in_ca_path(self, monkeypatch, pki, server):
		use(monkeypatch, settings(sslVerifyServerCert='true', caCertFile='ca.pem', caPath=pki))
		assert read_job(server[1])

	def test_python_client_stanza_turns_the_check_on(self, monkeypatch, pki, server):
		use(monkeypatch, settings(sslVerifyServerCert='false', python_sslVerifyServerCert='true',
								  sslRootCAPath=os.path.join(pki, 'other.pem')))
		with pytest.raises(ssl.SSLError):
			read_job(server[1])

	def test_host_name_check(self, monkeypatch, pki, server):
		kind, uri = server
		use(monkeypatch, settings(sslVerifyServerCert='true', sslVerifyServerName='true',
								  sslRootCAPath=os.path.join(pki, 'ca.pem')))
		if kind == 'ip':
			assert read_job(uri)
		else:
			with pytest.raises(ssl.SSLError):
				read_job(uri)
			assert Handler.seen == []

	def test_name_lists(self, monkeypatch, pki, server):
		kind, uri = server
		ca = os.path.join(pki, 'ca.pem')
		use(monkeypatch, settings(sslVerifyServerCert='true', sslRootCAPath=ca, sslCommonNameToCheck='SplunkServer-ip'))
		if kind == 'ip':
			assert read_job(uri)
		else:
			with pytest.raises(ssl.CertificateError):
				read_job(uri)
			assert Handler.seen == []
		use(monkeypatch, settings(sslVerifyServerCert='true', sslRootCAPath=ca, sslAltNameToCheck='splunk.example, x'))
		if kind == 'dns':
			assert read_job(uri)
		else:
			with pytest.raises(ssl.CertificateError):
				read_job(uri)

	def test_prefilter_and_server_connection_take_the_same_context(self, monkeypatch, pki, server):
		use(monkeypatch, settings(sslVerifyServerCert='true', sslRootCAPath=os.path.join(pki, 'other.pem')))
		with pytest.raises(ssl.SSLError):
			tenx_prefilter.Splunkd(server[1]).request('GET', '/services/x', None, {'Authorization': 'Splunk k'})
		with pytest.raises(Exception):
			tenx_util.ServerConnection(server[1], 'admin', {'session_key': 'k'}).get('/services/x')
		assert Handler.seen == []
		use(monkeypatch, settings(sslVerifyServerCert='true', sslRootCAPath=os.path.join(pki, 'ca.pem')))
		assert tenx_prefilter.Splunkd(server[1]).request('GET', '/services/x', None, {'Authorization': 'Splunk k'})
		assert tenx_util.ServerConnection(server[1], 'admin', {'session_key': 'k'}).get('/services/x')

	def test_missing_ca_file_fails_closed(self, monkeypatch, pki, server):
		use(monkeypatch, settings(sslVerifyServerCert='true', sslRootCAPath=os.path.join(pki, 'missing.pem')))
		with pytest.raises(OSError):
			read_job(server[1])
		assert Handler.seen == []


def write(path, text):
	os.makedirs(os.path.dirname(path), exist_ok=True)
	with open(path, 'w') as f:
		f.write(text)


class TestReadingSettings:
	def test_merged_conf_first(self, monkeypatch):
		cli_common = types.ModuleType('splunk.clilib.cli_common')
		values = {('sslConfig', 'sslVerifyServerCert'): 'true', ('sslConfig', 'sslRootCAPath'): '/ca.pem'}

		def get(conf, stanza, key):
			assert conf == 'server'
			if (stanza, key) not in values:
				raise KeyError(key)
			return values[(stanza, key)]

		cli_common.getConfKeyValue = get
		monkeypatch.setitem(sys.modules, 'splunk.clilib.cli_common', cli_common)
		monkeypatch.setattr(sys.modules['splunk.clilib'], 'cli_common', cli_common, raising=False)
		got, where = tenx_tls.read_settings()
		assert where == 'merged server.conf'
		assert got[(S, 'sslVerifyServerCert')] == 'true' and got[(S, 'sslRootCAPath')] == '/ca.pem'
		assert got[(P, 'sslVerifyServerCert')] is None

	def test_files_when_the_merged_conf_cannot_be_read(self, monkeypatch, tmp_path):
		monkeypatch.delitem(sys.modules, 'splunk.clilib.cli_common', raising=False)
		monkeypatch.delattr(sys.modules['splunk.clilib'], 'cli_common', raising=False)
		home = str(tmp_path)
		write(os.path.join(home, 'etc/system/default/server.conf'),
			  '[sslConfig]\nsslVerifyServerCert = false\nsslRootCAPath = $SPLUNK_HOME/etc/auth/cacert.pem\n')
		write(os.path.join(home, 'etc/apps/org_tls/local/server.conf'),
			  '# set by the TLS app\n[sslConfig]\nsslVerifyServerCert = true\nsslRootCAPath = /org/ca.pem\n')
		write(os.path.join(home, 'etc/system/local/server.conf'),
			  '[general]\nsslVerifyServerCert = true\n[sslConfig]\nsslVerifyServerCert = false\n')
		monkeypatch.setenv('SPLUNK_HOME', home)
		got, where = tenx_tls.read_settings()
		assert where == 'server.conf files'
		# a check is on when any file turns it on; a path comes from the first file that sets it
		assert got[(S, 'sslVerifyServerCert')] == 'true'
		assert got[(S, 'sslRootCAPath')] == '/org/ca.pem'
		write(os.path.join(home, 'etc/apps/org_tls/local/server.conf'), '[sslConfig]\n')
		got, _ = tenx_tls.read_settings()
		assert got[(S, 'sslVerifyServerCert')] == 'false'
		assert tenx_tls.ca_file(got) == os.path.join(home, 'etc/auth/cacert.pem')

	def test_nothing_readable_checks_everything(self, monkeypatch, tmp_path):
		monkeypatch.delitem(sys.modules, 'splunk.clilib.cli_common', raising=False)
		monkeypatch.delattr(sys.modules['splunk.clilib'], 'cli_common', raising=False)
		monkeypatch.setenv('SPLUNK_HOME', str(tmp_path))
		got, where = tenx_tls.read_settings()
		assert where == 'no server.conf'
		context = tenx_tls.build_context(got)
		assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname

	def test_unreadable_check_setting_is_not_taken_as_false(self, monkeypatch, tmp_path):
		cli_common = types.ModuleType('splunk.clilib.cli_common')

		def get(conf, stanza, key):
			raise RuntimeError('btool failed')

		cli_common.getConfKeyValue = get
		monkeypatch.setitem(sys.modules, 'splunk.clilib.cli_common', cli_common)
		monkeypatch.setattr(sys.modules['splunk.clilib'], 'cli_common', cli_common, raising=False)
		monkeypatch.setenv('SPLUNK_HOME', str(tmp_path))
		_, where = tenx_tls.read_settings()
		assert where == 'no server.conf'

	def test_check_off_context(self):
		context = tenx_tls.build_context(settings(sslVerifyServerCert='false', sslVerifyServerName='true'))
		assert context.verify_mode == ssl.CERT_NONE and not context.check_hostname

	def test_http_uri_takes_no_context(self):
		assert tenx_tls.context_for('http://127.0.0.1:8089') is None


def test_no_call_site_turns_the_check_off():
	bin_dir = os.path.join(ROOT, 'tenx-for-splunk', 'bin')
	for name in sorted(os.listdir(bin_dir)):
		if not name.endswith('.py') or name in ('tenx_tls.py', 'tenx_search_report.py'):
			continue
		with open(os.path.join(bin_dir, name)) as f:
			text = f.read()
		assert 'CERT_NONE' not in text and '_create_unverified_context' not in text, name


# server.conf as read on a Splunk Cloud Platform 10.8.0.2 trial stack (measure/tls_settings.py): the chain check
# unset in [sslConfig], 0 in [pythonSslClientConfig], a CA file and folder set, no name lists.
CLOUD_TRIAL = {
	(S, 'sslVerifyServerName'): '0', (S, 'caCertFile'): '$SPLUNK_HOME/etc/auth/cacert.pem',
	(S, 'caPath'): '/opt/splunk/etc/auth', (P, 'sslVerifyServerCert'): '0', (P, 'sslVerifyServerName'): '0',
}


def merged_conf(monkeypatch, values):
	cli_common = types.ModuleType('splunk.clilib.cli_common')

	def get(conf, stanza, key):
		return values[(stanza, key)]  # a key the conf does not set raises KeyError

	cli_common.getConfKeyValue = get
	monkeypatch.setitem(sys.modules, 'splunk.clilib.cli_common', cli_common)
	monkeypatch.setattr(sys.modules['splunk.clilib'], 'cli_common', cli_common, raising=False)


class TestUnsetIsOff:
	def test_the_cloud_trial_settings_read_merged_check_nothing(self, monkeypatch, server):
		merged_conf(monkeypatch, CLOUD_TRIAL)
		got, where = tenx_tls.read_settings()
		assert where == 'merged server.conf'
		assert got[(S, 'sslVerifyServerCert')] is None
		context = tenx_tls.context()
		assert context.verify_mode == ssl.CERT_NONE and not context.check_hostname
		assert read_job(server[1])
		assert Handler.seen == ['Splunk secret-session-key']

	def test_the_cloud_trial_settings_read_from_the_files_check_nothing(self, monkeypatch, tmp_path):
		monkeypatch.delitem(sys.modules, 'splunk.clilib.cli_common', raising=False)
		monkeypatch.delattr(sys.modules['splunk.clilib'], 'cli_common', raising=False)
		write(os.path.join(str(tmp_path), 'etc/system/local/server.conf'),
			  '[sslConfig]\nsslVerifyServerName = 0\ncaCertFile = $SPLUNK_HOME/etc/auth/cacert.pem\n'
			  'caPath = /opt/splunk/etc/auth\n\n[pythonSslClientConfig]\nsslVerifyServerCert = 0\nsslVerifyServerName = 0\n')
		monkeypatch.setenv('SPLUNK_HOME', str(tmp_path))
		got, where = tenx_tls.read_settings()
		assert where == 'server.conf files' and got[(S, 'sslVerifyServerCert')] is None
		assert tenx_tls.build_context(got).verify_mode == ssl.CERT_NONE

	def test_unset_and_false_are_off_and_true_is_on(self, monkeypatch):
		# [pythonSslClientConfig] sets the check to 0 on the trial stack, so [sslConfig] alone does not turn it on.
		for stanza in (P, S):
			for value, on in ((None, False), ('false', False), ('0', False), ('true', True), ('1', True)):
				# no CA file of the stack on this machine: the default store
				values = {k: v for k, v in CLOUD_TRIAL.items() if k not in ((S, 'caCertFile'), (S, 'caPath'))}
				if value is not None:
					values[(stanza, 'sslVerifyServerCert')] = value
				merged_conf(monkeypatch, values)
				got, _ = tenx_tls.read_settings()
				assert (tenx_tls.build_context(got).verify_mode == ssl.CERT_REQUIRED) is (on and stanza == P), value


class TestSplunkRestRules:
	"""The rules of Splunk's own Python client (splunk.rest getcontext and simpleRequest, Splunk Enterprise 10.2.2)."""

	def test_this_hosts_management_port_is_not_checked(self, monkeypatch, pki, server):
		use(monkeypatch, settings(sslVerifyServerCert='true', sslVerifyServerName='true',
								  sslRootCAPath=os.path.join(pki, 'other.pem')))
		port = int(server[1].rsplit(':', 1)[1])
		monkeypatch.setattr(tenx_tls, '_mgmt_port', port)
		assert read_job(server[1])
		assert tenx_prefilter.Splunkd(server[1]).request('GET', '/services/x', None, {'Authorization': 'Splunk k'})
		assert tenx_util.ServerConnection(server[1], 'admin', {'session_key': 'k'}).get('/services/x')
		monkeypatch.setattr(tenx_tls, '_mgmt_port', port + 1)
		with pytest.raises(ssl.SSLError):
			read_job(server[1])

	def test_a_host_name_is_checked_as_its_fqdn(self, monkeypatch, pki, server):
		kind, uri = server
		use(monkeypatch, settings(sslVerifyServerCert='true', sslVerifyServerName='true',
								  sslRootCAPath=os.path.join(pki, 'ca.pem')))
		monkeypatch.setattr(tenx_tls, '_mgmt_port', 1)
		monkeypatch.setattr(tenx_tls.socket, 'getfqdn', lambda name: 'splunk.example' if name == 'localhost' else name)
		by_name = uri.replace('127.0.0.1', 'localhost')
		if kind == 'dns':
			assert read_job(by_name)
		else:
			with pytest.raises(ssl.SSLError):
				read_job(by_name)

	def test_the_python_stanza_replaces_the_ssl_stanza(self):
		on = settings(sslVerifyServerCert='true', python_sslVerifyServerCert='false')
		assert tenx_tls.build_context(on).verify_mode == ssl.CERT_NONE
		names = settings(sslVerifyServerCert='true', sslVerifyServerName='true', python_sslVerifyServerName='0',
						 sslAltNameToCheck='a', python_sslAltNameToCheck='b')
		context = tenx_tls.build_context(names)
		assert not context.check_hostname and context.alt_names == ('b',)

	@pytest.mark.parametrize('host, loopback', [
		('127.0.0.1', True), ('127.4.5.6', True), ('::1', True), ('0.0.0.0', True), ('localhost', True),
		('10.0.0.1', False), ('::2', False), ('', False), (None, False)])
	def test_loopback_hosts(self, host, loopback):
		assert tenx_tls.is_loopback(host) is loopback

	def test_the_management_port_from_web_conf(self, monkeypatch):
		cli_common = types.ModuleType('splunk.clilib.cli_common')
		cli_common.getWebConfKeyValue = lambda key: {'mgmtHostPort': '0.0.0.0:8189'}[key]
		monkeypatch.setitem(sys.modules, 'splunk.clilib.cli_common', cli_common)
		monkeypatch.setattr(sys.modules['splunk.clilib'], 'cli_common', cli_common, raising=False)
		assert tenx_tls.mgmt_port() == 8189
		tenx_tls.reset()
		monkeypatch.delitem(sys.modules, 'splunk.clilib.cli_common')
		monkeypatch.delattr(sys.modules['splunk.clilib'], 'cli_common')
		assert tenx_tls.mgmt_port() == tenx_tls.DEFAULT_MGMT_PORT
