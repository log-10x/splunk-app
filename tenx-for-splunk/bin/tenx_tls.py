"""
Tenx TLS
========

The TLS context of every request the app's Python code sends to splunkd. Certificate checks
follow the certificate settings of this host's server.conf, read from disk before the first
request, so no session key is sent before the setting is known.

Settings read (server.conf):

- [sslConfig] sslVerifyServerCert, [pythonSslClientConfig] sslVerifyServerCert: the certificate
  chain is checked when either is true; unset is false.
- [sslConfig] sslVerifyServerName, [pythonSslClientConfig] sslVerifyServerName: the host name of
  the URI is checked against the certificate when either is true (and the chain is checked).
- [sslConfig] sslRootCAPath, or caCertFile within caPath: the CA certificates the chain is
  checked against. With none set, the chain is checked against the default CA store.
- [sslConfig] sslCommonNameToCheck, sslAltNameToCheck: when the chain is checked and either is
  set, the certificate's common name or one of its alternative names must be in them.

With the chain check off, the request is sent without a certificate check, as splunkd's own
client connections are with sslVerifyServerCert false.

Reading: Splunk's merged view of server.conf (splunk.clilib.cli_common). Where that cannot be
read, the server.conf files under $SPLUNK_HOME/etc are read directly; a check is then on when
any file turns it on. Where no file can be read either, the chain and the host name are checked
against the default CA store.
"""

import glob
import logging
import os
import ssl
import urllib.parse

logger = logging.getLogger(__name__)

SSL = 'sslConfig'
PYTHON = 'pythonSslClientConfig'

VERIFY_CERT = 'sslVerifyServerCert'
VERIFY_NAME = 'sslVerifyServerName'
ROOT_CA = 'sslRootCAPath'
CA_FILE = 'caCertFile'
CA_PATH = 'caPath'
COMMON_NAMES = 'sslCommonNameToCheck'
ALT_NAMES = 'sslAltNameToCheck'

KEYS = ((SSL, VERIFY_CERT), (SSL, VERIFY_NAME), (SSL, ROOT_CA), (SSL, CA_FILE), (SSL, CA_PATH),
		(SSL, COMMON_NAMES), (SSL, ALT_NAMES), (PYTHON, VERIFY_CERT), (PYTHON, VERIFY_NAME))
# Keys where a true value in any file turns the check on, when the files are read directly.
FLAGS = frozenset(((SSL, VERIFY_CERT), (SSL, VERIFY_NAME), (PYTHON, VERIFY_CERT), (PYTHON, VERIFY_NAME)))

_context = None


def is_true(value):
	return str(value or '').strip().lower() in ('1', 'true', 't', 'yes', 'y', 'on')


def merged_settings():
	"""{(stanza, key): value} from Splunk's merged server.conf. Raises when it cannot be read."""
	from splunk.clilib import cli_common
	settings = {}
	for stanza, key in KEYS:
		try:
			settings[(stanza, key)] = cli_common.getConfKeyValue('server', stanza, key)
		except KeyError:
			# A key or stanza the merged conf does not set: unset, which is off for a check.
			settings[(stanza, key)] = None
		except Exception:
			# Any other failure on the chain check setting sends the read to the files (read_settings).
			if (stanza, key) == (SSL, VERIFY_CERT):
				raise
			settings[(stanza, key)] = None
	return settings


def conf_files(home):
	"""server.conf files under home/etc, highest precedence first."""
	etc = os.path.join(home, 'etc')
	return ([os.path.join(etc, 'system', 'local', 'server.conf')]
			+ sorted(glob.glob(os.path.join(etc, 'apps', '*', 'local', 'server.conf')))
			+ sorted(glob.glob(os.path.join(etc, 'apps', '*', 'default', 'server.conf')))
			+ [os.path.join(etc, 'system', 'default', 'server.conf')])


def read_conf(path):
	"""{(stanza, key): value} of one .conf file, for the KEYS."""
	found, stanza = {}, None
	with open(path, encoding='utf-8', errors='replace') as f:
		for line in f:
			line = line.strip()
			if not line or line.startswith('#'):
				continue
			if line.startswith('[') and line.endswith(']'):
				stanza = line[1:-1].strip()
			elif '=' in line:
				key, value = (part.strip() for part in line.split('=', 1))
				if (stanza, key) in KEYS:
					found[(stanza, key)] = value
	return found


def file_settings(home):
	"""
	{(stanza, key): value} from the server.conf files under home, or None when none was read. A
	check key is true when any file sets it true; every other key takes the first file's value.
	"""
	settings, read = dict.fromkeys(KEYS), 0
	for path in conf_files(home):
		try:
			found = read_conf(path)
		except OSError:
			continue
		read += 1
		for key, value in found.items():
			if key in FLAGS:
				settings[key] = 'true' if is_true(settings[key]) or is_true(value) else value
			elif settings[key] is None:
				settings[key] = value
	return settings if read else None


def read_settings():
	"""(settings, where they were read from)."""
	try:
		return merged_settings(), 'merged server.conf'
	except Exception as e:
		logger.info("tenx_tls: the merged server.conf could not be read (%s); reading the files", e)
	home = os.environ.get('SPLUNK_HOME')
	settings = file_settings(home) if home else None
	if settings is not None:
		return settings, 'server.conf files'
	settings = dict.fromkeys(KEYS)
	settings[(SSL, VERIFY_CERT)] = settings[(SSL, VERIFY_NAME)] = 'true'
	return settings, 'no server.conf'


def _path(value):
	return os.path.expandvars(value.strip().strip('"')) if value and value.strip() else None


def ca_file(settings):
	"""The CA certificate file the chain is checked against, or None for the default CA store."""
	root = _path(settings.get((SSL, ROOT_CA)))
	if root:
		return root
	name = _path(settings.get((SSL, CA_FILE)))
	if not name:
		return None
	folder = _path(settings.get((SSL, CA_PATH)))
	return name if os.path.isabs(name) or not folder else os.path.join(folder, name)


def _names(value):
	return tuple(n.strip() for n in (value or '').split(',') if n.strip())


class NamesContext(ssl.SSLContext):
	"""A context that also requires the peer certificate's common name or an alternative name in its lists."""
	common_names = ()
	alt_names = ()

	def wrap_socket(self, *args, **kwargs):
		sock = super().wrap_socket(*args, **kwargs)
		try:
			check_names(sock.getpeercert(), self.common_names, self.alt_names)
		except Exception:
			sock.close()
			raise
		return sock


def check_names(cert, common_names, alt_names):
	"""Raises ssl.CertificateError unless a name of the certificate is listed; nothing to check when both lists are empty."""
	if not common_names and not alt_names:
		return
	cert = cert or {}
	subject = [value for rdn in cert.get('subject', ()) for key, value in rdn if key == 'commonName']
	alternatives = [value for kind, value in cert.get('subjectAltName', ()) if kind in ('DNS', 'IP Address')]
	if any(n in common_names for n in subject) or any(n in alt_names for n in alternatives):
		return
	raise ssl.CertificateError("splunkd certificate names %s are not in %s or %s" % (
		subject + alternatives, COMMON_NAMES, ALT_NAMES))


def build_context(settings):
	"""The ssl.SSLContext the settings call for."""
	get = lambda stanza, key: settings.get((stanza, key))
	if not (is_true(get(SSL, VERIFY_CERT)) or is_true(get(PYTHON, VERIFY_CERT))):
		context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
		context.check_hostname = False
		context.verify_mode = ssl.CERT_NONE
		return context
	context = NamesContext(ssl.PROTOCOL_TLS_CLIENT)
	context.check_hostname = is_true(get(SSL, VERIFY_NAME)) or is_true(get(PYTHON, VERIFY_NAME))
	context.verify_mode = ssl.CERT_REQUIRED
	ca = ca_file(settings)
	if ca:
		context.load_verify_locations(cafile=ca)
	else:
		context.load_default_certs()
	context.common_names = _names(get(SSL, COMMON_NAMES))
	context.alt_names = _names(get(SSL, ALT_NAMES))
	return context


def context():
	"""The context of this process's requests to splunkd, built once."""
	global _context
	if _context is None:
		settings, where = read_settings()
		built = build_context(settings)
		logger.info("tenx_tls: splunkd certificate check %s, host name check %s, CA %s (%s)",
					built.verify_mode == ssl.CERT_REQUIRED, built.check_hostname,
					ca_file(settings) or 'default store', where)
		_context = built
	return _context


def context_for(uri):
	"""context() for an https URI, None for any other."""
	return context() if urllib.parse.urlsplit(uri or '').scheme == 'https' else None


def reset():
	"""Forgets the built context, so the next request reads the settings again."""
	global _context
	_context = None
