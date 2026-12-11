"""
Tenx Utility Module
==================

This module provides common utility functions and classes used throughout the
tenx-for-splunk Splunk app. It includes:

- Configuration loading from tenx_config.conf
- Logging setup for Splunk app scripts
- REST API client for Splunk endpoints
- URL manipulation helpers
- SPL macro generation helpers

Classes
-------
ServerConnection
    Authenticated REST client for Splunk's management API.

Functions
---------
get_tenx_config(service=None, server_uri=None, token=None)
    Load app configuration from tenx_config.conf with defaults fallback.

setup_logger(logger_name, level)
    Configure rotating file handler for Splunk logging.

get_app_service(server_uri, token)
    Create splunklib service connection.

splunk_inflate_macro(debug=False)
    Return SPL string for tenx-inflate macro call.

Configuration
-------------
Configuration is loaded from default/tenx_config.conf and merged with defaults
from tenx_consts.DEFAULT_CONFIG. The function also scans props.conf to discover
which sourcetypes/sources use 10x field extraction.

Logging
-------
Logs are written to $SPLUNK_HOME/var/log/splunk/<logger_name>.log with:
- Rotating files (max 25MB, 5 backups)
- Format: timestamp level message

See Also
--------
- tenx_consts.py: Default configuration values
- tenx_config.conf: App configuration file
"""

import logging

logger = logging.getLogger(__name__)

import os
import json
import time
import logging.handlers
import urllib.request
import urllib.parse

from splunklib import client

import tenx_consts
import tenx_tls


# ============================================================================
# Splunk Service Connection
# ============================================================================


def get_app_service(server_uri, token):
	"""
	Returns a new splunk service for the provided uri and token.

	Basically wraps a call to client.connect
	"""
	host = urllib.parse.urlparse(server_uri)

	return client.connect(
		host=host.hostname,
		port=host.port,
		token=token,
		app='tenx-for-splunk',
		sharing='app',
		verify=True,
		context=tenx_tls.context_for(server_uri) or tenx_tls.context())


SPLUNK_SOURCE_PREFIX = 'source::'

# Key on the config dict get_tenx_config returns: True when the app's own configuration
# was read, False when it fell back to the built-in defaults because it could not be.
CONFIG_LOADED = 'config_loaded'

# Key on the config dict get_tenx_config returns: the field replay's coverage, read from
# tenx_replay.conf (written by the tenxreplay command), as {original sourcetype: {key: its value
# as written}} for the REPLAY_KEYS. {} when the conf does not exist or lists no sourcetype: no compact
# event carries tenx_sourcetype, and the search rewrite has no replay steps. None when it could
# not be read: the rewrite then runs the tenx-replay macro. See
# tenx_replay_builder.rewrite_replay().
REPLAY_COVERAGE = 'tenx_replay'
REPLAY_RESERVED = ('default', 'tenx:narrowing', 'tenx:retired', 'tenx:plan')
# What the rewrite reads of each stanza: tenx_replay_builder.rewrite_replay() and the keys it names
# (LEFT_OUT_KEY, COMMANDS_KEY, RENAMED_KEY).
REPLAY_KEYS = ('indexes', 'unit', 'left_out', 'commands', 'renamed')
# Key on the config dict get_tenx_config returns: the original sourcetypes that compact events are indexed
# under (tenx_replay.conf renamed = 1). They are in tenx_source_types too, so the search rewrite expands them.
RENAMED_SOURCE_TYPES = 'tenx_renamed_source_types'


def get_replay_coverage(service):
	"""The REPLAY_COVERAGE entry: see there."""
	try:
		conf = service.confs['tenx_replay']
	except KeyError:
		return {}
	except Exception as e:
		# Any failure other than "no such conf" (a 5xx, a timeout, a permission error) returns
		# None, and the rewrite then runs the full `tenx-replay` macro, never the text without
		# replay steps. Correct results first: if compact events carry tenx_sourcetype, only the
		# full macro cannot drop their fields (the text without replay would lose every add-on
		# field and so every event a field term on them selects). Cost second: where nothing
		# carries the field, `tenx-replay` is the shipped definition (one hidden extract, a few
		# hundred characters), whose results equal those of the text without replay, so the price
		# of a failed read there is small; where something does, the price is the full macro's
		# text, the most this search could pay.
		logger.warning("Failed reading tenx_replay.conf - {}".format(e), exc_info=1)
		return None
	try:
		return dict((stanza.name, dict((k, str(stanza.content.get(k, '') or '')) for k in REPLAY_KEYS))
					for stanza in conf if stanza.name not in REPLAY_RESERVED)
	except Exception as e:
		logger.warning("Failed reading tenx_replay.conf - {}".format(e), exc_info=1)
		return None


def _unique(names):
	"""The names in the order first seen, without repeats."""
	seen = set()
	result = []

	for name in names:
		if name not in seen:
			seen.add(name)
			result.append(name)

	return result


def props_conf_of(service):
	"""
	props.conf's stanzas, read through configs/conf-props. service.confs['props'] first GETs properties/props, the
	list of every props stanza of every app, to see that the file exists, and closes the connection without
	reading the answer: splunkd then logged "Socket error ... while accessing .../properties/props: Broken pipe"
	(Splunk Enterprise 9.4.15, 10.4.3 and 10.6.0.5, 3 to 6 lines an instance). props.conf always exists.
	"""
	if isinstance(service, getattr(client, 'Service', ())) and hasattr(client, 'ConfigurationFile'):
		return client.ConfigurationFile(service, client.PATH_CONF % 'props', state={'title': 'props'})
	return service.confs['props']


def get_tenx_config(service=None, server_uri=None, token=None):
	"""
	Builds the config needed by 10x to work, from the tenx_config.conf and props.conf files.

	In case or errors (or missing data), values are filled with defaults, meaning we always get
	a valid config object as a result of this method.
	"""

	try:
		if service is None:
			service = get_app_service(server_uri, token)

		config_stanza = {}

		try:
			config_stanza = service.confs['tenx_config']['config'].content
		except Exception as e:
			logger.warning("Failed loading config stanza from tenx_config - {}".format(e), exc_info=1)

		result = {}

		for key, default in tenx_consts.DEFAULT_CONFIG.items():
			value = config_stanza.get(key, default)

			# A copy, not the default object itself. Two of these defaults are lists and both
			# are filled in by appending below. Handing out the module-level list meant every
			# call appended to the same one for the life of the process, and a persistent REST
			# handler is one process: the sourcetype list grew by an entry per call without
			# bound, and went on naming sourcetypes whose props stanza had since been deleted.
			result[key] = list(value) if isinstance(value, list) else value

		props_conf = props_conf_of(service)
		sources, source_types = [], []

		for stanza in props_conf:
			for key, value in stanza.content.items():
				if key == result[tenx_consts.TENX_EXTRACTION_NAME] and value == result[tenx_consts.TENX_EXTRACTION]:
					# The stanza name is the name of the source/sourcetype
					#
					if stanza.name.startswith(SPLUNK_SOURCE_PREFIX):
						sources.append(stanza.name[len(SPLUNK_SOURCE_PREFIX):])
					else:
						# Any other stanza name is taken as a sourcetype.
						#
						source_types.append(stanza.name)

		# One entry per name, in the order first seen. props_conf returns a stanza once per
		# configuration layer that defines it, and that is still one sourcetype.
		coverage = get_replay_coverage(service)
		renamed = sorted(st for st, keys in (coverage or {}).items() if keys.get('renamed') == '1')
		result['tenx_sources'] = _unique(sources)
		result['tenx_source_types'] = _unique(source_types + renamed)
		result[RENAMED_SOURCE_TYPES] = renamed
		result[REPLAY_COVERAGE] = coverage
		result[CONFIG_LOADED] = True

		return result

	except Exception as e:
		logger.warning("Unexpected error getting tenx config - {}".format(e), exc_info=1)
		# A copy here too: returning the module-level dict lets a caller's edit become
		# everyone's default for the life of the process. The defaults name the wrong
		# dictionary index for any real deployment, so a search built on them finds no
		# templates and returns the wrong events; callers that run searches check the flag
		# and refuse instead.
		result = {k: list(v) if isinstance(v, list) else v
		          for k, v in tenx_consts.DEFAULT_CONFIG.items()}
		result[CONFIG_LOADED] = False
		return result


def splunk_home():
	"""
	Returns the value of SPLUNK_HOME environment variable.
	"""
	return os.environ['SPLUNK_HOME']


def setup_logger(logger_name, level):
	"""
	Setups the logger associated with the current process to emit itself into splunk's var/log/splunk folder.
	"""
	main_logger = logging.getLogger()  # no name to affect main logger
	main_logger.propagate = False  # Prevent the log messages from being duplicated in the python.log file
	main_logger.setLevel(level)
	
	file_handler = logging.handlers.RotatingFileHandler(
		splunk_home() + '/var/log/splunk/' + logger_name + '.log', maxBytes=25000000, backupCount=5)

	formatter = logging.Formatter('%(asctime)s %(levelname)s %(message)s')
	file_handler.setFormatter(formatter)
	main_logger.addHandler(file_handler)


def add_url_params(url, params):
	"""
	Adds the provided params to the given url as url params.
	Note: Do NOT unquote the URL path as it may contain encoded characters
	(e.g., template hashes with spaces, special chars) that must stay encoded.
	"""
	if not params:
		return url

	# Parse without unquoting to preserve encoded characters in the path
	parsed_url = urllib.parse.urlparse(url)
	# Only unquote the query string, not the path
	get_args = urllib.parse.unquote(parsed_url.query) if parsed_url.query else ""

	parsed_get_args = dict(urllib.parse.parse_qsl(get_args))
	parsed_get_args.update(params)

	parsed_get_args.update(
		{k: json.dumps(v) for k, v in parsed_get_args.items() if isinstance(v, (bool, dict))}
	)

	encoded_get_args = urllib.parse.urlencode(parsed_get_args, doseq=True)

	new_url = urllib.parse.ParseResult(
		parsed_url.scheme, parsed_url.netloc, parsed_url.path,
		parsed_url.params, encoded_get_args, parsed_url.fragment
	).geturl()

	return new_url


class ServerConnection:
	"""
	Utility class for making authenticated rest calls into Splunk. Without ctx, an https call
	takes server.conf's certificate settings (tenx_tls).
	"""
	def __init__(self, server_uri, user, auth, ctx=None):
		self.server_uri = server_uri
		self.user = user
		self.auth = auth
		self.ctx = ctx

		self.headers = {'Content-Type': 'application/json'}

		if 'session_key' in self.auth:
			self.headers['Authorization'] = 'Splunk %s' % auth['session_key']
		elif 'bearer_token' in self.auth:
			self.headers['Authorization'] = 'Bearer %s' % auth['bearer_token']

	def context(self):
		return self.ctx if self.ctx is not None else tenx_tls.context_for(self.server_uri)

	def get(self, url, params=None, output_mode="json"):
		"""
		Runs a get operation on the given url.
		"""
		if params is None:
			params = {}

		if output_mode:
			params["output_mode"] = output_mode

		full_url = self.server_uri + add_url_params(url, params)

		req = urllib.request.Request(full_url, method='GET', headers=self.headers)
		res = urllib.request.urlopen(req, context=self.context())

		return json.loads(res.read())

	def post(self, url, data, params=None, output_mode="json", read_result=True):
		"""
		Runs a post operation on the given url.

		read_result can be set to False if we want to handle reading the results ourselves from the outside.
		"""
		if params is None:
			params = {}

		if output_mode:
			params["output_mode"] = output_mode

		full_url = self.server_uri + add_url_params(url, params)
		
		if isinstance(data, str):
			encoded_data = data.encode()
		else:
			encoded_data = urllib.parse.urlencode(data).encode()

		req = urllib.request.Request(full_url, method='POST', headers=self.headers)
		res = urllib.request.urlopen(req, data=encoded_data, context=self.context())

		if read_result:
			return json.loads(res.read())

		return res

	def delete(self, url, params=None):
		"""Runs a delete operation on the given url; raises urllib.error.HTTPError on an error status."""
		full_url = self.server_uri + add_url_params(url, dict(params or {}, output_mode="json"))
		req = urllib.request.Request(full_url, method='DELETE', headers=self.headers)
		urllib.request.urlopen(req, context=self.context()).read()


def get_internal(obj, *args):
	"""
	Method for returning a deep member of a json based object recursively.
	"""
	if not obj or len(args) <= 0:
		return obj

	arg = args[0]

	if isinstance(arg, int):
		if not isinstance(obj, list):
			return None

		if arg < 0 or arg >= len(obj):
			return None

		return get_internal(obj[arg], *args[1:])

	if isinstance(arg, str):
		if not isinstance(obj, dict):
			return None

		return get_internal(obj.get(arg), *args[1:])

	return None


def current_time_ms():
	"""
	Returns the current system time in ms.
	"""
	return time.time_ns() // 1_000_000


def sleep_ms(ms):
	"""
	Sleeps for the given number of ms.
	"""
	time.sleep(ms / 1000.0)


def splunk_message_macro(message):
	"""
	Returns an SPL macro call for the tenx-message macro.
	"""
	return '`tenx-message(' + message + ')`'


def splunk_inflate_macro(debug=False):
	"""
	Returns an SPL macro call for the tenx-inflate macro.
	"""
	if debug:
		return '`tenx-inflate-debug`'

	return '`tenx-inflate`'


def strip_string(val):
	"""
	Util method to strip a value from quotation marks, so we have a uniform result
	"""
	if val.startswith('"') and val.endswith('"'):
		return val[1:-1]

	return val


def escape_spl_string_literal(value):
	"""
	Escapes a string for embedding inside a double-quoted SPL string literal (e.g. a quoted
	hash value in `IN ("a","b")`).

	SPL uses backslash escaping inside double quotes, so a literal backslash becomes '\\\\'
	and a literal double quote becomes '\\"'. Backslashes are escaped first so we don't
	double-escape the backslash we introduce for the quotes. Raw newline/carriage-return/tab
	bytes are also escaped to their backslash form, since left raw they could terminate a
	conf-file value or search string line early.
	"""
	escaped = value.replace('\\', '\\\\').replace('"', '\\"')
	return escaped.replace('\n', '\\n').replace('\r', '\\r').replace('\t', '\\t')
