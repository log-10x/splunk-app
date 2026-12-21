"""
Static checks on the app package: the things a Splunkbase reviewer or a first-time user
meets before any search runs, and that no other test reads.

Each guards a defect that shipped:

- The dashboards once named `index=tenx_encoded`, an index the setup guide never creates,
  so every panel read zero on a deployment that followed the guide. They read the
  `tenx-events` macro.
- Overview and Health measure the compact form (compact bytes, template hashes). Routed
  through the search rewrite they would be expanded first, so dashboard.js must leave them
  out.
- Splunkbase requires the listing name to match `[ui] label`, to lead with the brand, and
  not to read "for Splunk".
- Splunk 10's side navigation draws each view as the first character of its title; three
  titles starting "10x" drew three identical "1" icons.
"""
import configparser
import os
import re
import xml.etree.ElementTree as ET

import pytest

APP = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'tenx-for-splunk'))
VIEWS = os.path.join(APP, 'default', 'data', 'ui', 'views')


def conf(name):
	parser = configparser.RawConfigParser(strict=False, interpolation=None)
	parser.optionxform = str
	parser.read(os.path.join(APP, 'default', name))
	return parser


def view_files():
	return sorted(f for f in os.listdir(VIEWS) if f.endswith('.xml'))


def queries(view_file):
	root = ET.parse(os.path.join(VIEWS, view_file)).getroot()
	return [q.text or '' for q in root.iter('query')]


def event_queries(view_file):
	# post-process searches (base=) read their base search's results, not the index
	root = ET.parse(os.path.join(VIEWS, view_file)).getroot()
	return [(s.findtext('query') or '') for s in root.iter('search') if 'base' not in s.attrib]


class TestDashboardsFindCompactEvents:
	def test_no_view_hard_codes_an_index_for_compact_events(self):
		offenders = [(f, q.strip()[:80]) for f in view_files() for q in queries(f)
					 if re.search(r'\bindex\s*=\s*tenx_encoded\b', q)]
		assert offenders == []

	def test_the_macro_the_dashboards_read_is_defined(self):
		macros = conf('macros.conf')
		assert macros.has_section('tenx-events')
		assert 'sourcetype::tenx_encoded' in macros.get('tenx-events', 'definition')

	def test_tx_reruns_splunks_field_extraction_through_the_replay(self):
		# A compact event is marked extracted (_kv) before expansion; without dropping the
		# mark, extract does nothing and every field=value term on key=value text returns 0.
		macros = conf('macros.conf')
		tx = macros.get('tx', 'definition')
		assert '| `tenx-inflate` | `tenx-label-read` | `tenx-label-clear` | fields - _kv | `tenx-whole-hide` | `tenx-replay-plan` |' in tx
		# spath on non-JSON text invents fields, and on JSON doubles what extract finds.
		assert 'spath' not in tx
		# The shipped replay is the plain extraction; tenxreplay writes the rest.
		assert macros.get('tenx-replay', 'definition').count('| extract |') == 1
		import tenx_replay_builder
		assert ' | '.join(tenx_replay_builder.UNCHANGED) == macros.get('tenx-replay', 'definition')

	def test_tx_keeps_the_compact_text_until_the_replay_has_read_it(self):
		tx = conf('macros.conf').get('tx', 'definition')
		assert tx.index('eval tenx_compact_raw=_raw') < tx.index('`tenx-inflate`') < tx.index('`tenx-replay')
		assert tx.index('tenx_compact_raw, tenx_rst') > tx.index('`tenx-replay`')

	def test_the_prefilter_never_returns_a_bare_star(self):
		# A bare * becomes the highlight keyword *** and lights every event in Splunk Web.
		src = open(os.path.join(APP, 'bin', 'tenx_prefilter.py'), encoding='utf-8').read()
		assert 'EVERY_EVENT = "(*)"' in src
		assert '{"search": "*"}' not in src and 'or "*"' not in src

	def test_tx_and_what_it_calls_are_shared_with_every_app(self):
		macros = conf('macros.conf')
		assert macros.has_section('tx') and not macros.has_section('tenx-templates')
		meta = open(os.path.join(APP, 'metadata', 'default.meta'), encoding='utf-8').read()
		for name in ('tx', 'tenx-events', 'tenx-inflate', 'tenx-replay', 'tenx-replay-tags', 'tenx-wild'):
			assert re.search(r'\[macros/%s\]\naccess = [^\n]*\nexport = system' % re.escape(name), meta), name
		# and every macro they call, however deep (a search in another app found no `tenx-wild` before it was shared)
		seen, todo = set(), ['tx']
		while todo:
			name = todo.pop()
			if name in seen or not macros.has_section(name):
				continue
			seen.add(name)
			for called in re.findall(r'`([A-Za-z0-9_-]+)(?:\(([^`]*)\))?`', macros.get(name, 'definition')):
				todo.append(called[0] + ('(%d)' % len(called[1].split(',')) if called[1] else ''))
		assert {'tx', 'tenx-wild', 'tenx-replay', 'tenx-replay-plan', 'tenx-events', 'tenx-inflate'} <= seen
		for name in seen:
			quoted = name.replace('(', '%28').replace(')', '%29')
			assert re.search(r'\[macros/%s\]\naccess = [^\n]*\nexport = system' % re.escape(quoted), meta), name

	def test_the_command_tx_calls_is_declared_and_kept_out_of_the_assistant(self):
		commands = conf('commands.conf')
		assert commands.get('tenxprefilter', 'filename') == 'tenx_prefilter.py'
		bnf = conf('searchbnf.conf')
		assert bnf.get('tenxprefilter-command', 'usage') == 'private'
		assert bnf.get('tx-command', 'usage') == 'private' and bnf.get('tenxsearch-command', 'usage') == 'private'

	def test_every_compact_panel_reads_the_macro(self):
		# Health checks 8 and 9 count compact events by original sourcetype in every index.
		for f in ('tenx_overview.xml', 'tenx_health.xml'):
			compact = [q for q in event_queries(f) if 'inputlookup' not in q and 'index=_internal' not in q
					   and not q.startswith('| tstats count as seen where index=* tenx_sourcetype::* by tenx_sourcetype |')
					   and 'sourcetype=tenx_dml' not in q and not q.lstrip().startswith('| rest ')
					   and q.strip() not in ('`tenx-compact-index-searches`', '| `tenx-compact-index-lines` | stats sum(compact_index_lines) as n | fillnull value=0 n')]
			assert compact, f
			assert all('`tenx-events`' in q for q in compact), f


class TestHookLeavesCompactFormViewsAlone:
	def test_dashboard_js_excludes_both_compact_form_views(self):
		js = open(os.path.join(APP, 'appserver', 'static', 'dashboard.js'), encoding='utf-8').read()
		listed = re.search(r'compactFormViews\s*=\s*\[([^\]]*)\]', js)
		assert listed, "dashboard.js no longer names the views it must leave alone"
		names = re.findall(r'"([^"]+)"', listed.group(1))
		assert set(names) >= {'tenx_overview', 'tenx_health'}

	def test_the_excluded_views_exist(self):
		for name in ('tenx_overview', 'tenx_health'):
			assert os.path.exists(os.path.join(VIEWS, name + '.xml'))


class TestSplunkbaseListingRules:
	def test_label_follows_the_naming_rules(self):
		label = conf('app.conf').get('ui', 'label')
		assert 5 <= len(label) <= 80
		assert label.startswith('Log10x')
		assert not re.search(r'\bfor splunk\b', label, re.I)
		assert not label.lower().startswith('splunk')

	def test_launcher_and_id_versions_agree(self):
		app = conf('app.conf')
		assert app.get('launcher', 'version') == app.get('id', 'version')
		assert re.fullmatch(r'\d+\.\d+\.\d+', app.get('launcher', 'version'))

	def test_listing_names_the_package_version(self):
		listing = open(os.path.join(os.path.dirname(APP), 'splunkbase', 'LISTING.md'), encoding='utf-8').read()
		version = conf('app.conf').get('id', 'version')
		assert re.search(r'^\| Version \| %s, read from the package \|$' % re.escape(version), listing, re.M)
		assert re.findall(r'tenx-for-splunk-([\d.]+)\.tar\.gz', listing) == [version]

	def test_package_id_matches_the_folder(self):
		assert conf('app.conf').get('package', 'id') == os.path.basename(APP)

	def test_the_manifest_names_the_app_and_its_two_workloads(self):
		# slim partition (Splunk's packaging toolkit) reads targetWorkloads to give search heads and indexers
		# their own package; the indexer package keeps the parsing settings only and serves heavy forwarders
		# too. Universal Forwarders take nothing of the app.
		import json
		m = json.load(open(os.path.join(APP, 'app.manifest'), encoding='utf-8'))
		assert m['schemaVersion'] == '2.0.0'
		assert m['info']['id']['name'] == os.path.basename(APP)
		assert m['info']['id']['version'] == conf('app.conf').get('id', 'version')
		assert m['targetWorkloads'] == ['_search_heads', '_indexers']
		assert '_distributed' in m['supportedDeployments'] and '_search_head_clustering' in m['supportedDeployments']

	def test_no_index_time_rule_reads_a_lookup(self):
		# slim partition gives a lookup's filename to the search heads and leaves lookups/ out of the _indexers
		# package, and an index-time lookup with no file drops the event.
		props, transforms = conf('props.conf'), conf('transforms.conf')
		rules = {n.strip() for s in props.sections() for k in props.options(s)
				 if k.startswith(('TRANSFORMS-', 'RULESET-')) for n in props.get(s, k).split(',')}
		assert 'tenxi-contract' in rules and 'tenx-record-unwrap' in rules
		readers = sorted(n for n in rules if re.search(r'\blookup\(', transforms.get(n, 'INGEST_EVAL', fallback='')))
		assert readers == []

	def test_scripts_find_their_libraries_next_to_themselves(self):
		# An app pushed in an indexer cluster's bundle lives in etc/peer-apps, not etc/apps.
		for name in sorted(os.listdir(os.path.join(APP, 'bin'))):
			if not name.endswith('.py'):
				continue
			text = open(os.path.join(APP, 'bin', name), encoding='utf-8').read()
			assert 'get_base_path' not in text, name
			if 'apphome =' in text:
				assert 'apphome = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))' in text, name


class TestSideNavigationIsLegible:
	def test_views_in_the_nav_start_with_distinct_characters(self):
		nav = ET.parse(os.path.join(APP, 'default', 'data', 'ui', 'nav', 'default.xml')).getroot()
		own = [v.get('name') for v in nav.iter('view') if os.path.exists(os.path.join(VIEWS, v.get('name') + '.xml'))]
		firsts = [ET.parse(os.path.join(VIEWS, name + '.xml')).getroot().findtext('label').strip()[0].upper()
				  for name in own]
		assert len(own) >= 3
		assert len(set(firsts)) == len(firsts), dict(zip(own, firsts))


class TestPackageHygiene:
	def test_license_and_notices_ship_in_the_package(self):
		for name in ('LICENSE', 'THIRD_PARTY_NOTICES'):
			assert os.path.getsize(os.path.join(APP, name)) > 0, name

	def test_only_admins_write_the_template_store(self):
		meta = open(os.path.join(APP, 'metadata', 'default.meta')).read()
		for stanza in ('', 'collections/tenx_dml', 'transforms/tenx-dml-lookup', 'props'):
			block = meta.split('[' + stanza + ']\n', 1)[1].split('\n[', 1)[0]
			assert re.search(r'^access = read : \[ \* \], write : \[ admin, sc_admin \]$', block, re.M), stanza

	def test_every_write_list_names_the_admin_roles_alone(self):
		# The template collection, its cache, the lookup and the shared macros change how events read for every
		# user; Consume KV and the scheduled rebuilds write them as the app's scheduled searches.
		meta = open(os.path.join(APP, 'metadata', 'default.meta')).read()
		writes = re.findall(r'write : \[([^\]]*)\]', meta)
		assert writes
		for listed in writes:
			assert [r.strip() for r in listed.split(',')] == ['admin', 'sc_admin'], listed

	def test_admin_and_sc_admin_alone_read_the_saved_searches(self):
		# A REST dispatch runs a saved search of the app as splunk-system-user, whoever sends it.
		meta = open(os.path.join(APP, 'metadata', 'default.meta')).read()
		block = meta.split('[savedsearches]\n', 1)[1].split('\n[', 1)[0]
		assert re.search(r'^access = read : \[ admin, sc_admin \], write : \[ admin, sc_admin \]$', block, re.M)
		assert not re.search(r'^\[savedsearches/', meta, re.M)
		assert conf('savedsearches.conf').sections()

	def test_the_collections_without_a_stanza_take_the_app_default(self):
		meta = open(os.path.join(APP, 'metadata', 'default.meta')).read()
		for name in conf('collections.conf').sections():
			if '[collections/%s]' % name not in meta:
				assert '[]\naccess = read : [ * ], write : [ admin, sc_admin ]' in meta, name

	def test_no_handler_logs_the_raw_request(self):
		# The request payload carries the caller's session token.
		for name in os.listdir(os.path.join(APP, 'bin')):
			if name.endswith('.py'):
				source = open(os.path.join(APP, 'bin', name)).read()
				assert not re.search(r'logger\.\w+\(\s*in_string(_json)?\s*\)', source), name


class TestRestSurface:
	def test_every_handler_requires_authentication_and_gets_no_cookies(self):
		restmap = conf('restmap.conf')
		scripts = [s for s in restmap.sections() if s.startswith('script:')]
		assert scripts
		for stanza in scripts:
			assert restmap.get(stanza, 'requireAuthentication') == 'true', stanza
			assert not restmap.has_option(stanza, 'passHttpCookies'), stanza
			assert not restmap.has_option(stanza, 'passHttpHeaders'), stanza
			assert os.path.exists(os.path.join(APP, 'bin', restmap.get(stanza, 'script'))), stanza

	def test_the_only_endpoints_are_search_and_alert(self):
		restmap = conf('restmap.conf')
		assert sorted(s for s in restmap.sections() if s.startswith('script:')) == \
			['script:tenx-alert', 'script:tenx-search']
		web = conf('web.conf')
		assert sorted(web.sections()) == ['expose:tenx-alert', 'expose:tenx-search']

	def test_keys_written_into_saved_searches_are_declared(self):
		import tenx_alert_persist
		spec = open(os.path.join(APP, 'README', 'savedsearches.conf.spec')).read()
		for key in (tenx_alert_persist.ORIGINAL_SEARCH_KEY, tenx_alert_persist.COMPILED_SEARCH_KEY,
				tenx_alert_persist.AUTO_COMPILE_KEY, tenx_alert_persist.CONFIRMED_REVIEW_KEY, tenx_alert_persist.SHIPPED_KEY):
			assert re.search(r'^' + key + r' = ', spec, re.M), key

	def test_template_records_are_not_cut_below_the_stored_limit(self):
		props = conf('props.conf')
		for stanza in ('tenx_dml_raw_json',):
			assert int(props.get(stanza, 'TRUNCATE')) >= 4 * 65536, stanza

	def test_compact_events_are_not_cut_at_the_splunk_default(self):
		props = conf('props.conf')
		assert int(props.get('tenx_encoded', 'TRUNCATE')) >= 4 * 65536

	def test_compact_events_get_no_punct_entry(self):
		assert conf('props.conf').get('tenx_encoded', 'ANNOTATE_PUNCT') == 'false'


class TestScheduledRecompile:
	def test_compiled_alerts_are_recompiled_on_a_schedule(self):
		saved = conf('savedsearches.conf')
		assert saved.get('Recompile Compiled Alerts', 'search').strip() == '| tenxrecompile skip_unchanged=true'
		assert saved.get('Recompile Compiled Alerts', 'enableSched') == '1'
		assert conf('commands.conf').get('tenxrecompile', 'filename') == 'tenxrecompile.py'
		assert os.path.exists(os.path.join(APP, 'bin', 'tenxrecompile.py'))

	def test_the_field_replay_is_rebuilt_on_a_schedule(self):
		saved = conf('savedsearches.conf')
		# by index time, over every event date: events dated a year ago or ahead are found when indexed; the hourly
		# run rebuilds only when something it reads changed
		assert saved.get('Rebuild Field Replay', 'search').strip() == '| tenxreplay by_index_time=true skip_unchanged=true'
		assert saved.get('Rebuild Field Replay When New', 'search').strip() == '| tenxreplay only_new=true by_index_time=true'
		assert saved.get('Rebuild Field Replay', 'enableSched') == '1'
		assert conf('commands.conf').get('tenxreplay', 'filename') == 'tenxreplay.py'
		assert os.path.exists(os.path.join(APP, 'bin', 'tenxreplay.py'))

	def test_the_conf_the_replay_writes_is_declared(self):
		spec = open(os.path.join(APP, 'README', 'tenx_replay.conf.spec')).read()
		for key in ('computed_fields', 'aliased_fields'):
			assert re.search(r'^' + key + r' = ', spec, re.M), key
