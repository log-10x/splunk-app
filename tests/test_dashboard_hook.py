"""
The dashboard hook (appserver/static/javascript/search/tenx_search_hook.js), run under node with stand-ins for
jQuery and splunkjs: it registers one jQuery prefilter and sets no global ajax settings, sends a search job POST
to /tenx-search, leaves a search that calls `tx` and every other request as they are, and starts the page's
search managers again.
"""
import json
import os
import shutil
import subprocess

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
HOOK = os.path.join(ROOT, 'tenx-for-splunk', 'appserver', 'static', 'javascript', 'search', 'tenx_search_hook.js')

HARNESS = r'''
const fs = require('fs');
const prefilters = [], restarted = [];
let setup = 0;
global.$ = {
	ajaxPrefilter: f => prefilters.push(f),
	ajaxSetup: () => { setup++; },
};
const managers = [{moduleId: 'splunkjs/mvc/searchmanager', startSearch: o => restarted.push(o)},
				  {moduleId: 'splunkjs/mvc/tableview', startSearch: () => restarted.push('wrong')}];
let hook;
global.define = f => { const exports = {}; hook = f(name => ({Components: {getInstances: () => managers}}), exports, {}); };
eval(fs.readFileSync(process.argv[2], 'utf8'));
hook.execute(true);
hook.execute(false);
const base = '/en-US/splunkd/__raw/servicesNS/admin/search';
const run = (type, url, data) => { const o = {type, url, data}; prefilters.forEach(f => f(o)); return o.url; };
const enc = s => 'search=' + encodeURIComponent(s) + '&earliest_time=-1h';
console.log(JSON.stringify({
	prefilters: prefilters.length, setup, restarted,
	words: run('POST', base + '/search/v2/jobs', enc('search index=app error')),
	older: run('post', base + '/search/jobs', enc('search index=app error')),
	object: run('POST', base + '/search/jobs', {search: 'search index=app error'}),
	tx: run('POST', base + '/search/v2/jobs', enc('search index=app `tx` error')),
	txObject: run('POST', base + '/search/jobs', {search: 'search index=app `tx` error'}),
	quoted: run('POST', base + '/search/v2/jobs', enc('search index=app "`tx`" error')),
	escaped: run('POST', base + '/search/v2/jobs', enc('search index=app "a \\" `tx`" error')),
	unread: run('POST', base + '/search/v2/jobs', undefined),
	get: run('GET', base + '/search/v2/jobs', ''),
	control: run('POST', base + '/search/v2/jobs/123/control', 'action=cancel'),
	query: run('POST', base + '/search/v2/jobs?output_mode=json', enc('search error')),
	other: run('POST', base + '/saved/searches', enc('search error')),
}));
'''


@pytest.fixture(scope='module')
def out(tmp_path_factory):
	node = shutil.which('node')
	if node is None:
		pytest.skip('node not found')
	harness = tmp_path_factory.mktemp('hook') / 'harness.js'
	harness.write_text(HARNESS)
	proc = subprocess.run([node, str(harness), HOOK], capture_output=True, text=True, timeout=60)
	assert proc.returncode == 0, proc.stderr
	return json.loads(proc.stdout)


BASE = '/en-US/splunkd/__raw/servicesNS/admin/search'


def test_one_prefilter_and_no_global_settings(out):
	assert out['prefilters'] == 1 and out['setup'] == 0


def test_search_job_posts_go_to_the_endpoint(out):
	for key in ('words', 'older', 'object', 'unread'):
		assert out[key] == BASE + '/tenx-search', key


def test_a_search_that_calls_tx_goes_to_splunk_unchanged(out):
	assert out['tx'] == BASE + '/search/v2/jobs'
	assert out['txObject'] == BASE + '/search/jobs'


def test_tx_inside_quotes_is_a_phrase(out):
	assert out['quoted'] == BASE + '/tenx-search'
	assert out['escaped'] == BASE + '/tenx-search'


def test_other_requests_are_left_alone(out):
	assert out['get'] == BASE + '/search/v2/jobs'
	assert out['control'] == BASE + '/search/v2/jobs/123/control'
	assert out['query'] == BASE + '/search/v2/jobs?output_mode=json'
	assert out['other'] == BASE + '/saved/searches'


def test_search_managers_start_again_once(out):
	assert out['restarted'] == [{'refresh': True}]
