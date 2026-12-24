"""Setup and checks for the quickstart run: python3 splunk.py setup | wait | checks."""
import base64
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

MGMT = 'https://127.0.0.1:8089'
HEC = 'https://127.0.0.1:8088/services/collector/event'
APP = 'tenx-for-splunk'
PW = os.environ['SPLUNK_PASSWORD']
TOKEN = os.environ['HEC_TOKEN']
LOG = os.environ['EVENTS_FILE']
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
AUTH = 'Basic ' + base64.b64encode(('admin:' + PW).encode()).decode()
STRIP = 'replace(_raw, "[\\r\\n]+$", "")'


def call(path, data=None, timeout=900):
	body = urllib.parse.urlencode(data, doseq=True).encode() if data is not None else None
	req = urllib.request.Request(MGMT + path, data=body, headers={'Authorization': AUTH})
	try:
		with urllib.request.urlopen(req, context=CTX, timeout=timeout) as r:
			return r.status, r.read().decode('utf-8', 'replace')
	except urllib.error.HTTPError as e:
		return e.code, e.read().decode('utf-8', 'replace')


def search(q):
	"""Rows of a search over all time, run in the app's context. Raises on an error message."""
	q = q if q.lstrip().startswith('|') else 'search ' + q
	st, body = call('/servicesNS/admin/%s/search/jobs/export' % APP,
		{'search': q, 'output_mode': 'json', 'earliest_time': '0', 'latest_time': '+10y', 'adhoc_search_level': 'smart'})
	rows = []
	for line in body.splitlines():
		if not line.strip():
			continue
		d = json.loads(line)
		for m in d.get('messages', []):
			if m.get('type') in ('ERROR', 'FATAL'):
				raise RuntimeError('%s: %s' % (q, m.get('text')))
		if 'result' in d:
			rows.append(d['result'])
	if st != 200:
		raise RuntimeError('%s: HTTP %s %s' % (q, st, body[:400]))
	return rows


def scalar(q, field='count'):
	rows = search(q)
	return int(rows[0][field]) if rows else 0


def lines():
	return [l.rstrip('\n') for l in open(LOG) if l.strip()]


def setup():
	for i in ('tenx_dml', 'qs_compact', 'qs_raw'):
		print('index', i, call('/servicesNS/nobody/search/data/indexes', {'name': i})[0])
	print('hec on', call('/servicesNS/nobody/splunk_httpinput/data/inputs/http/http', {'disabled': '0'})[0])
	print('hec token', call('/servicesNS/nobody/splunk_httpinput/data/inputs/http',
		{'name': 'quickstart', 'token': TOKEN, 'index': 'tenx_dml', 'indexes': 'tenx_dml,qs_compact,qs_raw'})[0])
	d = 'index=qs_compact (sourcetype::tenx_encoded OR tenx_sourcetype::*)'
	print('macro tenx-events', call('/servicesNS/nobody/%s/admin/macros/tenx-events' % APP, {'definition': d})[0])
	for _ in range(60):
		st, body = call('/services/kvstore/status?output_mode=json')
		if st == 200 and json.loads(body)['entry'][0]['content']['current'].get('status') == 'ready':
			print('kv store ready')
			break
		time.sleep(5)
	# The same events indexed raw, for comparison.
	ev = lines()
	for k in range(0, len(ev), 500):
		payload = ''.join(json.dumps({'event': e, 'index': 'qs_raw', 'sourcetype': 'XmlWinEventLog',
			'source': 'XmlWinEventLog:Security'}) for e in ev[k:k + 500]).encode()
		req = urllib.request.Request(HEC, data=payload, headers={'Authorization': 'Splunk ' + TOKEN})
		with urllib.request.urlopen(req, context=CTX, timeout=120) as r:
			r.read()
	print('raw events sent', len(ev))


def wait():
	want = len(lines())
	last, same = -1, 0
	for _ in range(80):
		n = scalar('| tstats count where index=qs_compact')
		print('compact events indexed', n, 'of', want, flush=True)
		if n >= want:
			return
		same = same + 1 if n == last else 0
		last = n
		if n > 0 and same >= 10:
			return
		time.sleep(15)


def checks():
	ev = lines()
	want = len(ev)
	n4624 = sum(1 for e in ev if '<EventID>4624</EventID>' in e)
	out = []

	def row(name, got, expect, hard=True):
		ok = got == expect
		out.append((name, got, expect, ok, hard))
		print('%s | got %s | expected %s | %s' % (name, got, expect, 'ok' if ok else ('FAIL' if hard else 'differs')), flush=True)

	ver = search('| rest /services/apps/local/%s splunk_server=local | fields version' % APP)
	print('app version', ver[0]['version'] if ver else '?')
	row('raw events indexed', scalar('| tstats count where index=qs_raw'), want)
	row('compact events indexed', scalar('| tstats count where index=qs_compact'), want)
	compact = scalar('index=qs_compact | eval c=if(match(_raw, "^~"), 1, 0) | stats sum(c) as count')
	row('events in compact form (above zero)', compact > 0, True)
	row('template records in tenx_dml (above zero)', scalar('index=tenx_dml sourcetype=tenx_dml_raw_json | stats count') > 0, True)
	print('sendalert rows', search('| makeresults | sendalert tenx_dml_to_kv param.from=0'))
	t0 = time.time()
	stored = 0
	while time.time() - t0 < 420:
		stored = scalar('| inputlookup tenx-dml-lookup | stats count')
		if stored > 0:
			break
		time.sleep(15)
	print('templates stored %d, %d s after the load search' % (stored, time.time() - t0), flush=True)
	row('templates stored (above zero)', stored > 0, True)
	raw = {r['m'] for r in search('index=qs_raw | eval m=md5(%s) | fields m | fields - _*' % STRIP)}
	exp = [r['m'] for r in search('index=qs_compact `tx` | eval m=md5(%s) | fields m | fields - _*' % STRIP)]
	row('events returned through tx', len(exp), want)
	row('tx text equal to raw text', sum(1 for m in exp if m in raw), want)
	row('TERM(EventCode=4624) on compact events', scalar('index=qs_compact TERM(EventCode=4624) | stats count'), n4624, hard=False)
	row('tstats by PREFIX(eventcode=), code 4624', scalar(
		'| tstats count where index=qs_compact by PREFIX(eventcode=) | rename "eventcode=" as c | search c=4624'), n4624, hard=False)
	row('index=qs_compact EventCode=4624', scalar('index=qs_compact EventCode=4624 | stats count'), n4624, hard=False)
	lic = {r['idx']: int(r['b']) for r in search('index=_internal source=*license_usage.log* type=Usage '
		'(idx=qs_raw OR idx=qs_compact OR idx=tenx_dml) | stats sum(b) as b by idx')}
	if lic.get('qs_raw'):
		c = lic.get('qs_compact', 0) + lic.get('tenx_dml', 0)
		print('licence bytes: compact with templates %d, raw %d, %.1f%% of raw' % (c, lic['qs_raw'], 100.0 * c / lic['qs_raw']))
	summ = os.environ.get('GITHUB_STEP_SUMMARY')
	if summ:
		with open(summ, 'a') as f:
			f.write('| Check | Got | Expected | Result |\n|---|---|---|---|\n')
			for name, got, expect, ok, hard in out:
				f.write('| %s | %s | %s | %s |\n' % (name, got, expect, 'ok' if ok else ('FAIL' if hard else 'differs')))
	sys.exit(1 if any(hard and not ok for _, _, _, ok, hard in out) else 0)


if __name__ == '__main__':
	{'setup': setup, 'wait': wait, 'checks': checks}[sys.argv[1]]()
