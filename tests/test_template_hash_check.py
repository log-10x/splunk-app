"""
Consume KV stores a template record only when its text gives its template hash. A record whose text
does not is refused: nothing is written to the template store, and the record is listed in the
tenx_dml_refused collection with its index time, host and source, which Health shows. A template sent
again with the text already stored is not hashed again.
"""
import configparser
import json
import os
import time

import tenx_consts
import tenx_dml_to_kv
import tenx_template_hash
from test_tenx_dml_to_kv import FakeSplunk, StoreKV, consume, fill, fill_rows
from test_template_hash import VECTORS

APP = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'tenx-for-splunk'))

HASH, TEXT = next(v for v in VECTORS if v[1].startswith('info: cart.cartstore') and 'GetCartAsync' in v[1])
FORGED = TEXT.replace('GetCartAsync', 'GetCartAsync rewritten')


class HostSplunk(FakeSplunk):
	"""search/jobs/export rows that also carry the host and source of each template record."""

	def post(self, url, data, params=None, output_mode='json', read_result=True):
		lines = FakeSplunk.post(self, url, data, params, output_mode, read_result)
		out = []
		for line in lines:
			message = json.loads(line)
			if 'templateHash' in message.get('result', {}):
				message['result'].update(host='rx-01', source='http:tenx_templates')
			out.append((json.dumps(message) + '\n').encode())
		return out


def test_a_record_whose_text_gives_its_hash_is_stored(monkeypatch, tmp_path):
	kv, refused = StoreKV(), StoreKV()
	fill(monkeypatch, tmp_path, VECTORS, kv=kv, verify=True, refused=refused)

	assert {r['pattern_hash'] for r in kv.records.values()} == {h for h, _ in VECTORS}
	assert refused.records == {}


def test_a_forged_text_under_a_real_hash_is_refused_and_listed(monkeypatch, tmp_path):
	base = int(time.time()) - 3600
	splunk, kv, state, refused = HostSplunk([(base, HASH, FORGED)]), StoreKV(), StoreKV(), StoreKV()

	consume(monkeypatch, tmp_path, splunk, kv, state, verify=True, refused=refused)

	assert kv.records == {}
	[entry] = refused.records.values()
	assert entry['reason'] == 'hash-mismatch'
	assert entry['template_key'] == HASH.strip()
	assert entry['pattern'] == FORGED
	assert (entry['indexed'], entry['host'], entry['source']) == (base, 'rx-01', 'http:tenx_templates')


def test_a_forged_record_sent_first_does_not_take_the_hash(monkeypatch, tmp_path):
	kv, refused = StoreKV(), StoreKV()
	fill(monkeypatch, tmp_path, [(HASH, FORGED), (HASH, TEXT)], kv=kv, verify=True, refused=refused)

	assert kv.records[HASH.strip()]['pattern'] == TEXT
	assert kv.records[HASH.strip()]['expand_unsafe'] == ''
	assert [r['reason'] for r in refused.records.values()] == ['hash-mismatch']


def test_a_record_piped_to_the_action_is_checked_from_its_raw_text(monkeypatch, tmp_path):
	kv, refused = StoreKV(), StoreKV()
	raw = json.dumps({'templateHash': HASH, 'template': FORGED})
	fill_rows(monkeypatch, tmp_path, [{'_raw': raw, 'templateHash': HASH, 'template': TEXT}], kv, True, refused)

	assert kv.records == {}
	assert [r['pattern'] for r in refused.records.values()] == [FORGED]


def test_a_template_sent_again_after_a_restart_is_not_hashed_or_written_again(monkeypatch, tmp_path):
	base = int(time.time()) - 3600
	splunk, kv, state = FakeSplunk([(base, HASH, TEXT)]), StoreKV(), StoreKV()
	consume(monkeypatch, tmp_path, splunk, kv, state, verify=True)
	writes = list(kv.writes)
	calls = []
	real = tenx_template_hash.matches
	monkeypatch.setattr(tenx_template_hash, 'matches', lambda h, t: calls.append(h) or real(h, t))
	# The Receiver restarts and sends the template again.
	splunk.records += [(int(time.time()) - 60, HASH, TEXT)]

	consume(monkeypatch, tmp_path, splunk, kv, state, verify=True)

	assert kv.writes == writes
	assert calls == []


def test_one_run_lists_at_most_a_thousand_refused_records(monkeypatch, tmp_path):
	kv, refused = StoreKV(), StoreKV()
	forged = [(HASH, FORGED + ' %d' % i) for i in range(tenx_dml_to_kv.REFUSED_PER_RUN + 50)]
	fill(monkeypatch, tmp_path, forged, kv=kv, verify=True, refused=refused)

	assert kv.records == {}
	assert len(refused.records) == tenx_dml_to_kv.REFUSED_PER_RUN


def test_reading_a_refused_record_again_keeps_one_entry(monkeypatch, tmp_path):
	kv, refused = StoreKV(), StoreKV()
	fill(monkeypatch, tmp_path, [(HASH, FORGED)], kv=kv, verify=True, refused=refused)
	fill(monkeypatch, tmp_path, [(HASH, FORGED)], kv=kv, verify=True, refused=refused)

	assert len(refused.records) == 1


def test_with_the_check_off_a_record_is_stored_as_it_arrives(monkeypatch, tmp_path):
	kv = StoreKV()
	fill(monkeypatch, tmp_path, [('-Made1up', 'a $ b')], kv=kv, verify=False)

	assert kv.records['-Made1up']['pattern'] == 'a $ b'


def test_the_check_is_on_as_shipped():
	conf = configparser.RawConfigParser(strict=False, interpolation=None)
	conf.read(os.path.join(APP, 'default', 'tenx_config.conf'))
	assert conf.get('config', 'verify_template_hash') == 'true'
	assert tenx_consts.DEFAULT_CONFIG['verify_template_hash'] == 'true'
	assert tenx_dml_to_kv.config_flag('true') and tenx_dml_to_kv.config_flag('1')
	assert not tenx_dml_to_kv.config_flag('false') and not tenx_dml_to_kv.config_flag('0')


def test_the_store_gap_does_not_count_refused_records_as_missing():
	conf = configparser.RawConfigParser(strict=False, interpolation=None)
	conf.read(os.path.join(APP, 'default', 'savedsearches.conf'))
	gap = conf.get('Template Store Gap', 'search')
	assert 'lookup tenx-dml-refused-lookup template_key AS tenx_key' in gap
	assert gap.endswith('eval missing=indexed-stored-refused')


def test_the_refused_collection_and_lookup_are_defined():
	collections = configparser.RawConfigParser(strict=False, interpolation=None)
	collections.read(os.path.join(APP, 'default', 'collections.conf'))
	transforms = configparser.RawConfigParser(strict=False, interpolation=None)
	transforms.read(os.path.join(APP, 'default', 'transforms.conf'))
	assert collections.get('tenx_dml_refused', 'replicate') == 'false'
	assert transforms.get('tenx-dml-refused-lookup', 'collection') == 'tenx_dml_refused'
	fields = transforms.get('tenx-dml-refused-lookup', 'fields_list').split(',')
	record = tenx_dml_to_kv.refused_record(HASH, FORGED, 'hash-mismatch', {'indexed': 1, 'host': 'h', 'source': 's'})
	assert set(record) <= set(fields)


def test_health_says_whether_each_hash_not_stored_has_a_stored_text_since():
	import xml.etree.ElementTree as ET
	view = ET.parse(os.path.join(APP, 'default', 'data', 'ui', 'views', 'tenx_health.xml')).getroot()
	query = next(s.findtext('query') for s in view.iter('search')
				 if (s.findtext('query') or '').startswith('| inputlookup tenx-dml-refused-lookup'))
	assert '| lookup tenx-dml-lookup _key AS template_key OUTPUT pattern_hash AS tenx_stored |' in query
	assert '"Hash stored"=if(isnotnull(tenx_stored), "yes", "no")' in query
	assert query.endswith('| table Template Reason "Hash stored" Indexed Host Source Characters "Template text"')
