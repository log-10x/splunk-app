"""
One recompile pass at a time (tenx_recompile_pass.PassLock).

A pass writes an alert's metadata, then its search. Two passes that overlap can end with the search of
one and the compiled fingerprint of the other, which is_drifted reads as an edit by hand for good. What
must be true: a pass that starts while another has the lock writes nothing; a lock left by a pass that
was stopped expires; a pass releases only its own lock; a pass that loses the lock stops before a write.
"""
import json
import urllib.error
import urllib.parse

import tenx_alert_persist
import tenx_alert_recompile
import tenx_recompile_pass as rp
from test_recompile_pass import SEARCHES, TEMPLATES, NEW, Splunk, compiler_for

T0 = 1797000000
LOCK_URL = '/servicesNS/nobody/tenx-for-splunk/storage/collections/data/tenx_kv_state/'


class Clock:
	def __init__(self, t=T0):
		self.t = t

	def __call__(self):
		return self.t


def matches(record, query):
	for name, want in query.items():
		have = record.get(name)
		if isinstance(want, dict):
			if not (have is not None and have < want['$lt']):
				return False
		elif have != want:
			return False
	return True


class LockedSplunk(Splunk):
	"""Splunk of test_recompile_pass with the KV store's insert (409 on a key that exists) and delete by query."""

	def __init__(self, *args, **kwargs):
		Splunk.__init__(self, *args, **kwargs)
		self.on_write = None

	def delete(self, url, params=None):
		assert url == LOCK_URL
		query = json.loads(params['query'])
		for key in [k for k, r in self.kv.items() if matches(r, query)]:
			del self.kv[key]

	def post(self, url, data):
		if url == LOCK_URL:
			record = json.loads(data)
			if record['_key'] in self.kv:
				raise urllib.error.HTTPError(url, 409, 'Conflict', {}, None)
			self.kv[record['_key']] = record
			return {}
		if url == LOCK_URL + rp.LOCK_KEY:
			self.kv[rp.LOCK_KEY] = json.loads(data)
			return {}
		if self.on_write is not None and '/conf-savedsearches/' in url:
			hook, self.on_write = self.on_write, None
			hook()
		return Splunk.post(self, url, data)


def run(splunk, templates, lock):
	return tenx_alert_recompile.recompile_all(splunk, tenx_alert_recompile.ALL_OWNERS, compiler_for(templates),
		migrate_legacy=False, lock=lock)


def test_a_pass_started_while_another_writes_leaves_no_alert_drifted():
	splunk = LockedSplunk()
	newer = TEMPLATES + [NEW]
	inner = {}

	def second_pass():
		inner['summary'] = run(splunk, newer, rp.PassLock(splunk, clock=Clock()))
	splunk.on_write = second_pass

	outer = run(splunk, newer, rp.PassLock(splunk, clock=Clock()))

	assert inner['summary']['pass'] == 'busy' and inner['summary']['examined'] == 0
	assert outer['pass'] == 'full' and outer['recompiled'] >= 1
	assert not any(tenx_alert_persist.is_drifted(s) for s in splunk.stanzas)
	assert rp.LOCK_KEY not in splunk.kv


def test_a_pass_runs_once_the_other_has_ended():
	splunk = LockedSplunk()
	assert run(splunk, TEMPLATES, rp.PassLock(splunk, clock=Clock()))['pass'] == 'full'
	assert run(splunk, TEMPLATES, rp.PassLock(splunk, clock=Clock()))['pass'] == 'full'


def test_a_lock_left_by_a_stopped_pass_expires():
	splunk = LockedSplunk()
	splunk.kv[rp.LOCK_KEY] = {'_key': rp.LOCK_KEY, 'token': 'gone', 'until': T0 + rp.LOCK_SECONDS}
	assert run(splunk, TEMPLATES, rp.PassLock(splunk, clock=Clock(T0 + rp.LOCK_SECONDS)))['pass'] == 'busy'
	assert run(splunk, TEMPLATES, rp.PassLock(splunk, clock=Clock(T0 + rp.LOCK_SECONDS + 1)))['pass'] == 'full'
	assert rp.LOCK_KEY not in splunk.kv


def test_a_pass_releases_only_its_own_lock():
	splunk = LockedSplunk()
	mine = rp.PassLock(splunk, clock=Clock())
	assert mine.take()
	splunk.kv[rp.LOCK_KEY] = {'_key': rp.LOCK_KEY, 'token': 'other', 'until': T0 + rp.LOCK_SECONDS}
	mine.release()
	assert splunk.kv[rp.LOCK_KEY]['token'] == 'other'


def test_the_pass_moves_the_expiry_forward_and_stops_when_it_lost_the_lock():
	splunk = LockedSplunk()
	clock = Clock()
	lock = rp.PassLock(splunk, clock=clock)
	assert lock.take()
	clock.t += rp.RENEW_SECONDS
	lock.renew()
	assert splunk.kv[rp.LOCK_KEY]['until'] == clock.t + rp.LOCK_SECONDS
	splunk.kv[rp.LOCK_KEY] = {'_key': rp.LOCK_KEY, 'token': 'other', 'until': clock.t + 2 * rp.LOCK_SECONDS}
	clock.t += rp.RENEW_SECONDS
	try:
		lock.renew()
		raise AssertionError('renew() kept the lock of another pass')
	except rp.LockLost:
		pass


def test_a_pass_that_loses_the_lock_stops_before_its_next_write():
	splunk = LockedSplunk()
	clock = Clock()
	lock = rp.PassLock(splunk, clock=clock)

	def lose():
		clock.t += rp.LOCK_SECONDS
	splunk.on_write = lose
	summary = run(splunk, TEMPLATES + [NEW, ('h_pay2', 'payment declined again $')], lock)
	assert summary['pass'] == 'stopped' and summary['recompiled'] == 1
	assert not any(tenx_alert_persist.is_drifted(s) for s in splunk.stanzas)


def test_the_scheduled_pass_needs_the_lock_and_a_user_pass_needs_only_that_no_other_has_it():
	class Refused(LockedSplunk):
		def delete(self, url, params=None):
			raise urllib.error.HTTPError(url, 403, 'Forbidden', {}, None)
	splunk = Refused()
	assert not rp.PassLock(splunk, clock=Clock()).take()
	assert rp.PassLock(splunk, required=False, clock=Clock()).take()
	splunk.kv[rp.LOCK_KEY] = {'_key': rp.LOCK_KEY, 'token': 'other', 'until': T0 + 10}
	assert not rp.PassLock(splunk, required=False, clock=Clock()).take()


def test_every_caller_passes_a_lock():
	import os
	bin_dir = os.path.dirname(rp.__file__)
	assert 'lock=tenx_recompile_pass.PassLock(server_connection))' in open(os.path.join(bin_dir, 'tenxrecompile.py')).read()
	assert 'lock=tenx_recompile_pass.PassLock(server_connection, required=False))' in \
		open(os.path.join(bin_dir, 'tenx_alert_handler.py')).read()
