"""
Two rebuilds at once: each lists the macros and the tenx_replay.conf stanzas before the other writes them. A create of
one that exists by then (409) is an update, and a delete of one that is gone (404) is done.
"""
from test_replay_coverage_record import child_run

SCENARIO = r'''
import copy, urllib.error

class OtherRunFirst(FakeSplunk):
	"""Every create finds the stanza there, made by another run, and every delete finds it gone; or each gets `code`."""
	code = None

	def rest(self, path, data=None, method=None):
		route = urllib.parse.urlparse(path).path
		create = data is not None and route in (NS + 'configs/conf-tenx_replay', NS + 'configs/conf-macros')
		if create or method == 'DELETE':
			if create:
				where = self.macros if route.endswith('macros') else self.conf
				where.setdefault(data['name'], 'other' if where is self.macros else {'other': '1'})
				self.refused.append(data['name'])
			else:
				FakeSplunk.rest(self, path, data, method)
				self.gone.append(urllib.parse.unquote(route.rsplit('/', 1)[1]))
			code = self.code or (409 if create else 404)
			raise urllib.error.HTTPError(path, code, 'refused', {}, None)
		return FakeSplunk.rest(self, path, data, method)

	refused, gone = [], []

ROWS = [('app:kv', '/var/app/a.log', 'web-1', 5, 'app', True)]

def state(fake):
	return [dict((k, dict((x, y) for x, y in v.items() if x not in ('other', 'began', 'counted'))) for k, v in fake.conf.items()),
			fake.macros, fake.acl]

def fresh(cls):
	fake = cls(list(ROWS))
	fake.compact_only = {'quiet': 4}
	fake.refused, fake.gone = [], []
	return fake

alone, raced = fresh(FakeSplunk), fresh(OtherRunFirst)
rows = [run(alone), run(raced)]
out = {'create': {'rows': rows, 'state': [state(alone), state(raced)], 'refused': list(raced.refused),
				  'updated': [n for w, n in raced.writes if w in ('conf~', 'macro~')]}}

# the sourcetype is gone, and its unit's grace period with it
def expire(fake):
	fake.rows, fake.compact_only = [], {}
	fake.conf['app:kv']['last_seen'] = '1'
	run(fake)
	for name in list(fake.conf.get('tenx:retired', {})):
		fake.conf['tenx:retired'][name] = '86400'
	return run(fake)
rows = [expire(alone), expire(raced)]
out['delete'] = {'rows': rows, 'state': [state(alone), state(raced)], 'gone': raced.gone}

# any other refusal stops the run
out['other'] = []
for what in ('create', 'delete'):
	cmd = tenxreplay.TenxReplayCommand()
	fake = fresh(OtherRunFirst)
	fake.code = 500
	fake.conf['x'] = {}
	cmd._rest = fake.rest
	cmd._metadata = None
	try:
		cmd._create('tenx_replay', 'x', {}) if what == 'create' else cmd._delete(NS + 'configs/conf-tenx_replay/x')
	except urllib.error.HTTPError as e:
		out['other'].append(e.code)
print(json.dumps(out))
'''

RAN = {}


def out():
	if not RAN:
		RAN.update(child_run(SCENARIO))
	return RAN


def test_a_create_of_what_another_run_created_is_an_update():
	create = out()['create']
	refused = create['refused']
	assert {'app:kv', 'tenx:plan', 'tenx:nocarrier', 'tenx:narrowing', 'tenx:sampled'} <= set(refused)
	assert any(n.startswith('tenx-replay-u') for n in refused)
	assert set(refused) <= set(create['updated'])
	# the run succeeds with the rows and the content of a run alone
	assert create['rows'][0] == create['rows'][1] and create['rows'][1][0]['written'] == 'yes'
	assert create['state'][0] == create['state'][1]


def test_a_delete_of_what_another_run_deleted_is_done():
	delete = out()['delete']
	assert {'app:kv', 'tenx:plan', 'tenx:nocarrier', 'tenx:narrowing', 'tenx:retired'} <= set(delete['gone'])
	assert any(n.startswith('tenx-replay-u') for n in delete['gone'])
	assert delete['rows'][0] == delete['rows'][1]
	assert delete['state'][0] == delete['state'][1]


def test_any_other_refusal_is_raised():
	assert out()['other'] == [500, 500]
