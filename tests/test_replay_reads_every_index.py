"""
The rebuild finds compact events in every index the tenx-events macro allows, not only in the default indexes of the
user who runs it (admin by hand, the scheduler's owner on the hourly run).
"""
import re

SCENARIO = r'''
import re

class DefaultIndexes(FakeSplunk):
	"""A search of the compact events with no index term reads only the runner's default indexes: here main, which
	holds none of them."""
	def rest(self, path, data=None, method=None):
		s = (data or {}).get('search', '')
		if path.endswith('/search/jobs') and '`tenx-events`' in s and not re.search(r'\bindex=', s):
			self.searches.append((s, data.get('earliest_time')))
			return {'results': [], 'messages': []}
		return FakeSplunk.rest(self, path, data, method)

fake = DefaultIndexes([('app:kv', '/var/app/a.log', 'web-1', 5, 'compact_only', True)])
rows = run(fake)
print(json.dumps({'rows': [(r['sourcetype'], r['indexes'], r['written']) for r in rows],
				  'searches': [s for s, _ in fake.searches if '`tenx-events`' in s]}))
'''


def test_compact_events_outside_the_default_indexes_get_their_replay():
	from test_replay_coverage_record import child_run
	out = child_run(SCENARIO)
	assert out['rows'] == [['app:kv', 'compact_only', 'yes']]
	assert out['searches'] and all(re.search(r'\bindex=\* `tenx-events`', s) for s in out['searches'])
