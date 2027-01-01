# Live check: event time and UTC rendering

Runs on a throwaway Splunk container, then scores offline.

```sh
# data: from log-10x/benchmarks, splunk-license/: ./run.sh data encode
git show v1.1.4:tenx-for-splunk/default/macros.conf > /tmp/macros-1.1.4.conf
tests/live_event_time/rig.sh <data dir> /tmp/macros-1.1.4.conf out
python3 tests/live_event_time/measure.py out <data dir>
docker rm -f -v tenx-event-time
```

- Event time: each compact event's `_time` against the timestamp Splunk extracts from the first line of its original text.
- UTC rendering: events around the 2026 daylight-saving changes of five zones, expanded for viewers in eight zones and compared with their UTC text.
