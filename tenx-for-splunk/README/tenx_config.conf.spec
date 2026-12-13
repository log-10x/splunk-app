
# Spec for the 10x application custom config.
#
# See tenx_config.conf for more info.
#
[config]
collection_name = <string>
* Name of the KV collection for storing 10x pattern structure

timestamp_placeholder = <string>
* Placeholder for the timestamp in processed 10x pattern

variable_separator = <string>
* Variable separator in the raw 10x pattern

verify_template_hash = <boolean>
* Whether Consume KV stores a template record only when its text gives its template hash, the
  hash the Receiver computes from the text. A record that does not is written to the
  tenx_dml_refused collection, which the Health page lists, and its events stay compact.
* Default: true

tenx_extraction_name = <string>
* props.conf key of the search-time extraction that splits a compact event into its hash and values

tenx_extraction = <string>
* transforms.conf stanza that extraction uses

replay_max_sourcetypes = <non-negative integer>
* At most this many original sourcetypes (indexed field tenx_sourcetype of compact events)
  get their search-time fields replayed by the tenx-replay macro; the least busy are left out
  and named in tenx_replay_command.log. 0 means no limit.
* Default: 200

replay_max_macro_chars = <non-negative integer>
* Largest tenx-replay macro definition tenxreplay writes, in characters, and the largest unit.
  Past it, source:: and host:: rules are limited to those matching a source or host seen, then
  the least busy original sourcetypes are left out; a unit past it replays nothing. 0 means no
  limit. Splunk sets no limit on a macro's length; it runs at most 1,000 commands in a search,
  so tenxreplay also keeps the macro and each unit to 900 commands, the same way.
* Default: 0

replay_expire_days = <non-negative integer>
* An original sourcetype that no rebuild has seen for this many days, and that no compact event
  of any date carries any longer, loses its replay at the next rebuild. 0 means never.
* Default: 400

replay_unit_grace_days = <non-negative integer>
* The unit of an original sourcetype the replay no longer covers replays nothing for this many
  days, so a compiled alert that names it keeps running, and is then deleted. The units kept
  this way are also held to replay_max_sourcetypes, the oldest deleted first. 0 means never.
* Default: 90

field_narrowing = splunk|<boolean>
* How a field comparison after `tx` (field=value, field IN (...)) narrows which compact
  events are expanded.
* splunk: the compact events must hold the index terms Splunk requires of raw events for the
  comparison, read from a probe search over a time range that holds no event. When they cannot
  be read, the comparison does not narrow, and the search shows a warning.
* true: like the value written as a word. Needs the [tenx:narrowing] list in tenx_replay.conf,
  which tenxreplay writes while some compact event carries tenx_sourcetype. A field whose value
  is not text of the event and that the list does not name (a rule defined only in another app,
  or private to a user) can then make `tx` return fewer events than the same search on raw
  events.
* false: a field comparison does not narrow.
* Default: false
