
# Spec for the field-replay lists written by the tenxreplay command.
#
# One stanza per original sourcetype seen on compact events (the indexed field tenx_sourcetype).
# Written by `| tenxreplay`; not meant to be edited by hand.
#
[<sourcetype>]
computed_fields = <comma-separated list>
* Fields that a calculated field (EVAL-) or an automatic lookup (LOOKUP-) produces for events of
  this sourcetype. Their values are not in the event text, so a search term on one of them
  cannot narrow the compact events by text.

aliased_fields = <comma-separated list>
* Fields that a field alias (FIELDALIAS-) produces for events of this sourcetype.

masked_at_index_time = <comma-separated list>
* The index-time rules that change the text of this sourcetype's events: SEDCMD- keys, and
  TRANSFORMS- classes whose transform sets DEST_KEY = _raw, in its own props stanza and the
  source:: and host:: stanzas recorded for it. Splunk does not run them on compact events, which
  are parsed as the compact sourcetype, so the values they mask are stored as sent and `tx`
  shows them unmasked. Empty when there are none. The Health page lists them.

sources = <comma-separated list>|*
* The sources of this sourcetype's compact events: every source a rebuild has seen with it, or *
  when there were more than 200 or a name could not be listed. `| tenxreplay only_new=true`
  rebuilds the replay when a source not listed here appears.

hosts = <comma-separated list>|*
* The hosts of this sourcetype's compact events: every host a rebuild has seen with it (a
  sourcetype seen for the first time: over all time), or * past 200 or when a name could not be
  listed. The sourcetype's own replay macro (the search rewrite) applies the
  host:: stanzas matching one of them, and the source:: stanzas matching one of `sources`.
  `| tenxreplay only_new=true` rebuilds the replay when a host not listed here appears.

indexes = <comma-separated list>|*
* The indexes holding this sourcetype's compact events, kept like `hosts`. The search rewrite
  (dashboard hook, | tx, compiled alerts) replays the sourcetypes listed for the indexes a search
  names, and nothing when none is.

unit = <macro name>
* The macro that replays this sourcetype alone (tenx-replay-u<hash>), for the search rewrite.

commands = <integer>
* The top-level commands of this sourcetype's unit. The search rewrite chains the units of the
  sourcetypes listed for the indexes a search names while the chain holds at most 900 commands,
  as Splunk runs no search of more than 1,000; past that, or when this is empty, it runs
  tenx-replay.

left_out = tx|unit|tx,unit|<empty>
* tx: the tenx-replay macro, which `tx` runs, leaves this sourcetype out, because the busier
  sourcetypes fill replay_max_macro_chars (tenx_config.conf) or the 900 commands the macro may
  hold; its unit still replays it, and the search rewrite chains its unit for the indexes listed
  here, within the limit under `commands`. unit: its own unit is over those limits and replays
  nothing. `tx` shows a warning when the macro leaves it out. Empty: neither.

last_seen = <epoch seconds>
* Start of the UTC day a rebuild last saw a compact event of this sourcetype. The replay of a
  sourcetype not seen for replay_expire_days (tenx_config.conf) is removed once no compact event
  of any date carries it.

renamed = 1
* Set once compact events of this sourcetype are indexed under it (transforms.conf
  [tenx-original-sourcetype]), and kept. The search rewrite then expands the compact events a
  search that names this sourcetype finds.

[tenx:narrowing]
fields_not_in_text = <comma-separated list>
* Fields that some props stanza gives a value not taken from the event's text: calculated
  fields, lookup outputs, extractions from metadata, aliases of those, and the indexed fields of
  compact events. The tx prefilter does not narrow a field comparison on these. * alone: on none.

[tenx:plan]
generation = <8 hex digits>
rules = <JSON list>
* The rules of the tenx-replay macro, for `tx` to replay only those a search needs: [id, fields
  written, fields read, needs the source:: and host:: stanza tests, parts] each, a part being
  [the original sourcetypes it applies to, or *, fields written, fields read]. Used only with the
  macro of the same generation.

[tenx:nocarrier]
indexes = <comma-separated list>
* The indexes in which the last rebuild saw compact events and none that carries
  tenx_sourcetype, at most 200, the busiest kept. The search rewrite runs no replay for a search
  on these indexes. An index leaves the list once a compact event in it carries
  tenx_sourcetype; the stanza is removed when the list is empty.

[tenx:retired]
tenx-replay-u<hash> = <epoch seconds>
* The unit of a sourcetype the replay no longer covers, and the start of the UTC day it became
  the unit that replays nothing. The unit is deleted replay_unit_grace_days (tenx_config.conf)
  after that day, or sooner, the oldest first, while more of them are kept than
  replay_max_sourcetypes.

[tenx:sampled]
pairs = <comma-separated list>
* The "<index> <original sourcetype>" pairs whose compact events a rebuild last sampled for
  their field names, and * for the compact events of no listed pair. A listed pair is read
  again only for the template records stored since `began`, while those number at most 500 and
  `began` is less than 7 days ago; otherwise every pair is sampled again.

began = <epoch seconds>
* When the rebuild that recorded `pairs` began.

counted = <JSON object>
* The indexed field names counted on the compact events: each name with the original
  sourcetypes whose compact events carry it, the names some compact event carries, the
  sourcetypes counted, the index time counted through, and a digest of the tenx-events macro
  the count read. A rebuild counts the names over the compact events indexed since then. A
  record made with another tenx-events definition is not used.

state = <digest>|<empty>
* A digest of what the last rebuild read, of the code that made it and of the tenx_replay.conf stanzas and replay
  macros it left written. `| tenxreplay skip_unchanged=true` ("Rebuild Field Replay") rebuilds
  nothing while what it reads gives the same digest. Empty when the rebuild's `outcome`
  differs from the one recorded before it, so the next run rebuilds.

outcome = <digest>
* A digest of the rules and units the last rebuild left out because they did not run, and of
  whether the tenx-extract macro did not run.

whole_read = <epoch seconds>
* When a rebuild by index time last completed over the compact events of every index time.
  While this is unset and no sourcetype has a stanza, a rebuild by index time reads the compact
  events of every index time.

builder = <digest>
* A digest of the app code that made the last rebuild. After an app upgrade that changes that code,
  the next scheduled run rebuilds.
