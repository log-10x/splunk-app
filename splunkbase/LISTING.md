# Splunkbase listing: Log10x App

The text for each field of the Splunkbase submission form, in the order the form asks for
it. Paste each block as written. The package is built from `tenx-for-splunk/` with the
command at the end of this file.

## Basic information

| Field | Value |
|---|---|
| App name | Log10x App |
| Author | Log10x |
| Hosting | Splunkbase will host my app |
| Access level | Anyone can download the app |
| Content type | App |

The app name must match `[ui] label` in `default/app.conf` exactly.

## Legal information

| Field | Value |
|---|---|
| End-user license | Other: MIT License, https://github.com/log-10x/splunk-app/blob/main/LICENSE |
| Export control | The package contains no encrypted code |

## App description

**Summary**

> With the Log10x App, Splunk can index compact log events and still search, chart and alert on the original lines. The 10x Receiver stores each event as a template hash plus the values that change, so a stream of repeated patterns takes less of the license. On the OpenTelemetry demo, Splunk's license meter counted 63.91% fewer bytes, encoded events and templates included, and every line expanded back byte-identical with the Receiver settings in the installation steps (measurement: https://github.com/log-10x/benchmarks/tree/main/splunk-license). The same license then holds more: sources that were sampled, filtered or kept out of Splunk to stay under the limit can come back, or the license can be smaller.
>
> To search by what the lines say, write the tx macro in front of an ordinary search: index=my_index `tx` "payment failed" NOT retry. It runs as native SPL in the search bar, Dashboard Studio, saved searches and alerts, and NOT, OR, groups, phrases, field conditions, and values such as IP addresses and hostnames behave as they do on the original data. Classic dashboards keep their SPL: the browser sends each panel's search to the app, which rewrites it on the server. An alert created on the app's Alerts page is compiled once into a native saved search.
>
> The 10x Receiver produces compact events, and it is free on up to 10 nodes (https://www.log10x.com/pricing). No sign-up is required: with no license token it runs the full product on up to 10 nodes, air-gapped, with no expiry (https://doc.log10x.com/manage/license/). The app itself is open source under the MIT license.

**Short description**

> Send Splunk the logs that sampling and filters keep out to fit the license, on that same
> license. Compact events take a fraction of the volume and expand back byte-identical at
> search time; classic dashboards keep their SPL, and one macro in front of a search covers the
> search bar, Dashboard Studio, saved searches and alerts.

**Details**

> **Two ways to search compact events**
>
> - Classic dashboards: `dashboard.js` routes each panel's search through the app's REST
>   endpoint, which rewrites it. Panels keep their SPL. Copy the file into another app's
>   `appserver/static/` to cover that app's dashboards.
> - Everywhere else: write the `tx` macro in front of the search terms, after the index and any
>   time terms, as in ``index=my_index earliest=-4h `tx` "payment failed" NOT retry``. The words
>   after `tx` are the search, written as it would be on the original data.
>
> **Pages**
>
> Overview shows, per index and sourcetype, the compact events in the chosen time range and
> how much event text volume they save. Clicking a row opens a `tx` search of that index and
> sourcetype. Health checks that compact events arrive, that their templates are stored and
> that each event expands to its original text.
>
> The Search page is Splunk's search bar, and the Alerts page saves a search on the original
> text as a native saved search. Overview and Health find compact events through the
> `tenx-events` macro, set in installation step 5.
>
> **Data models**
>
> For Windows Security and FortiGate events, the Receiver attaches the fields that the CIM
> Authentication, Change, Endpoint Processes and Network_Traffic models read. Adding
> `TRANSFORMS-tenx_type = tenx-original-sourcetype` to a local `props.conf` stanza for
> `tenx_encoded`, where events are parsed, indexes each compact event under its original
> sourcetype. Searches on those models, accelerated or not and through `tstats`, then return
> what the same events return indexed raw.
>
> **Search coverage**
>
> - Outside a classic dashboard, a keyword search without `tx` returns only the events where
>   the word is a value, and a search with no keywords returns compact `~hash,...` rows.
> - `tx` stops a search with a message when `earliest=` or `latest=` comes after it, or when a
>   comma after it is outside quotes: Splunk would match the first against no event and the
>   second literally.
> - Classic dashboards and the `| tx` command rewrite the search, and refuse two shapes with a
>   message: a sourcetype inside an OR with other terms, `sourcetype=x OR host=y`, and a quoted
>   phrase that contains an escaped quote.
> - Dashboard Studio loads no app JavaScript; its panels use the `tx` macro, which passes
>   Splunk's risky-command check.
> - A compact event's `_time` is the time in its original line where the template has a
>   timestamp, and its index time where it has none. The setting applies where events are
>   parsed, so the app is installed on indexers or heavy forwarders as well as search heads.
>
> **Fields of the original sourcetype**
>
> - `tx` gives each expanded event the search-time fields of its original sourcetype: the
>   add-on's extractions, aliases, lookups, event types and tags.
> - Tested on Windows Security, AWS CloudTrail and FortiGate events with their add-ons, against
>   the same events indexed raw.
> - The search report, `bin/tenx_search_report.py`, lists which saved searches, alerts and
>   dashboard panels of a search head run unchanged after a source moves to compact events, and
>   which need `tx`.
>
> **Speed**, on one laptop running Splunk 10.4.3: a `tx` search over 157,228 compact events
> returns in about 1.5 to 4 seconds, where the same search over the raw lines takes under a
> second; the `| tx` command, which writes every event out itself, takes two to five times as
> long. A classic dashboard expands 20,000 events in about 5 seconds.
>
> **Network**: the app makes no outbound calls. It talks only to the local splunkd.
>
> Full documentation: https://doc.log10x.com/apps/receiver/compact/splunk/
>
> How it works, with the measurement: https://www.log10x.com/blog/cutting-splunk-log-storage/

**Installation**

> 1. Install the app and restart Splunk.
> 2. Create an index named `tenx_dml` for templates. The app stores each template there a
>    second time, as `tenx_dml_pure`, for search.
> 3. Create two HTTP Event Collector tokens: one with sourcetype `tenx_dml_raw_json` and
>    index `tenx_dml` for templates, one with sourcetype `tenx_encoded` and your index for
>    compact events.
> 4. Deploy the 10x Receiver (https://doc.log10x.com/apps/receiver/deploy/) and point it at
>    both tokens, started with the arguments `receiverOptimize true`, `varMaxRecurIndexes 0`,
>    `timestampZone UTC`, `timestampMaxPerObject 1` and `groupJoinLines false`.
> 5. Set the `tenx-events` macro to your compact index: Settings > Advanced search > Search
>    macros, for example `index=my_compact_index (sourcetype::tenx_encoded OR tenx_sourcetype::*)`.
>    The `::` form matches indexed fields, and `tenx_sourcetype::*` finds compact events indexed
>    under their original sourcetype.
> 6. If templates were indexed before the app was installed, run this search once:
>    `index=tenx_dml sourcetype=tenx_dml_raw_json earliest=-30d | sendalert tenx_dml_to_kv`
>
> After upgrading the app, restart Splunk so Splunk Web serves the updated dashboard script.
>
> Step-by-step guide: https://doc.log10x.com/apps/receiver/compact/splunk/

**Troubleshooting**

> - **Overview and Health show zero events.** Set the `tenx-events` macro to your compact index
>   and sourcetype, keeping `OR tenx_sourcetype::*` as in step 5.
> - **A search returns zero events.** Write `tx` in front of the search terms, with `earliest=`
>   and `latest=` before it, or run it from a classic dashboard in an app that carries
>   `dashboard.js`.
> - **A `tx` search stops with a message.** Move `earliest=` and `latest=` before `tx`; remove
>   a comma after it or put the text in quotes.
> - **A search is refused.** The message names the cause; the detail is in
>   `$SPLUNK_HOME/var/log/splunk/tenx_search_command.log` or `tenx_search_handler.log`.
> - **Events show as `~hash,value,...`.** The template has not reached the KV Store yet. The
>   Consume KV saved search runs every five minutes; Health counts the templates received and
>   not yet stored.
>   Templates indexed before the app was installed need one run of
>   `index=tenx_dml sourcetype=tenx_dml_raw_json earliest=-30d | sendalert tenx_dml_to_kv`.
> - **An event stays compact and carries `tenx_expand_refused`.** Its template cannot be
>   expanded exactly. `back-reference` means the Receiver needs `varMaxRecurIndexes: 0`;
>   `multiple-timestamps` means it needs `maxPerObject: 1`.
> - **Behavior unchanged after an upgrade.** Restart Splunk so Splunk Web serves the new
>   dashboard script.

**Categories**: DevOps, IT Operations

## Media

Upload in this order, from `splunkbase/screenshots/`; Splunkbase takes up to five images at 1200 by
900 and no captions. They were taken on Splunk Cloud Platform 10.7 against 2.3 million compact
Windows Security and FortiGate events.

1. `1_overview.png`: Overview, compact events per index and source type and the reduction
2. `2_health.png`: Health, six checks from compact events arriving to every event expanding
3. `3_tx_search.png`: a `tx` search on a compact FortiGate index
4. `4_data_model.png`: the Authentication data model on the raw and the compact Windows index
5. `5_compile_alert.png`: Compile Alert

Repository name: `log-10x/splunk-app`. Repository URL: https://github.com/log-10x/splunk-app

## Contact

| Field | Value |
|---|---|
| Developer support | I will support my app: support@log10x.com |
| Contact notes | Issues and feature requests: https://github.com/log-10x/splunk-app/issues |

## Release information

| Field | Value |
|---|---|
| Version | 1.3.2, read from the package |
| Splunk platform compatibility | 9.4, 10.0, 10.2, 10.4, 10.6, 10.7 |
| CIM | None |

Each line is tested: 9.4.15, 10.0.12, 10.2.9, 10.4.3 and 10.6.0.5 for 1.3.0 and 1.2.x, and 9.4.15, 10.0.10, 10.2.7 and 10.4.3, each a fresh install of 1.1.2. 1.1.3
changed one `props.conf` key, checked on 10.4.3 and measured on 9.4. 1.1.4 changes how
templates are stored; it is checked on 9.4.15, 10.4.3 and 10.6.0.5, on a fresh install and an
upgrade over 1.1.3. 1.1.5 changes the compact sourcetype's event time and the expansion macro; it is
checked on 9.4.15, 10.4.3 and 10.6.0.5, each a fresh install. 1.1.6 adds the `tx` macro and
its command and replicates the template collection; it is checked on 10.4.3 as an upgrade over
1.1.5, and on 9.4.15 and 10.6.0.5 as a fresh install. 1.1.7 changes how fields and dates come out of an expanded event; it is checked on 10.4.3 as an upgrade over 1.1.6, and on 9.4.15 and 10.6.0.5 as a fresh install. 1.2.1 adds the field replay and the field map tool, and changes when template records are stored and how a template whose hash contains `*` is selected. Splunk
ships on-premises releases every other minor; the odd minors, such as 10.7, run only on Splunk
Cloud Platform. 1.3.2 is checked on Splunk Cloud Platform 10.7.0.5 as an upgrade over 1.3.1, and as a
fresh install on Splunk Enterprise 9.4.18 and 10.6.2.5. 1.3.4 changes the search macros and the field
replay; it is checked on Splunk Cloud Platform 10.7.0.5 as an upgrade over 1.3.2.
Splunkbase requires a release to run on every version it names.

**Release notes**

Paste the block for the version being uploaded. Splunkbase keeps notes per release.

1.3.5:

> - The first field replay after the app is installed or upgraded reads every compact event, whenever it was indexed, so `tx` gives the add-on fields of events indexed before the install too.

1.3.4:

> - One search macro, `tx`: it expands compact events and gives each event its original source type's add-on fields (aliases, calculated fields, lookups, tags). It runs only the add-on rules a search reads, and only those of the source types the searched indexes hold.
> - Fields the sender attaches to compact events hold one value each, however long ago the events were indexed.

1.3.2:

> - Overview and Health run with the default `tenx-events` macro, which names compact events by their indexed source type.
> - `tx` reads its stored search plans with a new internal command instead of `map`, which Splunk flags as a risk in a search opened from a link.

1.3.1:

> - The app opens on Overview: compact events for the chosen time range, the event text volume they save and the reduction, per index and source type. A row opens a `tx` search of that source.
> - Health replaces Diagnostics: six checks, from compact events arriving to every event expanding, including that a search returns the same event as was indexed.
> - The app's navigation holds four pages: Overview, Health, Search and Alerts.
> - Through the field replay, an alias of a field that only a lookup sets equals raw, empty where the raw event has none, such as the Windows add-on's `category` and the FortiGate add-on's `vendor_transport`.

1.3.0:

> - An add-on's data models and `tstats` can read compact events: one `props.conf` line indexes each event under its original sourcetype, with the fields its Receiver attaches. This needs the Receiver at release 1.1.183 or later.
> - `tx` also returns the raw events of the same sources, such as those indexed before the Receiver, that the new `tenx-raw-events` macro names.
> - Events the Receiver sends as their own text, in the same stream as compact events, come back as they are through `tx`, the dashboards and compiled alerts.
> - A Universal Forwarder can read compact events from files that carry the fields the Receiver attaches and each event's time.
> - A `tx` word search keeps its answer for each word, so a later search for the same word reads only the templates stored since.
> - In a search that transforms its events, the field replay applies only the rules that produce the fields the search reads, at the top level and inside `union`.
> - Compact events index the Receiver's pattern hash `tenx_pattern`, pattern name `message_pattern` and level `severity_level` when their record holds them, so `| tstats count where index=<index> by tenx_pattern` counts by pattern without expansion.
> - The README shows how Fluent Bit sends the Receiver's events to the HTTP Event Collector with their attached fields as indexed fields, which the data models of the Windows and FortiGate add-ons read.
> - `tx` returns an empty or whitespace-only line as its own text.
> - Template records piped to `| sendalert tenx_dml_to_kv` are each read from their `_raw`, so every template is stored under its own hash.
> - The field map tool and its saved searches are no longer part of the app. Where a field map is installed, move its source off the map before upgrading, as the README's Upgrading section describes.
> - Requires the Log10x Receiver at release 1.1.181 or later and Splunk Enterprise 9.4 through 10.6. After upgrading the app, restart Splunk.

1.2.5, 1.2.4 and 1.2.3:

> - The field map tool generates maps for Windows Security as classic text (`WinEventLog:Security`), FortiGate and Palo Alto Networks, beside Windows Security as rendered XML and CloudTrail. With a FortiGate map, the Network_Traffic data model, `tstats` and the Splunk Security Content (ESCU) detections give the same results as on raw events. With a Palo Alto map, the Network_Traffic and Change data models, `tstats` and ESCU detections give the same results on compact PAN-OS traffic and system events as on raw ones; threat events are passed whole.
> - The field map's `check` also counts the compact events indexed without their fields and those Splunk dropped because it could not load the map's lookup file, and fails with the count. When its probe arrives late, `check` keeps the template list unless Splunk's log shows events of the map dropped. The new Field Map Dropped Events alert reports dropped events by node every five minutes.
> - The new search report, `bin/tenx_search_report.py`, reads a search head's saved searches, alerts and dashboards and says which run unchanged when a source moves to compact events, which need `tx` or a field map, and which meet a limit the README states. The report changes nothing and starts no search.
> - Word searches through `tx`, dashboards and compiled alerts find the events of every stored template, including templates stored in the last few minutes. Outside `NOT`, a wildcard inside a word (`Se*Privilege`), `TERM()` of part of a longer term and `CASE()` of a word with a wildcard inside it match as on the original lines.
> - `tx` expands an event whose values begin or end with white space or a carriage return, such as a Windows event with CR LF line ends, to its full text, and a carriage return inside an event comes back in place.
> - `tx` expands events whose template appears twice in the indexers' copy of the template collection. An event `tx` cannot expand keeps its compact text and says why in `tenx_expand_refused`.
> - The Consume KV search stores every template record indexed since the last one it stored, a burst of new templates included, and its first run after an install or an upgrade reads every template record in the index. `tx` warns when Consume KV failed, is still loading, or has not run for fifteen minutes.
> - Alerts compiled in the Compile Alert view find their events when the scheduler runs them, including events of templates whose hash contains `$`. The recompile pass rewrites alerts compiled with an earlier version within 15 minutes of the upgrade, unless someone has edited them since.
> - An epoch-seconds timestamp with a fraction, such as `msg=audit(1723042099.699:13369)`, expands as written and sets the event's time.
> - Beside a heavy forwarder, the Receiver can write compact events to files that the heavy forwarder reads and sends to the indexers with its own outputs, with no HTTP Event Collector or token. The `_indexers` package gives each event back its host, source, index and time, and field maps run on the heavy forwarder.
> - `tx` expands the events a FortiGate field map leaves under the compact sourcetype, such as FortiGate lines the add-on does not type, and a field map keeps the time of an event marked `tenx_time=sender`.
> - `tx` runs inside `| union [...]`, in a search, a dashboard panel and a saved search, as it does inside `multisearch`, `append` and `join`.
> - A search that holds more than one `tx`, such as two arms of a `multisearch` or `union`, finds every event of each arm.
> - `| tx` and `| tenxsearch` return their events inside `append`, `join` and `union`, and an unexpected error shows on the search instead of an empty result.
> - Requires the Log10x Receiver at release 1.1.181 or later and Splunk Enterprise 9.4 through 10.6. After upgrading where a field map is installed, give the role of the token `activate` and `check` use search access to `_internal`, and schedule `check` every minute. A map that `gen` generates again after the upgrade can carry a new index-time rule; install both of its apps again whole before running `activate`.

1.2.2:

> - The new search report, `bin/tenx_search_report.py`, reads a search head's saved searches, alerts and dashboards, over REST or from files, and says for each one whether it runs unchanged when a source moves to compact events, needs `tx` (with the search edited to hold it), needs a field map, or meets a limit the README states.
> - Alerts compiled in the Compile Alert view now fire when Splunk runs them. An alert compiled with an earlier version is rewritten by the app within 15 minutes of the upgrade, unless someone edited it since.
> - The field map's `check` also counts compact events indexed without their fields since its previous run, and fails with the count and the reason. It empties the list when a row or the lookup file fails (`bad_row`, `no_table`), and keeps it for templates the list does not hold (`no_row`) and values a row does not take (`no_match`).
> - The field map's `check` also counts the compact events Splunk dropped because it could not load the map's lookup file, from Splunk's own log, and empties the list and fails with that count. The new **Field Map Dropped Events** alert, scheduled every five minutes, reports them by node.
> - `activate` and `check` take `--tls-ca-file`, and refuse a lookup file that is not gzip or has no `hash` column. `gen` says when a KV store export holds no template records, such as an export that failed with "Unauthorized".
> - Outside `NOT`, a wildcard inside a word (`Se*Privilege`), `TERM()` of part of a longer term and `CASE()` of a word with a wildcard inside it match as on the original lines through `tx`, `| tx`, `tenxsearch`, dashboards and compiled alerts. Under `NOT`, `| tx` and the other rewritten searches give the exact opposite of such a word.
> - Through `tx`, `| tx`, `tenxsearch`, dashboards and compiled alerts, an event the sender passed whole without `tenx_sourcetype` keeps the fields Splunk read it with, each value once.
> - The field replay keeps the indexed fields found on the most recent event of each index, host, source and sourcetype, besides those of the 1,000 most recent compact events and those fields.conf declares with `INDEXED = true`.
> - Compact events read from a file by a forwarder carry no indexed `timestamp=none`, on the compact sourcetype and on a field map's.
> - Splunk reads each entry of the app's own logs as one event, and the app reads its settings without broken-pipe warnings in `splunkd.log`.
> - Word searches through `tx`, dashboards and compiled alerts find the events of every stored template, including templates stored in the last few minutes.
> - Consume KV stores every template record, a burst of new templates included; its first run after the upgrade stores templates earlier versions skipped.
> - `tx` expands events whose template the indexers hold twice. An event `tx` cannot expand keeps its compact text and says why in `tenx_expand_refused`.
> - `tx` expands an event whose values begin or end with white space or a carriage return, such as a Windows event with CR LF line ends, to its full text.
> - Compiled alerts select the events of templates whose hash holds a `$`; alerts compiled earlier are rewritten by the recompile pass.
> - An epoch-seconds timestamp with a fraction, such as `msg=audit(1723042099.699:13369)`, expands as written and sets the event's time.
> - A carriage return inside an event comes back in place through `tx`.
> - A run of digits narrows a `tx` search when no stored template's timestamp could print it.
> - With a Palo Alto field map, the Network_Traffic and Change data models, `tstats` and ESCU detections give the same results on compact PAN-OS traffic and system events as on raw ones; threat events are passed whole.
> - Two field maps of one target, each with its own sourcetype, install side by side.
> - `activate` against a search head without the floor app says the floor app was not checked instead of stopping.
> - `check` keeps the field map's template list when its probe arrives late, unless Splunk's log shows events of the map dropped.
> - An event with the indexed field `tenx_time=sender` keeps its sender's time.
> - The README's Fluent Bit recipe runs two processes beside the Receiver with their buffers on disk, so records survive a restart and a slow HEC.

1.2.1:

> - The new field replay gives an expanded event the search-time fields of its original sourcetype as its add-on defines them. It applies to compact events that carry the indexed field `tenx_sourcetype`. Checked with the Windows, AWS and FortiGate add-ons.
> - The new field map tool, `bin/tenx_field_map.py`, generates an app that writes a compact event's original fields as indexed fields, so data models, their accelerations and detections read them without `tx`. Checked on Windows Security and CloudTrail events with their add-ons.
> - `tx` finds the events that hold a time written in the search, such as `"20:11:45.936"`, a word with `~`, such as `PROGRA~1`, and a quoted Windows path, and an IPv4 address narrows the events it expands.
> - `tx` selects every event a search can match when it holds a comparison written with a space after the operator (`SignatureStatus!= Valid`, `bytes< 500000`) or with a quoted field name (`"usr"!=root`, `"user" IN (alice)`) or a field name holding `/` (`kubernetes.labels.app.kubernetes.io/name!= prometheus`), a word or wildcard that a printed timestamp can match (`2026*`, `Nov*`), or a `host::` or `source::` term. A term the app cannot read with certainty does not narrow the search.
> - `| tx`, `| tenxsearch`, classic dashboards and compiled alerts stop with a message naming the sourcetype to add when a search over compact events names no compact sourcetype; a compiled alert is stored for review with that reason.
> - A search that names an event's original sourcetype in place of the compact one stops with a message that says how to write it. The field replay is set up for every original sourcetype, whatever the dates of its events.
> - Classic dashboards, `| tx`, `tenxsearch` and compiled alerts accept `TERM()` and `CASE()`, and give expanded events their key=value fields when the search names no field.
> - Templates are stored whatever time their records carry. A template record takes the time it is indexed, and the Consume KV search selects records by index time. Records sent with the time of an older event, as Fluent Bit's `splunk` output sends them, are stored on the next run, and their events expand.
> - `tx`, `| tx`, `tenxsearch`, dashboards and compiled alerts select every event of a template whose hash contains `*`, also when the search compares a field such as `host=` or `sourcetype=`.
> - After upgrading, run `index=tenx_dml sourcetype=tenx_dml_raw_json earliest=0 | sendalert tenx_dml_to_kv` once, so that templates whose records arrived with an older time are stored.

1.1.7:

> - Field conditions after `tx` match key=value text, such as `status=600`, syslog's `uid=0` or `EventCode=4624`: the fields of an expanded event are the ones Splunk extracts from the original line, key=value pairs and JSON alike, and no others.
> - Dates expand as written when a day, hour, minute or second has no leading zero, such as syslog's `Sep  5 00:14:52`.
> - A timestamp that was already an epoch number expands as that number.
> - A `tx` search with nothing to narrow on no longer highlights the whole of every event.
> - After upgrading, run `index=tenx_dml sourcetype=tenx_dml_raw_json earliest=0 | sendalert tenx_dml_to_kv` once, so that templates stored by an earlier version take the date changes.

1.1.6:

> - Search compact events by writing the `tx` macro in front of an ordinary search: ``index=app_logs `tx` "payment failed" NOT retry status=500``. It runs as native SPL in the search bar, Dashboard Studio panels, saved searches and alerts, and passes Splunk's risky-command check. The words after it behave as on the original lines; `earliest=` and `latest=` go before it, and a time modifier or an unquoted comma after it stops the search with a message. The `tx` and `tenxsearch` commands keep working for saved searches written with them.
> - The template collection is replicated to the indexers with the knowledge bundle, so expansion runs on the indexers instead of the search head.
> - Template records are read at search time instead of being stored in the index files a second time.
> - The `tx`, `tenx-events` and `tenx-templates` macros are shared with every app.

1.1.5:

> - A compact event's `_time` is now the time in its original log line wherever the template has a timestamp, so searches and alerts over a time range select late and replayed logs by their own time. Events from templates without a timestamp keep their index time. The setting adds no licence-metered bytes. It applies where events are parsed: install the app on the indexers or heavy forwarders as well as on the search heads.
> - Expanded timestamps render in UTC for every viewer at every hour of the year. Around a daylight-saving transition they could render an hour off for a viewer in a zone that observes one, and a zone in the timestamp format printed the viewer's offset; it now prints `+0000` or `UTC`.

1.1.4:

> - The app's searchable copy of each template is now written with Splunk's `collect` as sourcetype `stash`, which Splunk does not count against the licence. Template records sent by the Receiver are counted as before.
> - Two different templates under one template hash are detected when stored. Their events stay compact and carry `tenx_expand_refused=hash-conflict` instead of expanding with the wrong text, and the Diagnostics dashboard lists them.
> - A stored template that is a cut-short copy of the one the Receiver sends is replaced by the whole template.
> - A compact event from a template with no values now expands.
> - The new `tx` command takes the search as written, with no `searchstring=` option and no
>   escaped quotes: `| tx index=app_logs sourcetype=tenx_encoded "payment failed" NOT retry`. `tenxsearch` works as
>   before.
> - Recompile all managed alerts keeps the rest of an alert's pipeline, such as
>   `| stats count`, when it converts a `tenxsearch` alert, and converts `tx` alerts too.

1.1.3:

> Compact events up to 256 KB now expand whole. In 1.1.2, events over Splunk's 10,000-byte default were cut when they arrived through a forwarder, a file input or the HEC raw endpoint; the HEC event endpoint was not affected.

1.1.2:

> First Splunkbase release.
>
> - Search compact events from the search bar, saved searches, alerts and the REST API with
>   the `tenxsearch` command; classic dashboards keep their SPL.
> - NOT, OR, groups, phrases, inline `earliest=`, field conditions, and values such as IP
>   addresses, hostnames, dates and times match as on the original data.
> - A search that cannot be rewritten is refused with a message.
> - The Compile Alert view compiles an alert once into a native saved search, and a scheduled
>   pass keeps compiled alerts current as new log statements appear.
> - The Analytics and Diagnostics dashboards find compact events through the `tenx-events`
>   macro.
> - Tested on Splunk Enterprise 9.4, 10.0, 10.2 and 10.4.

## Checks run on this package

| Check | Result |
|---|---|
| 1.3.0 unit tests | 2,778 passed |
| 1.3.0 AppInspect, offline: precert, cloud, private_victoria | 0 errors, 0 failures; warnings 6, 5 and 6 in that order |
| 1.3.0 with engine 1.1.183 on Splunk 9.4.15, 10.0.12, 10.2.9, 10.4.3 and 10.6.0.5, each a fresh install: 8,311 Windows Security events in XML with the Receiver's Windows XML field profile and 5,000 OpenTelemetry demo lines | the same on each version: no error from the app's code in `splunkd.log`; 4,788 of 4,788 templates stored; `tx` returns every event with its original text; 8,311 of 8,311 compact Windows events indexed as `XmlWinEventLog` with 42 of 42 attached fields; Windows `_time` equal to the event's `SystemTime` on every event; the Analytics and Diagnostics panels run with no error; `live_endpoints` 3 of 3 and `live_tx_command_cr` 7 of 7. `live_tx_in_subsearch`, the field replay inside `union` included: 80 of 80 on 9.4.15, 10.4.3 and 10.6.0.5 |
| 1.3.0 data models with engine 1.1.183 on Splunk 10.4.3, against the same events indexed raw | Windows Security in XML (Authentication, Change), Windows Security as classic text (Authentication, Change, Endpoint) and FortiGate (Network_Traffic): equal counts, and no table differs through `tstats`, accelerated and not, or `datamodel` search |
| Search report on Splunk 10.4.3 with the Windows add-on 12.0.0, the AWS add-on 8.3.1, the FortiGate add-on 1.6.10 and CIM 8.8.0: 117 saved searches, 18 of them ESCU detection base searches, and two dashboards, one Simple XML and one Dashboard Studio, over 8,311 Windows Security, 5,000 CloudTrail and 10,923 FortiGate events (132 objects), each run on the events indexed raw and on the same events compact, without and with a field map (FortiGate without), as written or with the report's edit | Every object the report gives as unchanged or needing `tx` returns the same number of events or rows as on raw (58 and 63 on Windows without and with a map, 16 and 21 on CloudTrail, 13 on FortiGate); all return the same rows except 4, which return the same events at the same times with their text compact: an alert that lists events, as its reason says, and two dashboard base searches whose panels return the same rows (Windows), and a CloudTrail alert that lists events. The objects that need a field map return nothing as written. Of the limits, punct, `tstats` on sourcetype, `NOT CASE()` (more events), event time on CloudTrail without a map and on FortiGate, and through a map `vendor_privilege`, the CloudTrail delete event type and `sessionToken` return other results than raw; a comma after the macro stops the search with its message; the rest return what raw returns on these events. Read over REST and from the files, the report gives the same verdicts and edits on all 238 object runs |
| 1.2.1 unit tests | 1016 passed, among them the field replay, the field map and its fail-safe, field comparisons written with spaces, the index time of template records, the Consume KV window, and the term that selects a template whose hash contains `*` |
| 1.2.1 AppInspect 4.4.0: default, cloud, future, private_victoria, private_classic | 0 errors, 0 failures, 0 future failures; warnings 6, 5, 0, 6, 6 in that order |
| 1.2.1 as packaged on Splunk 10.4.3, upgraded in place over 1.1.7 with Splunk's app install; Windows Security, OpenTelemetry demo and synthetic key=value events with their templates | every stored template kept; 64 of 75 searches unchanged; 10 now equal raw; one, a wildcard inside a word (`Se*Privilege`), follows the limit stated in the README: 3 events on raw, 662 through `tx`; after the upgrade step, records sent with 2022 event times are stored and their events expand (200 of 200) |
| 1.2.1 as packaged, fresh install on Splunk 9.4.15, 10.4.3 and 10.6.0.5; the same events | no error from the app in `splunkd.log` outside Splunk's restarts and the one line Splunk writes for each search the app stops; the 75 `tx` searches return the same events on all three versions; 16 field comparisons with and without spaces equal the same 5,500 events indexed raw; the field replay on 662 Windows Security events gives the raw counts of tags, event types, `EventCode` and `action` |
| 1.2.1 with engine 1.1.180 on Splunk 9.4.15, 10.4.3 and 10.6.0.5, through Fluent Bit 5.1.5 and the Receiver, the add-ons as downloaded, against the same events indexed raw | Windows Security, 662 and 7,649 events: text equal on every event; field replay 181 of 181 and 75 of 75 fields equal on every event; 18 of 18 detection base searches. AWS CloudTrail, 25,566 events: text equal on every event; field replay 607 of 607 fields equal on 25,534 events; 64 of 64 detection base searches with the field replay. FortiGate, 239 events sent by log type: field replay 393 of 393 fields equal |
| 1.2.1 field map with engine 1.1.180 on Splunk 9.4.15, 10.4.3 and 10.6.0.5, the Windows add-on 12.0.0, the AWS add-on 8.3.1 and CIM 8.8.0, against the same events indexed raw | 662 Windows Security events, every field of the Authentication, Change, Account Management and Endpoint Processes datasets equal to raw on every event; 25,566 CloudTrail events, every Authentication and Change field equal to raw, Change 21,544 of 21,554; `_time` equal to `eventTime` on every compact CloudTrail event; 18 of 18 Windows and 64 of 64 CloudTrail detection base searches; on 10.4.3 the same with the data models accelerated |
| 1.2.1 license usage with engine 1.1.180, from Splunk's `license_usage.log` | with the template records counted, 50.5% less than raw for 662 Windows Security events, 51.2% less for 7,649, and 53.2% less for 25,566 CloudTrail events |
| 1.2.1 field map with the Receiver's cap list, one Receiver and one cap file per map, Splunk 9.4.15, 10.4.3 and 10.6.0.5 and engine 1.1.180, by the README's steps | Windows Security and CloudTrail: events of templates not yet listed arrive whole; after `activate`, 8,311 of 8,311 Windows Security and 25,556 of 25,566 CloudTrail events arrive compact with their fields (the 10 CloudTrail lines of 65,535 characters or more arrive whole); on 10.4.3, a template first seen later arrives whole until the steps run again, and with a map's lookup emptied, `check` empties that map's list, events the Receiver compacts before it rereads the list (every 10 seconds) are kept and marked `tenx_unmapped`, and every later event of that source arrives whole, none lost |
| 1.1.7 unit tests | 397 passed, among them each of the 1.1.7 changes: the field extraction and the highlight in `tx`, unpadded date letters, epoch timestamps, and refreshing a stored template whose derived fields changed |
| 1.1.7 as packaged on Splunk 10.4.3, upgraded in place over 1.1.6; nine log shapes (Apache, Proxifier, Kubernetes JSON, Java with stack traces, key=value application logs, BSD syslog, CSV, Windows event text, and lines with `$`, `/`, `~`, quotes, Unicode, tabs, leading zeros, UUIDs and 8 KB values), each encoded by edge-10x 1.1.142 and indexed raw beside its compact form | every line expands back as it was; the fields of every single-line event equal Splunk's own on the raw line (21,804 events); 25 of 25 key=value field searches and 155 of 162 word, value, phrase, OR, NOT and wildcard searches return the raw lines exactly, the other 7 differing only where lines are grouped into one event or a number sits inside a timestamp; one run of the template load after the upgrade rewrites the records stored by 1.1.6 |
| 1.1.7 as packaged, fresh install on Splunk 9.4.15 and on 10.6.0.5; eight of the same log shapes | every line expands back as it was; fields equal Splunk's on 10,825 events; 11 of 11 field searches as raw; `status=600` on key=value text found; no search highlights every event; the risky-command check, the Search app, both stops, an unpadded syslog day and an epoch timestamp as on 10.4.3 |
| 1.1.7 AppInspect 4.3.1: default, cloud, future, private_victoria, private_classic | 0 errors, 0 failures |
| 1.1.6 unit tests | 386 passed, among them the parser of the words after `tx`: Splunk's precedence, `IN`, `TERM()`, `CASE()`, escaped quotes, and the cases that select every event in range |
| 1.1.6 as packaged, upgraded in place over 1.1.5's configuration on Splunk 10.4.3; the OpenTelemetry demo sample, 20,120 compact events, truth from the same lines indexed raw | 41 searches typed as `` `tx` <search> ``: 31 return the raw lines exactly, 8 differ only where lines are grouped into one event (a stack trace is one event), and an unquoted comma stops with its message; a time window after `tx` stops with its message and before it returns the window's 60 events of 60 |
| 1.1.6 `tx` contexts on Splunk 10.4.3 | passes Splunk's risky-command check (the one Dashboard Studio and search links apply); runs from the Search app; inside `append` and wrapped in another macro it expands every event in range with a warning and returns the same counts; a role with only the `search` capability, a scheduled search, and searches of 1, 10, 60 and 200 KB return the same counts |
| 1.1.6 as packaged, fresh install on Splunk 9.4.15 and on 10.6.0.5; the same 20,000 compact events and their 2,988 templates | the app loads as 1.1.6; `tx` returns 1,974, 688 and 468 for a word, a phrase and an OR, as on 10.4.3, with each event expanded to its original line; passes the risky-command check and runs from the Search app; a comma or a time modifier after `tx` stops with its message (9.4 shows it as an error with no events, 10.6 fails the search) |
| 1.1.6 AppInspect 4.3.1: default, cloud, future, private_victoria, private_classic | 0 errors, 0 failures |
| AppInspect 4.3.1: default, cloud, future, private_victoria, private_classic | 0 errors, 0 failures, 0 future failures |
| Splunkbase file standards: one root folder, no hidden or compiled files, no `local/` | met |
| 46 checks per version on a fresh install of 1.1.2: search matrix, saved search, refusal, both dashboards, the hook, the search bar, navigation, scheduled recompile | 46 of 46 on 9.4.15, 10.0.10, 10.2.7 and 10.4.3 |
| Long compact events on Splunk 10.4.3, 1.1.3 upgraded in place over 1.1.2: the OpenTelemetry demo sample, 3,723 compact events, 11 over 10,000 bytes, the longest 25,472, sent through the HEC event endpoint, the HEC raw endpoint and a file input | every event stored whole; 5,000 of 5,000 lines expand byte-identical on each path (1.1.2 on the raw endpoint and file input: 11 events cut at 10,000 bytes, 4,710 lines back) |
| 1.1.4 on Splunk 10.4.3, the E21 template set (2,991 templates) and 20,000 compact events: searchable copy written with `collect` as `stash` | 2,991 of 2,991 copies byte-identical to the 1.1.3 copy, one template per event, the longest 43,004 characters whole; `license_usage.log` shows 0 bytes for them while a control written the same way with an ordinary sourcetype is metered |
| 1.1.4 search through the new copy, fresh install and upgrade over 1.1.3 copies | the same template hashes for 10 of 10 terms; `tenxsearch` equals the expanded truth on 6 of 6 searches (error 438, cartstore 1,974, accounting 75, "connection refused" 217, kafka 3,728, NOT bootstrap 19,992) |
| 1.1.4 hash conflict: a second, different template sent under a hash 3,916 events use | key marked `hash-conflict`, all 3,916 events left compact with `tenx_expand_refused`, the other 16,084 expand; the same template sent again marks nothing (0 of 2,991) |
| 1.1.4 on Splunk 9.4.15: 1.1.3 from Splunkbase (sha256 fe0e2ba2...) installed and filled, then upgraded in place to 1.1.4 | re-sending all 2,991 templates marks none; the same template hashes for 6 of 6 terms; `tenxsearch` equals the expanded truth on 3 of 3 (error 438, cartstore 1,974, NOT bootstrap 19,992) |
| 1.1.4 on Splunk 9.4.15, fresh install | 2,991 of 2,991 copies written as `stash`, byte-identical to the 1.1.3 copy, one template per event, longest 43,004 characters; 0 bytes metered for them while a control with an ordinary sourcetype is metered; a conflicting template leaves its 3,916 events compact with `hash-conflict` |
| 1.1.4 on Splunk 10.4.3 through the Receiver, 20,000 Kubernetes records of the OpenTelemetry demo, Fluent Bit and Fluentd configured as in the setup guide | every compact event carries the Kubernetes metadata as indexed fields; with Fluentd, 2,581 templates for 2,581 event hashes; all 12,868 compact events expand, 19,974 of 20,000 lines byte-identical, the other 26 being empty messages the Receiver does not return; licence meter 1,427,624 bytes against 3,479,139 for the same records sent message-as-event with the metadata as fields |
| 1.1.4 `tx` on Splunk 10.4.3, the same 20,000 events | equals the expanded truth on 17 of 17 searches, among them a quoted phrase with `NOT` and a parenthesised group, quoted field values, a subsearch and a time modifier, and equals `tenxsearch` on the 9 run through both; a phrase containing an escaped quote is refused by both commands; `\| tx` with no search fails with a message |
| 1.1.4 Recompile all managed alerts on Splunk 10.4.3: one alert saved as `\| tx ... \| stats count`, one as `\| tenxsearch ... \| stats count` | both converted to native SPL that ends in `\| stats count`, each returning 217, the expanded truth |
| 1.1.4 on Splunk 10.6.0.5, fresh install: the E21 template set and 20,000 compact events through the HEC event endpoint, truth from the same events decoded by the engine | 2,991 of 2,991 copies written as `stash`, one template per event, longest 43,004 characters; 0 bytes metered for them while a control written the same way with an ordinary sourcetype is metered (445,251 bytes); `tx`, `tenxsearch` and the truth agree on 12 of 12 searches, among them a phrase with `NOT`, a parenthesised group, a field value, a time modifier and a subsearch; `\| tx` with no search and an escaped quote are refused with a message; a conflicting template leaves its 3,916 events compact with `hash-conflict`, the other 16,084 expand; `tests/live_endpoints.py` 3 of 3; Recompile all managed alerts converts a `\| tx` and a `\| tenxsearch` alert to native SPL ending in `\| stats count`, each returning 217, the truth |
| 1.1.5 event time on Splunk 9.4.15, 10.4.3 and 10.6.0.5, each a fresh install: the OpenTelemetry demo sample, 157,228 compact events from engine 1.1.139, truth from Splunk's own timestamp extraction on the same lines indexed raw | the same on each version: of the 134,668 events whose original line carries a timestamp Splunk recognizes, 134,340 get that time as `_time` to the second and 133,658 to the millisecond (1.1.4: 0); the other 328 are lines without a full date (glog carries no year, three lines only a time of day) and three lines where Splunk reads a number as a time; events without a timestamp keep their index time; no field added to the index |
| 1.1.5 licence meter on Splunk 10.4.3: the E21 run (log-10x/benchmarks `splunk-license/`), the OpenTelemetry demo sample through a Universal Forwarder, engine 1.1.139 | compact events metered 74,338,244 bytes, exactly their raw text, with the event time set; licence-metered reduction 63.91% |
| 1.1.5 timestamp rendering on Splunk 9.4.15, 10.4.3 and 10.6.0.5: 10,708 events at 2,677 instants, every ten minutes for 14 hours either side of the 2026 daylight-saving transitions plus every six hours through 2026, four timestamp formats, viewers in UTC, America/New_York, Europe/London, Australia/Sydney, Pacific/Chatham, America/Adak, Asia/Kolkata and Etc/GMT-4 | every line the UTC text in every zone on each version (1.1.4, the same on each: an hour off at 54 instants for New York, 126 for Sydney, 160 for Chatham, 114 for Adak and 6 for London, and the viewer's offset printed for a zone in the format) |
| 1.1.4 on Splunk 10.6.0.5: 1.1.3 from Splunkbase (sha256 fe0e2ba2...) installed and filled, then upgraded in place to 1.1.4 | re-sending all 2,991 templates marks none; 6 of 6 terms give the same count through `tenxsearch` on 1.1.3 and through `tx` and `tenxsearch` on 1.1.4, equal to the truth |
| 1.1.4 as packaged, with the `tx` examples naming the compact sourcetype, on Splunk 10.6.0.5, fresh install | the search assistant shows `\| tx index=app_logs sourcetype=tenx_encoded "connection refused" NOT retry`, and `\| tx` with no search names the same form; 2,991 templates in the KV, 2,991 `stash` copies; `tx`, `tenxsearch` and the truth agree on 6 of 6 searches; AppInspect 4.3.1: 0 failures and 0 errors on the default, cloud, future, private_app, private_classic and private_victoria tag sets, the same results as the package before the change |
| Unit tests, Python 3.9 and 3.13 | 327 pass |

Warnings AppInspect reports, none blocking: SplunkJS telemetry notice, Python 2/3 notice,
`collections.conf` present, `check_for_updates` set for a published app, Splunk SDK 2.1.1,
and the IPv4 address of the README's `TERM()` example.
The SDK is pinned to 2.x because 3.x does not run on Splunk 9.4.

## Build the package

From the repository root:

```sh
rm -rf /tmp/sbpkg && mkdir -p /tmp/sbpkg
rsync -a --exclude 'local/' --exclude '__pycache__/' --exclude '*.pyc' --exclude '*.pyo' --exclude '.*' \
  tenx-for-splunk/ /tmp/sbpkg/tenx-for-splunk/
cd /tmp/sbpkg && COPYFILE_DISABLE=1 tar --format ustar -czf tenx-for-splunk-1.3.1.tar.gz tenx-for-splunk
```

## Submitting

1. Log in to Splunkbase with the company account that will own the listing, select
   **Submit an app**, and accept the Splunk Developer Agreement.
2. Fill in each section from this file, upload the package, and wait for AppInspect.
3. Add editors from the Editors page.
4. Publish.

Splunk permits press releases about a Splunkbase app only for formal Splunk partners.
