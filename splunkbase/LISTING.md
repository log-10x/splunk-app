# Splunkbase listing: Log10x App

This file is the source of the Splunkbase listing: each section below is one part of the
Splunkbase submission form, in the order the form asks for it, and each quoted block is the text
of one form field, pasted as written. The package is built from `tenx-for-splunk/` with the
command under [For the submitter](#for-the-submitter).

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

> Log10x compacts events before they reach Splunk, and this app expands them at search time, so license usage drops, and compaction filters or samples nothing.
>
> Measured with Splunk's license_usage.log, against the same events indexed unchanged: 81% fewer bytes for Windows Security in classic format and 57% fewer for FortiGate traffic (Boss of the SOC v1), and 64% fewer for application logs (OpenTelemetry demo).
>
> Searching: with compact events indexed under their original sourcetype, which takes the Receiver's field list for the source and one props.conf line where the events are parsed, CIM data models read Windows Security and FortiGate events without a macro. Searches that read the event text add one macro, tx, and run on the rebuilt lines; they take longer than on raw events.
>
> Installing: the Log10x Receiver runs next to the log forwarder and is free on up to 10 nodes. This app goes on the search heads and the indexers or heavy forwarders, and is open source under the MIT License.
>
> Method, search timings and limits are under Details.

**Short description**

> Log10x compacts events before they reach Splunk and this app expands them at search time, so license usage drops, and compaction filters or samples nothing.

**Details**

> **How it works**
>
> A log line as an application writes it:
>
> ```
> 2024-01-15T10:30:45.123Z INFO [main] com.example.Service - Processing request for user john_doe with transaction id TX-789012
> ```
>
> What Splunk receives and indexes:
>
> ```
> ~abc123def,1705314645123,john_doe,TX-789012
> ```
>
> `~abc123def` stands for the text every line of this kind repeats. Log10x calls that text a template. Each template is sent to Splunk once after a Receiver start and stored in its own index, and the app uses it to rebuild the original line at search time.
>
> **Measured license bytes**
>
> Compact events plus their template records, against the same events indexed raw, as counted by Splunk's license_usage.log.
>
> - **Windows Security, classic format: 81% fewer.** 114.0 MB against 600.0 MB, Boss of the SOC v1.
> - **FortiGate traffic: 57% fewer.** 260.6 MB against 600.0 MB, Boss of the SOC v1.
> - **Application logs: 64% fewer.** 77.5 MB against 214.8 MB, OpenTelemetry demo.
> - **Windows Security, XML: 59% fewer.** 4.4 MB against 10.7 MB, counted on the text sent to the HTTP Event Collector.
> - **Where it saves less.** A source full of distinct file paths, registry keys or URLs keeps producing new templates. On one Windows Security XML set, template records reached 9% of the raw bytes and were still rising.
> - **Disk use can rise.** With fields attached for the data models, FortiGate traffic took 214 MB in hot buckets against 137 MB raw.
>
> **Searching**
>
> - **The `tx` macro, for any search.** Added after the index and time terms. The rest of the search runs on the rebuilt lines, with the sourcetype's add-on fields.
>
>   ```
>   index=myindex earliest=-4h `tx` "payment failed" NOT retry status=500 | stats count by host
>   ```
>
> - **CIM data models, no macro.** Windows Security on Authentication, Change and Endpoint Processes, and FortiGate on Network_Traffic, returned the same results as on the raw events.
> - **Fields indexed by the Receiver, no macro.** Fields the Receiver attaches as indexed fields, such as EventCode, are searched directly. `EventCode=4670` over 559,673 classic Windows events took 0.48 s, against 0.60 s on raw, medians of five runs after a warm-up on Splunk Cloud Platform 10.8.0.2.
> - **Classic dashboards saved in this app.** A panel whose search names, in a plain `sourcetype=` or `source=` term, the sourcetype or source its compact events are indexed under needs no edit. A panel that reads compact events without naming it shows a message saying what to write.
> - **Searches left unchanged.** A saved search or alert that reads the event text and is not changed to use `tx` still runs and matches less, with no error. `bin/tenx_search_report.py` lists the ones to change before a source is moved.
> - **Speed with a search word.** `tx` rebuilds the lines it reads. One rare word across 1,120,630 FortiGate events took 2.3 s against 0.17 s raw.
> - **Speed with no search word.** Every event in the time range is rebuilt: 292 s against 1.5 s raw on the same events.
>
> **Installing**
>
> - **Receiver.** A container (`log10x/edge-10x`) on the forwarder's host: beside Fluent Bit or Fluentd, beside a heavy forwarder, or writing files that a Universal Forwarder reads.
> - **This app.** On the search heads and on the indexers or heavy forwarders that parse the events.
> - **Splunk setup.** One index (`tenx_dml`), one macro, and one token where events arrive through the HTTP Event Collector.
> - **For data models.** The Receiver's field list for the source, one `props.conf` line, and the compact index in the CIM index macros.
> - **Versions.** Splunk Enterprise 9.4 through 10.6 and Splunk Cloud Platform 10.7 and 10.8. Release 1.3.15 was checked on Splunk Enterprise 10.6.2.5, and earlier 1.3 releases on the others.
> - **Index-time masking.** SEDCMD and other index-time masks do not act on compact events. A source that needs one runs its Receiver beside a heavy forwarder, which masks first.
> - **New kinds of lines.** The template of a line not seen before is stored by the next Consume KV run, every five minutes, and reaches the indexers of a distributed deployment about a minute later. Until it is stored, its events stay compact and its words do not select them. The Consume KV run that stores it starts the recompile of compiled alerts, which find its events from their first run after that recompile and the knowledge bundle, or after the next scheduled recompile, within 15 minutes, when that start fails. A compiled alert whose time range is at most its schedule interval can run before the template is stored and miss that template's events in its range.
>
> **Price and removal**
>
> - The app is open source under the MIT License and makes no outbound calls.
> - The Receiver is free on up to 10 nodes with no license token, and priced per node: https://www.log10x.com/pricing
> - Indexed events stay readable with the app alone, without a Receiver, as long as the `tenx_dml` index is kept as long as the events.
>
> Full setup, limits and measurement tables: https://github.com/log-10x/splunk-app/tree/main/tenx-for-splunk

**Installation**

> 1. **Choose where the Receiver runs.** Beside Fluent Bit or Fluentd, which sends to the HTTP Event Collector. A source that depends on a heavy forwarder's index-time masks, `nullQueue` filters or index routing runs the Receiver beside that heavy forwarder instead, which applies those rules before compaction and needs no HTTP Event Collector token ([how](https://github.com/log-10x/splunk-app/tree/main/tenx-for-splunk#receiver-beside-a-heavy-forwarder)).
> 2. **Install the app** on the search heads and on the instances that parse compact events, then restart Splunk.
> 3. **Create the index and token.** An index named `tenx_dml` for templates. On the HTTP Event Collector route, one token whose allowed indexes include `tenx_dml` and the index for compact events. The forwarder sets each event's index and sourcetype:
>    - templates: sourcetype `tenx_dml_raw_json`, index `tenx_dml`
>    - compact events: sourcetype `tenx_encoded`, the index for compact events
> 4. **Deploy the Receiver** ([guide](https://doc.log10x.com/apps/receiver/deploy/)) in the chosen arrangement, started with the arguments `receiverOptimize true`, `varMaxRecurIndexes 0`, `timestampZone UTC`, `timestampMaxPerObject 1` and `groupJoinLines false`.
> 5. **Set the `tenx-events` macro** to the compact index, under Settings > Advanced search > Search macros:
>
>    ```
>    index=my_compact_index (sourcetype::tenx_encoded OR tenx_sourcetype::*)
>    ```
>
>    Every `tx` search and the Overview and Health pages start from this macro. `tenx_sourcetype::*` finds compact events indexed under their original sourcetype.
> 6. **Load earlier templates.** Only where templates were indexed before the app was installed, run once as an admin:
>
>    ```
>    | makeresults | sendalert tenx_dml_to_kv param.from=0
>    ```
>
> After an app upgrade, restart Splunk so Splunk Web serves the updated dashboard script.
>
> Step-by-step guide: https://doc.log10x.com/apps/receiver/compact/splunk/

**Troubleshooting**

> - **Overview and Health show zero events.** Set the `tenx-events` macro to the compact index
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
>   `| makeresults | sendalert tenx_dml_to_kv param.from=0`.
> - **An event stays compact and carries `tenx_expand_refused`.** Its template cannot be
>   expanded exactly. `back-reference` means the Receiver needs `varMaxRecurIndexes: 0`;
>   `multiple-timestamps` means it needs `maxPerObject: 1`.
> - **Behavior unchanged after an upgrade.** Restart Splunk so Splunk Web serves the new
>   dashboard script.

**Categories**: DevOps; IT Operations; Security, Fraud & Compliance

## Media

Upload in this order, from `splunkbase/screenshots/`; Splunkbase takes up to five images at 1200 by
900 and no captions. They were taken on Splunk Cloud Platform 10.7 against 2.3 million compact
Windows Security and FortiGate events.

1. `1_overview.png`: Overview, compact events per index and source type
2. `2_health.png`: Health, the checks from compact events arriving to compact events expanding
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
| Version | 1.3.15, read from the package |
| Splunk platform compatibility | 9.4, 10.0, 10.2, 10.4, 10.6, 10.7, 10.8 |
| CIM | 8.8.0 (Splunk Enterprise 10.4.3, Splunk Cloud Platform 10.7) and 8.9.0 (Splunk Cloud Platform 10.8) |
| Log10x Receiver | 1.1.181 through 1.1.183 |

Checked on each platform line:

| Platform | Checked |
|---|---|
| Splunk Enterprise 9.4.15, 10.0.12, 10.2.9, 10.4.3 and 10.6.0.5 | Fresh installs of 1.3.0 |
| Splunk Enterprise 9.4.18 and 10.6.2.5 | Fresh installs of 1.3.2; on 10.6.2.5, 1.3.13 and 1.3.14, and 1.3.15 as an upgrade install over 1.3.14; the runs in the checks below |
| Splunk Cloud Platform 10.7.0.5 | Upgrade installs of 1.3.2 over 1.3.1 and of 1.3.4 over 1.3.2; the data-model and `tx` run in the checks below |
| Splunk Cloud Platform 10.8.0.2 | 1.3.5, 1.3.6, 1.3.8, 1.3.9, 1.3.10, 1.3.12 and 1.3.14; the runs in the checks below |

Splunk ships on-premises releases every other minor; the odd minors, such as 10.7, run only on
Splunk Cloud Platform.

**Release notes**

Paste the block for the version being uploaded. Splunkbase keeps notes per release.

1.3.15:

> - The wide Windows Security XML field list, `profiles/windows-security-xml-wide.yaml`, has 130 entries. It attaches the four `Subject` fields of event 1102 from the event's `UserData` element; the `System` elements and attributes that the Windows add-on reads into fields of the same name, `Level`, `EventRecordID`, `Version`, `Opcode`, `Guid`, `SystemTime`, `ActivityID`, `ThreadID` and `UserID`; and `CommandLine`, `NewProcessId` and `ParentProcessName` under their own names.
> - The wide FortiGate field list, `profiles/fortigate-wide.yaml`, has 82 entries: the shipped `fortigate` profile without `eventtype`, the keys of FortiGate IPS and antivirus events that the shipped profile does not attach, and the further keys that the Fortinet FortiGate add-on 1.6.10 reads on `fortigate_utm` events.
> - For a FortiGate event the Receiver sends as text, the Fluent Bit filters in the README give `tenx_sourcetype` from the first `type=` in the line that names `traffic`, `utm`, `event` or `anomaly`, as the add-on's `force_sourcetype_fortigate` does.
> - The app's saved searches, the `tenx_dml_refused` collection and its lookup `tenx-dml-refused-lookup` are read by the admin and sc_admin roles alone.
> - Overview shows event text sizes in millions, or billions, of characters.
> - On compact Sysmon events, the source `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`, the app gives `MD5`, `SHA1`, `SHA256` and `IMPHASH` from the attached `Hashes`, else from `Hash`, with the Sysmon add-on's regex for each, and `EventType` from the indexed field a search reads as `extracted_EventType`. A raw event keeps its own values.

1.3.14:

> - Rebuild Field Replay counts the indexed field names over the compact events indexed since its last recorded count, and reads the lexicons of the buckets that hold events of the last 7 days. `| tenxreplay full=true` counts over every compact event and reads every bucket.
> - The check each Rebuild Field Replay run starts with reads the newest event of each sender in searches whose time range covers those seconds alone.
> - Recompile Compiled Alerts compares each compiled or restored search with the search its app ships, read from the app's `default/savedsearches.conf`, and compiles the new text when the app ships one.

1.3.13:

> - On Windows Security XML events, the source `XmlWinEventLog:Security`, the app writes `dest`, `dest_ip`, `src_ip`, `app`, `rule` and `dest_port` as indexed fields of each compact event while it is parsed, from the fields the Receiver attaches, on the event codes where the Windows add-on reads them from the event text. Searched as typed and through `tx`, these fields of a compact event equal the raw event's when the Receiver attaches their source fields.
> - The wide Windows Security XML field list, `profiles/windows-security-xml-wide.yaml`, attaches the 13 fields of the network events and of event 4798 that these rules read, 114 entries.
> - The rule applies to compact events indexed after the app is upgraded.

1.3.12:

> - Compile Scheduled Searches compiles a search only when it can read compact events. A run skips the saved searches of the apps that ship with Splunk, and a search that names only indexes or sourcetypes without compact events, such as `index=_internal`. The row of a skipped search names the rule, and Health does not list it.
> - A saved search shared with its app or with every app is compiled, restored and recompiled as that shared search, and a private search as its owner's.
> - A search that opens with a generating command, such as `tstats`, and filters with `search` later in its pipeline is left as written.
> - The saved search Template Store Integrity runs daily at 04:23 over all time, as an alert that triggers when a run returns a row.
> - A compile that cannot complete shows one sentence, and the detail is in the app's log.
> - The saved search Keep Template Answers ships unscheduled. A `tx` search by admin or sc_admin keeps the answer for each word it reads.

1.3.10:

> - The saved search Compile Scheduled Searches, once scheduled, compiles the scheduled, enabled saved searches of every app in the app each lives in. Each search as written is kept in `tenx_original_search`, and Recompile Compiled Alerts keeps the compiled search current. It ships unscheduled.
> - The pass writes a compile that is clean, or flagged only for its cost or for field conditions the field replay serves. Health lists the searches it left as written.
> - `| tenxcompile restore=all` puts back every search the pass compiled, and `restore=<name>` one of them.
> - The calculated field `tenx_hint`, shared with every app and evaluated on events of every source, says how to read the text of an event that carries `tenx_sourcetype`, as a compact event does, and is not set on any other event. `tx` and the compiled searches remove the field from the events they expand.

1.3.9:

> - The compile endpoint `/tenx-alert` reads a search's macros in the search's own app, and compiles a search that reaches its events through a source macro.
> - A compiled search is written to the saved search in its own app and for its owner, named by the request path or by the `app` and `owner` arguments.
> - Recompile Compiled Alerts covers the compiled alerts of every app, each written in its own app.
> - A field filter written over several lines, with a comment among its terms, or with an unquoted value holding a backslash is compiled.
> - A subsearch and a `map` search that read compact events are compiled with the search that holds them.
> - A source defined by an event type is compiled where the field replay is built.

1.3.8:

> - On upgrade, set the `tenx-events` macro to the compact index, as in installation step 5. As shipped it names no index, so it finds compact events in the indexes a role searches by default.
> - Overview's volume saved and reduction count the template records indexed in the range; its rows give the reduction of the event text.
> - An Overview row opens a search of the 15 minutes up to the source's newest event in the range, through `tx` for `tenx_encoded`.
> - The search report takes the fields the Receiver attaches to each sourcetype, with `--attached-field` or `--attached-fields-file`, and gives a field search over events indexed under their original sourcetype `runs as typed` or `check by hand`.
> - On classic Windows Security events, the app's `src_nt_domain` and `src_subject_security_id` extractions read the fields indexed with a compact event and add nothing to a raw event.
> - The app's template store, lookup, shared macros and props give write access to admin and sc_admin.
> - The package installs on search heads, indexers and heavy forwarders; a Universal Forwarder takes no part of it.
> - A template record is stored only when its text gives its hash; the first text stored under a hash stays; refused records are listed. The saved search Template Store Integrity compares the template text of each stored record with the indexed template records, and Template Store Writes lists each write to the store with its user.
> - Calls to splunkd follow the certificate settings in server.conf.
> - The app writes no event into any index.
> - The Windows Security props settings name only transforms the app defines.
> - The dashboard hook routes the panel searches of this app's classic dashboards, except Overview and Health, and leaves a search that calls `tx` unchanged.
> - Keep Template Answers keeps the `tx` prefilter's template answers current for the words every role searches, and searches by admin and sc_admin use them. The words it reads from `tx` searches, and the answers kept for them, are stored where only admin and sc_admin read them.
> - Recompile Compiled Alerts skips a pass when nothing it reads changed, runs one pass at a time, and starts after a Consume KV run that stores a new template.
> - A confirmed review carries to recompiles of the same search; a new review reason waits for confirmation.
> - On a new install, the field replay rebuilds over every index time once and records the rebuild.
> - Health compares the template store with the template index when check 7 is chosen, reads only the Consume KV record, and says for each record not stored whether its hash has a stored text.
> - The search report tells compact events indexed as `tenx_encoded` apart from those indexed under their original sourcetype.
> - The Alerts page button reads "Confirm and save".
> - The documentation adds Splunk licence terms, setup by Splunk pricing type, search cost by source setup, index size by field profile, a `collect` search that re-expands history to raw events, index-time rules on compact events, and measurements at 559,673 and 1,120,630 events on Splunk Cloud Platform.

1.3.5:

> - While the field replay records no original sourcetype, as on a new install, its rebuild reads the compact events of every index time, through `tstats` and a sample of the most recent, so `tx` gives the add-on fields of events indexed before the install too.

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
> - Requires the Log10x Receiver at release 1.1.181 or later and Splunk Enterprise 9.4 through 10.6. After upgrading the app, restart Splunk.

## Checks run on this package

The 1.3.15 unit tests ran on this release's code from the repository. The offline template hash check
ran on the 1.3.8 code, and no later release changes the files it runs. AppInspect ran offline on the
1.3.15 package itself. Release 1.3.15 was installed on Splunk Enterprise 10.6.2.5 alone; the Splunk
Cloud Platform rows ran on earlier releases. Each other row names the package it ran on.

| Check | Result |
|---|---|
| 1.3.15 unit tests | 3,464 passed |
| 1.3.15 AppInspect 4.4.0, offline, on the 1.3.15 package: `--mode precert --included-tags cloud` | 0 errors, 0 failures, 0 future failures; 5 warnings, 134 successes |
| 1.3.15 on Splunk Enterprise 10.6.2.5, one node with 16 vCPU, installed over 1.3.14, with the access as shipped: an account holding only the `user` role, beside admin, listing and dispatching the app's saved searches, reading `tenx-dml-refused-lookup` and the template lookup, running ``index=<compact index> `tx` \| stats count`` over all time on an index of 13.4 million compact events, and running the 25 panel searches of the app's dashboards; the scheduled searches after the install | for the `user` account, the app's saved searches are not listed and cannot be dispatched (HTTP 404); `tenx-dml-refused-lookup` is refused to it and read by admin; it reads the template lookup, 1,674 rows; the `tx` count is the same for it as for admin; it runs 23 of the 25 panel searches and is refused the 2 that read admin-only objects; Consume KV, Rebuild Field Replay, Rebuild Field Replay When New, Recompile Compiled Alerts and Template Store Integrity each ran under the scheduler with status success |
| 1.3.15 on Splunk Enterprise 10.6.2.5, one node with 16 vCPU, 13,442,424 events a side (classic Windows and FortiGate traffic), raw and compact: the fifteen-search mix with 1, 4 and 8 searches in flight, 3 passes per side at each, sides alternating | 270 jobs, none errored, refused or queued; every search returned the same events and results on both sides at each level; compact to raw, median wall time 0.572, 0.608 and 0.605, box CPU 0.617, 0.627 and 0.649; the two rare words through `tx` took longer on compact at each level (https://github.com/log-10x/splunk-app/blob/main/tenx-for-splunk/README.md#measured-with-searches-in-parallel-on-splunk-enterprise) |
| 1.3.15 on Splunk Enterprise 10.6.2.5, one node with 16 vCPU, with CIM 8.8.0, the Windows add-on 12.0.0 and the FortiGate add-on 1.6.10: the Authentication, Change and Network_Traffic data models each accelerated from empty on the raw index and then on the compact index, 4,477,384 classic Windows Security and 8,965,040 FortiGate traffic events a side, events of 2016 with the acceleration range set back to cover them and the acceleration run every minute; eight searches per model, `summariesonly=true` and `false` | 102 comparisons, every result set equal compact against raw and `summariesonly=true` against `false`; build 104.0 s raw and 124.7 s compact for Authentication, 311.0 s and 290.3 s for Change, 290.3 s and 269.6 s for Network_Traffic; summary bytes per event 203.6 and 203.6, 52.8 and 52.8, 80.2 and 60.0 (https://github.com/log-10x/splunk-app/blob/main/tenx-for-splunk/README.md#sources-and-routes) |
| 1.3.15 on Splunk Enterprise 10.6.2.5, one host: the Receiver beside a heavy forwarder, a second Splunk Enterprise 10.6.2.5 instance with the app's `_indexers` package, Receiver 1.1.183 and Fluent Bit 5.1.5, with a `SEDCMD` IPv4 mask, a `nullQueue` filter and an index route on each of two test sourcetypes; 2,000 Windows Security XML events and 1,000 application lines, forwarded raw in one arm and through the Receiver in the other | 1,900 of 1,900 Windows and 850 of 850 application compact events return the raw arm's text through `tx`; no unmasked address in any compact event, attached field, template record, stored template or index lexicon; the 100 and 150 filtered events in neither arm; every event in the same index, with the same host and source, in both arms (https://github.com/log-10x/splunk-app/blob/main/tenx-for-splunk/README.md#receiver-beside-a-heavy-forwarder) |
| 1.3.15 on Splunk Enterprise 10.6.2.5, with no Sysmon add-on installed: 86 Sysmon events in XML, loaded compact with `Hashes` attached; the `MD5`, `SHA1`, `SHA256`, `IMPHASH` and `EventType` a search returns for each compact event, as typed, against the first match of each rule's regex in the raw event's text | `MD5` on 77 of 77 events, `SHA256` on 77 of 77, `IMPHASH` on 66 of 66 and `EventType` on 1 of 1 are equal, and no event has `SHA1`; `MD5=<value>` returns 6 events and `NOT MD5=*` 9, as on the raw text; 5 raw events of the same source, with no `tenx_sourcetype`, get none of the four hash fields from the app |
| 1.3.14 on Splunk Enterprise 10.6.2.5, one node, with 13,442,424 compact events in two indexes, 4,477,384 classic Windows events and 8,965,040 FortiGate traffic events: `\| tenxreplay full=true`, a rebuild after it, and two runs of Rebuild Field Replay as scheduled, with the jobs each started read from `_audit` | The four runs wrote the same replay macros; 168.51 s for the full count, 144.47 s for the rebuild, 128.39 s for a scheduled run that found nothing changed, whose 285 sender searches scanned 13,422 events (https://github.com/log-10x/splunk-app/blob/main/tenx-for-splunk/README.md#background-searches) |
| 1.3.14 on the same machine: the 475 Windows Security XML events of the next row, loaded again | 475 of 475 compact events equal to their raw events on all 12 fields as typed, and 475 of 475 through `tx` |
| 1.3.13 on Splunk Enterprise 10.6.2.5, one node, with CIM 8.8.0 and the Windows add-on 12.0.0: 475 Windows Security XML events of event codes 4624, 4634, 4656, 4658, 4670, 4672, 4673, 4688, 4689, 4690, 4703, 4798, 4957, 5152, 5156 and 5158, indexed raw in one index and compact with the wide field list without its 4 event 1102 fields (114 entries) in another; each event's `dest`, `src`, `user`, `action`, `dest_port`, `src_port`, `process_path`, `dest_ip`, `src_ip`, `app`, `rule` and `protocol_version`, searched as typed and through `tx`; `EventCode=5156 dest="10.0.1.12"` and `tstats` over the indexed `dest`; the bytes `license_usage.log` records for each index | 475 of 475 compact events equal to their raw events on all 12 fields as typed, and 475 of 475 through `tx`; `EventCode=5156 dest="10.0.1.12"` returns 58 events on each index, and `tstats` counts 58; licence bytes equal the event text sent, 562,876 raw, 137,026 compact and 94,651 of template records (https://github.com/log-10x/splunk-app/blob/main/tenx-for-splunk/README.md#fields-the-add-on-reads-from-the-xml-text) |
| 1.3.12 on Splunk Cloud Platform 10.8.0.2, one node, with CIM 8.9.0 and the Windows add-on 12.0.0: three indexes of raw Windows Security events, 199,464 XML events and the 382 XML events of Splunk's attack_data samples under `XmlWinEventLog:Security` and 559,673 classic events under `WinEventLog:Security`, each read once without the app installed and once with 1.3.12: every event's `EventCode` and 15 CIM fields, and the Authentication, Change and Endpoint.Processes data models through `tstats` | 12 of 12 equal: on each index, the events, distinct rows and row digest of the fields (199,464, 382 and 559,673 events) and of each data model's rows (https://github.com/log-10x/splunk-app/blob/main/tenx-for-splunk/README.md#sources-and-routes) |
| 1.3.12 on Splunk Cloud Platform 10.8.0.2, one node, with CIM 8.9.0 and the Windows add-on 12.0.0: the 87 detections and the events of the 1.3.9 row with the wide field list, saved as scheduled searches of sc_admin shared at app level, 44 in the `search` app and 43 in `Splunk_SA_CIM`, their macros shared with every app; the Compile Scheduled Searches saved search as shipped, dispatched once through REST, then `\| tenxcompile restore=all` | the job ran as `splunk-system-user`; the pass, which decides from the compile alone, compiled the 72 detections whose leading search reads the `wineventlog_security` macro, 70 of which return the raw index's rows as typed in the 1.3.9 row, and left the 15 `tstats` detections as typed; equal to the raw index's rows: 86 of 87, 71 compiled and 15 as typed, the other the `transaction` search of the 1.3.9 row; 72 of 72 compiled searches written to the shared saved search itself with the text as typed kept, each equal to sc_admin's compile of the same detection through `/tenx-alert`; the 25 saved searches of three apps that ship with Splunk skipped, and none of the 274 saved searches sc_admin read on the stack before the run compiled or changed; the pass returned 112 rows in 6.087 s, and the restore put back 72 of 72 in 4.393 s (https://github.com/log-10x/splunk-app/blob/main/tenx-for-splunk/README.md#detections-compiled-in-one-pass) |
| 1.3.10 on Splunk Cloud Platform 10.8.0.2, one node, with CIM 8.9.0 and the Windows add-on 12.0.0: the 87 detections and the events of the 1.3.9 row, saved as scheduled searches of sc_admin in the `search` app, compiled by one run of `\| tenxcompile`, the pass of Compile Scheduled Searches, limited to those searches, and put back by `\| tenxcompile restore=all` | equal to the raw index's rows: 86 of 87 with the wide field list, 71 compiled and 15 as typed, and 76 of 87 with the shipped field list, 61 compiled and 15 as typed, the other 11 as in the 1.3.9 row; with the wide and the shipped list in that order, the pass took the 87 in 7.214 s and 8.728 s and wrote 72 of 72 compiled searches with the text as typed kept, and the restore put back 72 of 72 in 5.384 s and 5.652 s (https://github.com/log-10x/splunk-app/blob/main/tenx-for-splunk/README.md#detections-compiled-in-one-pass) |
| 1.3.9 on Splunk Cloud Platform 10.8.0.2, one node, with CIM 8.9.0 and the Windows add-on 12.0.0: 87 Windows Security detections of Splunk's security_content, each run as typed on the compact events and, where its rows differed from the raw index's, sent as written to `/tenx-alert`, over the 382 Windows Security XML events of Splunk's attack_data samples, indexed raw in one index and compact under `XmlWinEventLog` in another | equal to the raw index's rows: 86 of 87 with the wide field list, 85 as typed and 1 compiled, and 76 of 87 with the shipped field list, 24 as typed and 52 compiled; 10 of the other 11 with the shipped list differ only by the carriage returns Fluent Bit's `tail` input removed, and the one other difference with each list is a search ending in `transaction`, whose compiled search returns the same 3 rows with fields the raw rows do not carry (https://github.com/log-10x/splunk-app/blob/main/tenx-for-splunk/README.md#detections-on-compact-events) |
| 1.3.8 as packaged on Splunk Cloud Platform 10.8.0.2, one node, installed on a stack whose indexes held the sets below and whose template store was empty | installed version 1.3.8; every shipped setting, view and access rule read back through REST equals the package, with the template answer cache readable by admin and sc_admin only; the first Consume KV run after the install read the 14,743 template records in the index and stored 7,325 templates in 9.7 s; the template hash check passes on 500 of 500 sampled stored records; Template Store Integrity returns no row; on each of the 10 indexes holding compact events, over its latest 20,000 events or fewer (468 to 24,688), `tx` returns as many events as the typed search and leaves none compact; of two Recompile Compiled Alerts runs started at once, one compiled and one ended as busy; no ERROR line in the app's logs, or in `splunkd.log` naming the app, after the install |
| 1.3.5 with Receiver 1.1.183 on Splunk Cloud Platform 10.8.0.2, one node: 8,311 Windows Security events in XML and 197,430 OpenTelemetry demo lines, each sent raw and compact through the HTTP Event Collector, and 199,464 Windows events made of the 8,311 copied 24 times, compact under `XmlWinEventLog` with the Receiver's Windows XML field profile | every event indexed on each side (8,311, 197,430 and 199,464); 5,244 of 5,244 templates stored; through `tx`, every compact event expanded, none refused; the 199,464 profile events indexed as `XmlWinEventLog` with `EventCode` indexed on every one |
| 1.3.5 licence bytes with Receiver 1.1.183, from the event text sent to the HTTP Event Collector, template records counted | Windows Security in XML, 8,311 events: 10,744,067 bytes raw against 1,983,272 compact plus 2,404,772 of template records, 59.2% less; OpenTelemetry demo, 197,430 events: 214,841,731 against 74,802,265 plus 2,889,931, 63.8% less |
| Template hash check, run offline with this release's code on the template records Receiver 1.1.183 indexed on Splunk Cloud Platform 10.8.0.2 in the runs above, and the searches of Template Store Integrity and Template Store Writes run on that stack | the template hash Consume KV computes equals the Receiver's on 9,004 of 9,004 indexed template records and 5,244 of 5,244 stored; Template Store Integrity returns no row; Template Store Writes lists each batch write of Consume KV with its user, record and status 200 |
| 1.3.6 on Splunk Cloud Platform 10.8.0.2, one node, with the sets above: the jobs each search started, from `_audit`; events and bytes each job read; index size from `dbinspect`; a compiled alert with no keyword; the template store | `EventCode=4670` over 559,673 classic Windows events, in one run: 415.1 s through `tx`, 0.7 s typed and 1.3 s raw, reading 559,673 events and 112,621,574 bytes through `tx`, 2,673 events and 568,576 bytes typed and 2,673 events and 2,244,064 bytes raw; a `tx` field search started the search and three subsearch jobs; one Rebuild Field Replay run started 23 jobs that scanned 8,250,766 events, and the other four scheduled searches 1 to 3 jobs a run that scanned none; hot buckets with the profile against raw: classic Windows 78.2 against 95.4 MB, FortiGate traffic 214.1 against 137.1 MB, Windows XML 44.3 against 23.6 MB, application logs 15.0 against 26.7 MB; the no-keyword alert read 199,464 events in 72.0 s without a profile and compiled to the typed search, 0.7 s as raw, with the profile; 20,638 template records indexed for 6,753 stored templates (https://github.com/log-10x/splunk-app/blob/main/tenx-for-splunk/README.md#events-scanned) |
| 1.3.6 with relay lines on Splunk Cloud Platform 10.8.0.2: 10,000 Windows Security XML events posted to `/services/collector/raw` under the app's relay stanzas, so the indexer parses them as for a Universal Forwarder, with the attached fields in `meta` (built in the README's `key::"value"` form, no Receiver in the run) and without, beside the same events raw | `license_usage.log`: 12,879,646 bytes raw; 2,404,444 compact with the fields and 2,404,444 without, the event text alone in each, with the 6,377,859 bytes of field text not counted; through `tx`, all 10,000 events with the raw text less line ends, time and host |
| 1.3.5 re-expansion to raw with Receiver 1.1.183 on Splunk Cloud Platform 10.8.0.2: the 8,311 Windows Security events in XML, read through `tx` and written with `collect output_format=hec` into a new index | 8,311 of 8,311 equal a raw event in `_time`, host, source and sourcetype, and in text with LF line ends and a final LF, as Fluent Bit read them (7,652 with CR LF line ends in the file); 10,744,702 bytes counted for the re-expanded events against 10,744,067 for the same events indexed raw |
| 1.3.0 unit tests | 2,778 passed |
| 1.3.0 AppInspect, offline: precert, cloud, private_victoria | 0 errors, 0 failures; warnings 6, 5 and 6 in that order |
| 1.3.0 with engine 1.1.183 on Splunk 9.4.15, 10.0.12, 10.2.9, 10.4.3 and 10.6.0.5, each a fresh install: 8,311 Windows Security events in XML with the Receiver's Windows XML field profile and 5,000 OpenTelemetry demo lines | the same on each version: no error from the app's code in `splunkd.log`; 4,788 of 4,788 templates stored; `tx` returns every event with its original text; 8,311 of 8,311 compact Windows events indexed as `XmlWinEventLog` with 42 of 42 attached fields; Windows `_time` equal to the event's `SystemTime` on every event; the Analytics and Diagnostics panels run with no error; `live_endpoints` 3 of 3 and `live_tx_command_cr` 7 of 7. `live_tx_in_subsearch`, the field replay inside `union` included: 80 of 80 on 9.4.15, 10.4.3 and 10.6.0.5 |
| 1.3.0 data models with engine 1.1.183 on Splunk 10.4.3, against the same events indexed raw | Windows Security in XML (Authentication, Change), Windows Security as classic text (Authentication, Change, Endpoint) and FortiGate (Network_Traffic): equal counts, and no table differs through `tstats`, accelerated and not, or `datamodel` search |
| 1.3.0 on Splunk Cloud Platform 10.7 with CIM 8.8.0, the Windows add-on 12.0.0 and the FortiGate add-on 1.6.10: 299,196 Windows Security events in XML, 1,000,000 as classic text and 1,000,000 FortiGate events, each indexed raw and compact | every table of the Authentication, Change, Endpoint Processes and Network_Traffic data models equal to raw; through `tx`, text, time, host and source equal to raw on every Windows XML and FortiGate event |
| 1.3.5 on Splunk Cloud Platform 10.8.0.2, one node, with CIM 8.9.0 and the Windows add-on 12.0.0: 199,464 Windows Security events in XML (8,311 events copied 24 times with shifted times and record ids) and their compact events from Receiver 1.1.183 with the `windows-security-xml` profile, sent through the HTTP Event Collector and indexed under `XmlWinEventLog` by the `props.conf` line set through the REST API as sc_admin; the same events indexed raw | 199,464 of 199,464 compact events indexed as `XmlWinEventLog`, `EventCode` indexed on each; searched without `tx`, the same counts as raw: `tag=authentication action=failure` 2,400 events, `EventCode=4625 \| stats count by user` 50 rows, `tstats summariesonly=false` over Authentication 3,696 events and over Change 8,448 events |
| 1.2.2 search report on Splunk 10.4.3 with the Windows add-on 12.0.0, the AWS add-on 8.3.1, the FortiGate add-on 1.6.10 and CIM 8.8.0: 117 saved searches, 18 of them ESCU detection base searches, and two dashboards, one Simple XML and one Dashboard Studio, over 8,311 Windows Security, 5,000 CloudTrail and 10,923 FortiGate events (132 objects), each run on the events indexed raw and on the same events compact as `tenx_encoded`, as written or with the report's edit | Every object the report gives as unchanged or needing a macro in front of its search terms returns the same number of events or rows as on raw (58 on Windows, 16 on CloudTrail, 13 on FortiGate). Of the limits, punct, `tstats` on sourcetype, `NOT CASE()` (more events), and event time on CloudTrail and on FortiGate return other results than raw; a comma after the macro stops the search with its message; the rest return what raw returns on these events. Read over REST and from the files, the report gives the same verdicts and edits on every object |
| 1.2.1 unit tests | 1016 passed, among them the field replay, the field map and its fail-safe, field comparisons written with spaces, the index time of template records, the Consume KV window, and the term that selects a template whose hash contains `*` |
| 1.2.1 AppInspect 4.4.0: default, cloud, future, private_victoria, private_classic | 0 errors, 0 failures, 0 future failures; warnings 6, 5, 0, 6, 6 in that order |
| 1.2.1 as packaged on Splunk 10.4.3, upgraded in place over 1.1.7 with Splunk's app install; Windows Security, OpenTelemetry demo and synthetic key=value events with their templates | every stored template kept; 64 of 75 searches unchanged; 10 now equal raw; one, a wildcard inside a word (`Se*Privilege`), follows the limit stated in the README: 3 events on raw, 662 through `tx`; after the upgrade step, records sent with 2022 event times are stored and their events expand (200 of 200) |
| 1.2.1 as packaged, fresh install on Splunk 9.4.15, 10.4.3 and 10.6.0.5; the same events | no error from the app in `splunkd.log` outside Splunk's restarts and the one line Splunk writes for each search the app stops; the 75 `tx` searches return the same events on all three versions; 16 field comparisons with and without spaces equal the same 5,500 events indexed raw; the field replay on 662 Windows Security events gives the raw counts of tags, event types, `EventCode` and `action` |
| 1.2.1 with engine 1.1.180 on Splunk 9.4.15, 10.4.3 and 10.6.0.5, through Fluent Bit 5.1.5 and the Receiver, the add-ons as downloaded, against the same events indexed raw | Windows Security, 662 and 7,649 events: text equal on every event; field replay 181 of 181 and 75 of 75 fields equal on every event; 18 of 18 detection base searches. AWS CloudTrail, 25,566 events: text equal on every event; field replay 607 of 607 fields equal on 25,534 events; 64 of 64 detection base searches with the field replay. FortiGate, 239 events sent by log type: field replay 393 of 393 fields equal |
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
| Long compact events on Splunk 10.4.3, 1.1.3 upgraded in place over 1.1.2: the OpenTelemetry demo sample, 3,723 compact events, 11 over 10,000 bytes, the longest 25,472, sent through the HEC event endpoint, the HEC raw endpoint and a file input | every event stored whole; 5,000 of 5,000 lines expand to their original text on each path |
| 1.1.4 on Splunk 9.4.15: 1.1.3 from Splunkbase (sha256 fe0e2ba2...) installed and filled, then upgraded in place to 1.1.4 | re-sending all 2,991 templates marks none; the same template hashes for 6 of 6 terms; `tenxsearch` equals the expanded truth on 3 of 3 (error 438, cartstore 1,974, NOT bootstrap 19,992) |
| 1.1.4 on Splunk 10.4.3 through the Receiver, 20,000 Kubernetes records of the OpenTelemetry demo, Fluent Bit and Fluentd configured as in the setup guide | every compact event carries the Kubernetes metadata as indexed fields; with Fluentd, 2,581 templates for 2,581 event hashes; all 12,868 compact events expand, 19,974 of 20,000 lines equal to their original text, the other 26 being empty messages the Receiver does not return; licence usage 1,427,624 bytes against 3,479,139 for the same records sent message-as-event with the metadata as fields |
| 1.1.4 `tx` on Splunk 10.4.3, the same 20,000 events | equals the expanded truth on 17 of 17 searches, among them a quoted phrase with `NOT` and a parenthesised group, quoted field values, a subsearch and a time modifier, and equals `tenxsearch` on the 9 run through both; a phrase containing an escaped quote is refused by both commands; `\| tx` with no search fails with a message |
| 1.1.4 Recompile all managed alerts on Splunk 10.4.3: one alert saved as `\| tx ... \| stats count`, one as `\| tenxsearch ... \| stats count` | both converted to native SPL that ends in `\| stats count`, each returning 217, the expanded truth |
| 1.1.4 on Splunk 10.6.0.5, fresh install: the template set of the licence run published in log-10x/benchmarks (`splunk-license/`) and 20,000 compact events through the HEC event endpoint, truth from the same events decoded by the engine | `tx`, `tenxsearch` and the truth agree on 12 of 12 searches, among them a phrase with `NOT`, a parenthesised group, a field value, a time modifier and a subsearch; `\| tx` with no search and an escaped quote are refused with a message; `tests/live_endpoints.py` 3 of 3; Recompile all managed alerts converts a `\| tx` and a `\| tenxsearch` alert to native SPL ending in `\| stats count`, each returning 217, the truth |
| 1.1.5 event time on Splunk 9.4.15, 10.4.3 and 10.6.0.5, each a fresh install: the OpenTelemetry demo sample, 157,228 compact events from engine 1.1.139, truth from Splunk's own timestamp extraction on the same lines indexed raw | the same on each version: of the 134,668 events whose original line carries a timestamp Splunk recognizes, 134,340 get that time as `_time` to the second and 133,658 to the millisecond; the other 328 are lines without a full date (glog carries no year, three lines only a time of day) and three lines where Splunk reads a number as a time; events without a timestamp keep their index time; no field added to the index |
| 1.1.5 licence usage on Splunk 10.4.3: the licence run published in log-10x/benchmarks (`splunk-license/`), the OpenTelemetry demo sample through a Universal Forwarder, engine 1.1.139, 197,430 lines in 157,228 events | raw 214,841,731 bytes; compact events counted as 74,338,244 bytes, exactly their raw text, with the event time set, and 2,988 template records 3,194,224; licence reduction 63.9% |
| 1.1.5 timestamp rendering on Splunk 9.4.15, 10.4.3 and 10.6.0.5: 10,708 events at 2,677 instants, every ten minutes for 14 hours either side of the 2026 daylight-saving transitions plus every six hours through 2026, four timestamp formats, viewers in UTC, America/New_York, Europe/London, Australia/Sydney, Pacific/Chatham, America/Adak, Asia/Kolkata and Etc/GMT-4 | every line the UTC text in every zone on each version |
| 1.1.4 on Splunk 10.6.0.5: 1.1.3 from Splunkbase (sha256 fe0e2ba2...) installed and filled, then upgraded in place to 1.1.4 | re-sending all 2,991 templates marks none; 6 of 6 terms give the same count through `tenxsearch` on 1.1.3 and through `tx` and `tenxsearch` on 1.1.4, equal to the truth |
| 1.1.4 as packaged, with the `tx` examples naming the compact sourcetype, on Splunk 10.6.0.5, fresh install | the search assistant shows `\| tx index=app_logs sourcetype=tenx_encoded "connection refused" NOT retry`, and `\| tx` with no search names the same form; 2,991 templates in the KV; `tx`, `tenxsearch` and the truth agree on 6 of 6 searches; AppInspect 4.3.1: 0 failures and 0 errors on the default, cloud, future, private_app, private_classic and private_victoria tag sets, the same results as the package before the change |
| Unit tests, Python 3.9 and 3.13 | 327 pass |

Warnings AppInspect reports, none blocking: SplunkJS telemetry notice, Python 2/3 notice,
`collections.conf` present, `check_for_updates` set for a published app, Splunk SDK 2.1.1,
and the IPv4 address of the README's `TERM()` example.
The SDK is pinned to 2.x because 3.x does not run on Splunk 9.4.

## For the submitter

### Build the package

From the repository root:

```sh
rm -rf /tmp/sbpkg && mkdir -p /tmp/sbpkg
rsync -a --exclude 'local/' --exclude '__pycache__/' --exclude '*.pyc' --exclude '*.pyo' --exclude '.*' \
  tenx-for-splunk/ /tmp/sbpkg/tenx-for-splunk/
cd /tmp/sbpkg && COPYFILE_DISABLE=1 tar --format ustar -czf tenx-for-splunk-1.3.15.tar.gz tenx-for-splunk
```

### Submitting

1. Log in to Splunkbase with the company account that will own the listing, select
   **Submit an app**, and accept the Splunk Developer Agreement.
2. Fill in each section from this file, upload the package, and wait for AppInspect.
3. Add editors from the Editors page.
4. Publish.
