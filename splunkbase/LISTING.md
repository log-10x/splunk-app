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

> Log10x compacts events before they reach Splunk, and this app gives the compact events their field names and rebuilds the original text at search time. Splunk indexes every event, and its licence counts fewer bytes for Windows Security, Sysmon and Kubernetes application logs.
>
> Measured with license_usage.log on Splunk Enterprise 10.4.3, template records counted: 48% of the raw bytes for Windows Security in XML, 53% for Windows Security as classic text, 56% for Kubernetes application logs and 63% for Sysmon. In the XML set, 95.4% are event 4663.
>
> Searching: for a source with a field profile, each compact event carries in its text the fields its profile names, which the add-on's rules then read, so field searches, data models and detections run as typed under the original sourcetype. A search for words of the original text adds one macro, tx.
>
> Installing: the Log10x Receiver runs next to the log forwarder and is free on up to 10 nodes. This app goes on the search heads and the indexers or heavy forwarders, and is open source under the MIT License.
>
> Method, results and limits are under Details.

**Short description**

> Log10x compacts events before they reach Splunk, and this app gives them their field names and rebuilds the original text at search time, so Splunk indexes every event and its licence counts fewer bytes for Windows Security, Sysmon and Kubernetes application logs.

**Details**

> **How it works**
>
> For a source with a field profile, the Receiver writes each event as one line: the id of its template, a mark `!`, the event's time, and the fields the add-on reads as `code|value` pairs. A Windows Security event 4663 in XML, 1,341 bytes with invented values, is written as these 494 bytes:
>
> ```
> ~(DtwAbArubl! 1772460311482913000 EventCode=4663 AE|4663 AD|FS01.corp.example AH|0x8020000000000000 AJ|Microsoft-Windows-Security-Auditing AL|12800 AR|jdoe AP|CORP AT|S-1-5-21-1111111111-2222222222-3333333333-1104 AQ|0x4a2c1 AV+GE|C:\Windows\explorer.exe AU+G1|0x1a2c AX+GS|D:\Shares\Finance\budget-2026.xlsx AZ|File B1|%%4416 AccessMask=0x1 AY+AC|Security AB|4 AF|884213 AI|0 AK|0 AG|54849625-5478-4994-A5BA-3E3B0328C30D AM|1 AO|7316 AW|0x1f4 B2|S:AI _|2004 _|08 AN|2026-03-02T14:05:11.482913Z
> ```
>
> `EventCode=4663` is written by name, `AE|4663` gives `EventID`, and `AD|FS01.corp.example` gives `Computer`. The template record of `DtwAbArubl` carries the text every event of that template shares. The Receiver sends it once after each start, Splunk indexes it in its own index, and the app rebuilds each line from it.
>
> The Receiver writes `!` after the template id, and where the event is parsed the app writes each coded pair, and each pair written under its full name whose value has no quote or backslash, as an indexed field when the event's original sourcetype indexes its fields on raw events, as Splunk does for a JSON source with `INDEXED_EXTRACTIONS = json`. The app ships that list of sourcetypes, and a site adds its own in a file an upgrade keeps. The Receiver option `compactFieldsIndexed` sets which templates carry the mark: `all`, the default, `json` or `none`.
>
> **Measured license bytes**
>
> Compact events plus their template records, as a share of the same events indexed raw, counted by Splunk's license_usage.log on Splunk Enterprise 10.4.3, one node:
>
> - **Windows Security, XML: 47.7%.** 263,199 events, 67 event codes from 112 hosts; 95.4% are event 4663, from Splunk's attack_data.
> - **Windows Security, classic text: 53.2%.** 23,724 events, 56 event codes from 18 hosts.
> - **Kubernetes application logs: 55.6%.** 197,430 lines of the OpenTelemetry demo on Amazon EKS.
> - **Sysmon: 62.6%.** 2,963 events, 19 event codes from 23 hosts, from Splunk's attack_data.
> - **Sent at full size.** The Receiver sends an event as its original text when the pairs would not rebuild it exactly, or when the compact event would be more than 0.7 of its size. A FortiGate line is already a list of `key=value` pairs, so FortiGate events reach Splunk at full size and are searched as raw events.
>
> **Searching**
>
> - **Fields, data models and detections, no macro.** On a source with a field profile, indexed under its original sourcetype, the add-on's aliases, event types, tags and data models read the compact events as indexed. Splunk's security_content Windows and Sysmon detections, run as written: 149 of 150 return the rows they return on raw, 93 of them with rows and 56 with none. CIM data models: 41 of 41 datasets equal to raw by `tstats` count, and 53 of 53 dataset fields equal by value.
> - **`tstats` on indexed fields, no macro.** Of 197,430 Kubernetes JSON events sent under `_json`, the Receiver sent 197,428 compact and 2 as original text. On one Splunk Enterprise node, `tstats` by each of 22 Kubernetes keys returned the same rows over the 197,428 compact events as over the same events indexed raw.
> - **A value as a word, no macro.** Splunk breaks words at `|`, so where the raw text bounds the value of a field the profile names with white space, quotes or XML tags, a search for that value as a whole word, `TERM()` included, finds compact events as it finds raw ones.
> - **`TERM()` and `PREFIX()` by field, no macro.** `TERM(EventCode=4663)` and `| tstats count where index=<index> by PREFIX(eventcode=)` work as typed on the fields the Receiver writes by name.
> - **The `tx` macro, for the original text.** A phrase, a word of the text every event of a template shares, or a command that reads `_raw` takes `tx` after the index and time terms. The rest of the search runs on the rebuilt lines, and a command that reads the text, such as `rex`, `spath`, a phrase search or a regular expression, works on them as on raw events. Rebuilt lines against raw by MD5: Windows XML 263,199 of 263,199, Windows classic 23,724 of 23,724, Kubernetes JSON 197,430 of 197,430, Sysmon 2,963 of 2,963.
>
>   ```
>   index=myindex earliest=-4h `tx` "payment failed" NOT retry status=500 | stats count by host
>   ```
>
> - **Classic dashboards saved in this app.** A panel whose search names, in a plain `sourcetype=` or `source=` term, the sourcetype or source its compact events are indexed under needs no edit.
> - **Searches to change.** `bin/tenx_search_report.py` lists the saved searches, alerts and dashboard panels that need `tx` before a source is moved.
> - **Speed through `tx`.** `tx` rebuilds the lines its words select. A search with no narrowing word rebuilds every event in its time range.
>
> **Installing**
>
> - **Receiver.** One of two forms:
>   - Beside Fluent Bit or Fluentd: a container (`log10x/edge-10x`, release 1.1.184 or later). The source's field profile is its last argument.
>   - On a Splunk forwarder: the add-on [`TA-tenx-pipe`](https://doc.log10x.com/run/input/forwarder/splunkUF/), for Linux x86_64 with Universal Forwarder 10 or a heavy forwarder on Splunk 10.
> - **This app.** On the search heads and on the indexers or heavy forwarders that parse the events.
> - **Splunk setup.** One index (`tenx_dml`), one macro, one `props.conf` line where the events are parsed, and one token where events arrive through the HTTP Event Collector.
> - **Other sourcetypes.** The app's search-time rules read Windows Security, Sysmon, FortiGate and `tenx_encoded` events. A sourcetype on the indexed list, such as `_json` for Kubernetes JSON logs, takes indexed fields; for any other, one `props.conf` line on the search heads gives its compact events their field names.
> - **Versions.** Splunk Enterprise 9.4 through 10.6 and Splunk Cloud Platform 10.7 and 10.8. Compact events in the labelled form were checked on Splunk Enterprise 10.4.3 and 10.6.2.5 and on Splunk Cloud Platform 10.8.0.2, one node.
> - **Index-time masking.** SEDCMD and other index-time masks do not act on compact events. A source that needs one runs the add-on `TA-tenx-pipe` on a heavy forwarder, which masks first.
> - **New kinds of lines.** The template of a line not seen before is stored by the next Consume KV run, every five minutes. Until it is stored, `tx` returns its events in compact form.
>
> **Price and removal**
>
> - The app is open source under the MIT License and makes no outbound calls.
> - The Receiver is free on up to 10 nodes with no license token, and priced per node: https://www.log10x.com/pricing
> - Indexed events stay readable with the app alone, without a Receiver, from the templates the app keeps in its KV store collection.
>
> Full setup and limits: https://github.com/log-10x/splunk-app/tree/main/tenx-for-splunk

**Installation**

> 1. **Choose where the Receiver runs.**
>    - Beside Fluent Bit or Fluentd, which sends to the HTTP Event Collector.
>    - On a Splunk forwarder, in the add-on `TA-tenx-pipe` ([how](https://doc.log10x.com/run/input/forwarder/splunkUF/)). The forwarder sends the events with its own outputs.
>    - On a heavy forwarder, Splunk sends the chosen sourcetypes to the add-on on the same host ([how, and its delivery limits](https://doc.log10x.com/run/input/forwarder/splunkUF/#heavy-forwarder)).
> 2. **Install the app** on the search heads and on the instances that parse compact events, then restart Splunk on each, before the Receiver starts in step 5.
> 3. **Create the index and token.** An index named `tenx_dml` for templates. On the HTTP Event Collector route, one token whose allowed indexes include `tenx_dml` and the index for compact events. The forwarder sets each event's index and sourcetype:
>    - templates: sourcetype `tenx_dml_raw_json`, index `tenx_dml`
>    - compact events: sourcetype `tenx_encoded`, the index for compact events, with the original sourcetype in the indexed field `tenx_sourcetype`
> 4. **Index compact events under their original sourcetype.** Where the events are parsed, add to a `local/props.conf` of the app, then restart Splunk on each instance where it was added (on Splunk Cloud Platform, set it through the REST API and reload props and transforms, as the [guide](https://github.com/log-10x/splunk-app/tree/main/tenx-for-splunk#compact-events-under-the-original-sourcetype) shows):
>
>    ```
>    [tenx_encoded]
>    TRANSFORMS-tenx_type = tenx-original-sourcetype
>    ```
>
>    Where the CIM macros that name each model's indexes, such as `cim_Authentication_indexes`, list indexes, add the compact index to them.
> 5. **Deploy the Receiver** ([guide](https://doc.log10x.com/apps/receiver/deploy/)) in the chosen arrangement, started with the arguments `receiverOptimize true`, `varMaxRecurIndexes 0`, `timestampZone UTC` (or the source's own zone, for a labelled source that writes local time without an offset), `timestampMaxPerObject 1` and `groupJoinLines false`, and the source's field profile last, such as `@run/fields/windows-security-xml.yaml`. The add-on `TA-tenx-pipe` sets these arguments itself and takes the profile as its `fields` setting. The README's [Fluent Bit example](https://github.com/log-10x/splunk-app/tree/main/tenx-for-splunk#fluent-bit-beside-the-receiver) gives the multiline parsers of the Windows sources and the outputs that keep each event's host and source.
> 6. **Set the `tenx-events` macro** to the compact index, under Settings > Advanced search > Search macros:
>
>    ```
>    index=my_compact_index (sourcetype::tenx_encoded OR tenx_sourcetype::*)
>    ```
>
>    Every `tx` search and the Overview and Health pages start from this macro. `tenx_sourcetype::*` finds compact events indexed under their original sourcetype.
> 7. **Load earlier templates.** Only where templates were indexed before the app was installed, run once as an admin:
>
>    ```
>    | makeresults | sendalert tenx_dml_to_kv param.from=0
>    ```
>
> To upgrade, install the new package on the search heads and on every indexer and heavy forwarder that parses compact events, and restart Splunk on each before any Receiver that writes the labelled form starts.
>
> Step-by-step guide: https://doc.log10x.com/apps/receiver/compact/splunk/

**Troubleshooting**

> - **Overview and Health show zero events.** Set the `tenx-events` macro to the compact index
>   and sourcetype, keeping `OR tenx_sourcetype::*` as in step 6.
> - **A search returns zero events.** Write `tx` in front of the search terms, with `earliest=`
>   and `latest=` before it, or run it from a classic dashboard in an app that carries
>   `dashboard.js`.
> - **A `tx` search stops with a message.** Move `earliest=` and `latest=` before `tx`; remove
>   a comma after it or put the text in quotes.
> - **A search is refused.** The message names the cause; the detail is in
>   `$SPLUNK_HOME/var/log/splunk/tenx_search_command.log` or `tenx_search_handler.log`.
> - **`tx` returns events in compact form.** The template has not reached the KV Store yet. The
>   Consume KV saved search runs every five minutes; Health counts the templates received and
>   not yet stored.
>   Templates indexed before the app was installed need one run of
>   `| makeresults | sendalert tenx_dml_to_kv param.from=0`.
> - **An event stays compact and carries `tenx_expand_refused`.** Its template cannot be
>   expanded exactly. `back-reference` means the Receiver needs `varMaxRecurIndexes: 0`;
>   `multiple-timestamps` means it needs `maxPerObject: 1`.
> - **Behavior unchanged after an upgrade.** Restart Splunk on the search heads and on each
>   indexer or heavy forwarder where the app was upgraded.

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
| Version | 1.4.9, read from the package |
| Splunk platform compatibility | 9.4, 10.0, 10.2, 10.4, 10.6, 10.7, 10.8 |
| CIM | 8.8.0 (labelled compact events on Splunk Enterprise 10.4.3 and 10.6.2.5, plain compact events on Splunk Cloud Platform 10.7) and 8.9.0 (labelled and plain compact events on Splunk Cloud Platform 10.8) |
| Log10x Receiver | 1.1.184 |

Checked on each platform line:

| Platform | Checked |
|---|---|
| Splunk Enterprise 9.4.15, 10.0.12, 10.2.9, 10.4.3 and 10.6.0.5 | Fresh installs of 1.3.0; on 10.4.3, 1.4.0 with compact events in the labelled form, the runs in the checks below |
| Splunk Enterprise 9.4.18 and 10.6.2.5 | Fresh installs of 1.3.2; on 10.6.2.5, 1.3.13 and 1.3.14, and 1.3.15 as an upgrade install over 1.3.14, with plain compact events, and a run of compact events in the labelled form on one node |
| Splunk Cloud Platform 10.7.0.5 | Upgrade installs of 1.3.2 over 1.3.1 and of 1.3.4 over 1.3.2; a data-model and `tx` run on plain compact events |
| Splunk Cloud Platform 10.8.0.2 | 1.3.5, 1.3.6, 1.3.8, 1.3.9, 1.3.10, 1.3.12 and 1.3.14, with plain compact events; 1.4.0 with compact events in the labelled form on one node, the run in the checks below |

Splunk ships on-premises releases every other minor; the odd minors, such as 10.7, run only on
Splunk Cloud Platform.

**Release notes**

Paste the block for the version being uploaded. Splunkbase keeps notes per release.

1.4.9:

> - The search `` `tenx-result` `` returns the Overview figures as one row, for scripts and AI clients that cannot open the page.
> - Overview shows Volume saved and Reduction for a time range that holds events and no template records.

1.4.8:

> - The app reads fields the Receiver writes by name, such as `EventCode=4663`.
> - On those fields, `TERM(EventCode=4663)` and `| tstats count where index=<index> by PREFIX(eventcode=)` work as typed.
> - Upgrade the app before the Receiver that writes these fields.

1.4.7:

> - Splunk indexes no `punct` field for events the Receiver sends, so they take less index space.
> - Two Field Replay rebuilds can run at the same time, such as one started by hand during a scheduled one.

1.4.6:

> - Through `tx`, a compact event keeps the indexed fields its sender attached, such as the `fields` of an HTTP Event Collector event (`k8s_pod_id`, for example), whether or not its text holds them. A field that is also in the text has one value.
> - Field Replay rebuilds itself on its first scheduled run after an app upgrade, with nothing to run by hand.
> - `| tx` and `| tenxsearch` return every field of every event in a search over mixed events, and keep the spaces at the start of an event's text.

1.4.5:

> - Indexers and heavy forwarders that install the `_indexers` package index every labelled compact event. The sourcetypes whose labelled events take indexed fields are listed in the rule `tenxi-contract`; a site changes the list in `local/transforms.conf`, as the README section "Indexed Fields by Sourcetype" shows.

1.4.4:

> - Lines above a service budget can go to a compact index, which stores them as compact events with no word index, and `tx` reads them back as the original events. Setup and search are in the README section "Lines Above a Budget in a Compact Index".
> - `tx` returns each field value once for an event sent as its original text under a JSON sourcetype.

1.4.3:

> - Searches through `tx` that read every compact event, such as `stats` over compact Kubernetes logs, run faster.

1.4.2:

> - Data-model searches over compact Windows Security events in classic text, such as Change and Authentication, run faster.

1.4.1:

> - Through `tx`, a compact event of a sourcetype that indexes its fields, such as Kubernetes JSON logs sent under `_json`, carries the fields of its original text, as the same event indexed raw does.
> - Compact Windows Security, Sysmon and classic Windows events that carry the indexed-field mark get the fields the app derives from their pairs, as unmarked events do.
> - The README's Fluent Bit example gives the Receiver the source's field profile as its last argument, a multiline parser for Windows Security in XML and in classic text, `TLS.Verify` on the HTTP Event Collector outputs, and `event_host` and `event_source`, so each compact event keeps the host and source of its raw event.
> - The setup steps place the `props.conf` line, with its restart, and the CIM index macros before the step that starts the Receiver.
> - Compact events in the labelled form were checked on Splunk Cloud Platform 10.8.0.2, one node, with the Splunk Add-on for Microsoft Windows 12.0.0, the Splunk Add-on for Sysmon 5.0.2 and CIM 8.9.0.

1.4.0:

> - For a source with a field profile, the Receiver writes the fields the add-on reads into each compact event as `code|value` pairs, and the app gives each pair its field name at search time, at every search mode. Field searches, `stats`, data models and detections run as typed on compact events indexed under the original sourcetype.
> - Splunk breaks words at `|`, so where the raw text bounds the value of a field the profile names with white space, quotes or XML tags, a search for that value as a whole word, `TERM()` included, finds compact events as it finds raw ones.
> - Compact Windows Security, Sysmon and classic Windows events also get `dest`, `src_ip`, `dest_port` and the other fields the add-ons read from one element of the XML text or one line of the message; the fields the add-ons read from the whole XML text come through `tx`.
> - The Receiver writes `!` after the template id of a labelled event (`compactFieldsIndexed`, default `all`). Where the event is parsed, the app writes each coded pair, and each pair written under its full name whose value has no quote or backslash, as an indexed field when its original sourcetype is on the shipped list (`_json`, `csv`, `psv`, `tsv`, `iis`, `exchange`) or on a site's own list, kept in a file an upgrade leaves in place, so `tstats` by those fields reads compact events as it reads raw ones.
> - Health check 9 names a sourcetype of compact events whose raw events take indexed fields and that neither list names, with the row to add.
> - For the other events of a sourcetype outside those the app's rules read, one line in `local/props.conf` gives them their field names.
> - The Labelled Field Check saved search runs daily and shows on the Health page whether each sourcetype's fields match at fast and verbose mode.
> - Each template record is checked against its id before it is stored.
> - Requires the Log10x Receiver at release 1.1.184 or later. Upgrade the app on the search heads and on every indexer and heavy forwarder that parses compact events, and restart Splunk on each, before any Receiver that writes the labelled form starts.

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

| Check | Result |
|---|---|
| 1.4.9 unit tests | 4,479 passed |
| 1.4.9 AppInspect 4.4.0, offline, on the 1.4.9 package: `--mode precert --included-tags cloud` | 0 errors, 0 failures; 5 warnings, 134 successes |
| 1.4.9 on Splunk Enterprise 10.4.3, one node: `` `tenx-result` `` against the searches of the Overview page, on synthetic Windows Security events in XML sent through the Receiver 1.1.187: a first run of 100, 2,000 in a range with no template record, and all 2,100 | One row each, every figure equal to the page's; `verdict` "measured" |
| 1.4.9 on the same node: `license_bytes` over the 2,100 events | 964,611, equal to the characters of the compact events and their template records |
| 1.4.9 on the same node: `` `tenx-result` `` inside `union`, and run by a user of the role `user` | The same figures; `license_bytes` reads 0 for a role that cannot search `_internal` |
| 1.4.9 on the same node: `` `tenx-result` `` with its sample limit lowered from 100,000 to 500, five runs | 2,100 events each; `text_saved_pct` 57.6 to 57.9, against 57.8 over every event |
| 1.4.9 on Splunk Enterprise 10.4.3, one node: `` `tenx-result` `` before the templates loaded, over a range with no compact event, and with the `tenx-events` macro as shipped | One row each; `verdict` "templates not loaded yet" for the first, "no compact event in range" for the others |
| 1.4.8 unit tests | 4,471 passed |
| 1.4.8 AppInspect 4.4.0, offline, on the 1.4.8 package: `--mode precert --included-tags cloud` | 0 errors, 0 failures; 5 warnings, 134 successes |
| 1.4.8 on Splunk Enterprise 10.4.3, one node, with the Splunk Add-on for Microsoft Windows 12.0.0: Windows Security in XML (263,199 events), Windows Security as classic text (23,724) and Sysmon (2,963), compact with the default list of fields written by name | `license_usage.log`, template records counted: 47.74%, 53.17% and 62.61% of raw. The raw bytes of the last 163,199 XML events are those of the 1.4.0 run |
| 1.4.8 on the same node: MD5 through `tx` | Windows XML 263,199 of 263,199, Windows classic 23,724 of 23,724 and Sysmon 2,963 of 2,963 |
| 1.4.8 on the same node: fields written by name, on the first 100,000 XML events and every classic and Sysmon event | Each field holds the value it holds on the same event raw. For each value, `TERM` and `PREFIX` count the compact events that hold the field by name |
| 1.4.2 on Splunk Enterprise 10.4.3, one node, with the Splunk Add-on for Microsoft Windows 12.0.0 and CIM 8.8.0: Windows Security as classic text (23,724 events) and in XML (263,199), each indexed raw and compact | Fields against 1.4.1: Endpoint.Processes, Change.All_Changes and Authentication.Authentication dataset fields, and every field the search-time rules changed in 1.4.2 write under a fixed name, equal on every event. Run time of each data-model search against the same search on raw, classic text, median of 6 runs: Change.All_Changes 1.46 times raw's, Authentication 1.53, Endpoint.Processes 1.08; XML, median of 4 runs: Authentication 1.01, Endpoint.Processes 0.94 |
| 1.4.0 on Splunk Enterprise 10.4.3, one node, with the Splunk Add-on for Microsoft Windows 12.0.0, the Splunk Add-on for Sysmon 5.0.1 and CIM 8.8.0: Windows Security in XML (263,199 events, 95.4% of them event 4663), Kubernetes application logs (197,430), Windows Security as classic text (23,724) and Sysmon (2,963), each indexed raw and compact | `license_usage.log`, template records counted: 46.2%, 55.6%, 52.3% and 62.1% of raw. Fields as typed: of the fields raw events carry, Windows XML 309 of 321, Windows classic 283 of 293, Kubernetes JSON 28 of 34 (sent under `otel_k8s_json`, read at search time) and Sysmon 202 of 206 hold the same values on the same events. Event codes: Windows XML 67 of 67, Windows classic 56 of 56, Sysmon 19 of 19. Data models: 41 of 41 datasets equal to raw by `tstats` count, and 53 of 53 dataset fields equal by value. Detections: 149 of 150 return the rows they return on raw, 93 of them with rows and 56 with none. MD5: Windows XML 263,199 of 263,199, Windows classic 23,724 of 23,724, Kubernetes JSON 197,430 of 197,430, Sysmon 2,963 of 2,963. `_time`: for events dated within 2,000 days of indexing, Windows XML 263,190 of 263,190, Windows classic 11,251 of 11,251 and Sysmon 71 of 71, and Kubernetes JSON 134,723 of the 134,751 that carry a date and time in their text, the other 28 within 10 milliseconds |
| 1.4.0 on one Splunk Enterprise node: 197,430 Kubernetes JSON events sent under `_json`, indexed raw and compact, 197,428 of them sent compact by the Receiver and 2 as original text | `tstats` by each of 22 Kubernetes keys over the 197,428 compact events: the same rows as over the same events raw |
| 1.4.0 on Splunk Cloud Platform 10.8.0.2, one node, with the Splunk Add-on for Microsoft Windows 12.0.0, the Splunk Add-on for Sysmon 5.0.2 and CIM 8.9.0: Kubernetes JSON sent under `_json` (20,000 events), Windows Security in XML (20,000), Windows Security as classic text (5,000) and Sysmon (2,963), each indexed raw and compact | Each compact event indexed under its original sourcetype, the mark kept on Kubernetes JSON and removed on the others. `tstats` by 5 Kubernetes keys: equal to raw. Fields as typed at fast and verbose mode: Kubernetes JSON 25 of 25, Windows XML 30 of 30, Windows classic 30 of 30 and Sysmon 30 of 30 equal on every event. Event codes: Windows XML 40 of 40, Windows classic 44 of 44, Sysmon 19 of 19. MD5 through `tx`: every event of the four sets. Detections: of 20, 17 return the rows they return on raw and the other 3 the same rows, with `firstTime` and `lastTime` set by the event time of events older than 2,000 days |
| Splunkbase file standards: one root folder, no hidden or compiled files, no `local/` | met |

Warnings AppInspect reports, none blocking: SplunkJS telemetry notice, Python 2/3 notice,
`collections.conf` present, Splunk SDK 2.1.1, and the Splunk Cloud Platform version 10.8.0.2
in the README, read as an IPv4 address.
The SDK is pinned to 2.x because 3.x does not run on Splunk 9.4.

## For the submitter

### Build the package

From the repository root:

```sh
rm -rf /tmp/sbpkg && mkdir -p /tmp/sbpkg
rsync -a --exclude 'local/' --exclude '__pycache__/' --exclude '*.pyc' --exclude '*.pyo' --exclude '.*' \
  tenx-for-splunk/ /tmp/sbpkg/tenx-for-splunk/
cd /tmp/sbpkg && COPYFILE_DISABLE=1 tar --format ustar -czf tenx-for-splunk-1.4.9.tar.gz tenx-for-splunk
```

### Submitting

1. Log in to Splunkbase with the company account that will own the listing, select
   **Submit an app**, and accept the Splunk Developer Agreement.
2. Fill in each section from this file, upload the package, and wait for AppInspect.
3. Add editors from the Editors page.
4. Publish.
