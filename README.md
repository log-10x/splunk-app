# Log10x App

[![License](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)

The open-source [Log10x](https://www.log10x.com/?utm_source=github&utm_medium=readme&utm_campaign=splunk-app&utm_content=hero) app lets Splunk search, chart and alert on [compact](https://doc.log10x.com/run/transform/#compact) events.

The 10x Receiver runs beside Fluent Bit or Fluentd, or in the Splunk forwarder add-on `TA-tenx-pipe`. It rewrites each event in a shorter form before Splunk indexes it, so Splunk's licence counts fewer bytes for the same events, and Splunk indexes every event.

This app, installed on the search heads and the instances that parse the events, gives the short form its field names and rebuilds the original text.

On the test sets below, Splunk counted 48% to 63% of the raw bytes for Windows Security, Sysmon and Kubernetes application logs.

For those sources, a compact event carries the fields the vendor's Splunk add-on reads, written into the event text as short `code|value` pairs. Field searches, `stats` and `tstats` by field, CIM data models and detections that read fields run as typed on the compact events, under the original sourcetype. A search for a word or a phrase of the original text, or a command that reads `_raw`, starts with the `tx` macro, which returns each compact event as the text the Receiver read, byte for byte.

Setup takes the Receiver with the source's field profile, this app, a `tenx_dml` index for templates, one `props.conf` stanza and the `tenx-events` macro: see the [Quickstart](#quickstart). [Measured Licence Bytes](#measured-licence-bytes) gives the figure for each source with the set it was measured on, and [What Splunk Stores](#what-splunk-stores) shows one event before and after.

> **Blog:** [Search compact logs in Splunk using the 10x app](https://www.log10x.com/blog/cutting-splunk-log-storage/?utm_source=github&utm_medium=readme&utm_campaign=splunk-app&utm_content=blog). How Splunk stores fewer bytes and still returns the original log lines.

## Measured Licence Bytes

Every event of each set below went through the Receiver with its field profile and was indexed on Splunk Enterprise 10.4.3, one node. The same events were also indexed raw.

**Counted by Splunk** is the bytes `license_usage.log` counted for the compact events and their template records, as a share of those it counted for the raw events. 47.7% means 47.7 bytes for every 100 bytes of raw events.

| Source | Events | What the set is | Sent as original text | Template records | Counted by Splunk, % of raw |
|---|---:|---|---:|---:|---:|
| Windows Security in XML (`XmlWinEventLog`) | 263,199 | 67 event codes from 112 hosts; 95.4% are event 4663, from Splunk's attack_data | 9,735 | 132 | 47.7% |
| Windows Security as classic text (`WinEventLog`) | 23,724 | 56 event codes from 18 hosts | 5,153 | 59 | 53.2% |
| Kubernetes application logs in JSON | 197,430 | The OpenTelemetry demo on Amazon EKS, 36 containers | 2 | 3,332 | 55.6% |
| Sysmon (`XmlWinEventLog`) | 2,963 | 19 Sysmon event codes from 23 hosts, from Splunk's attack_data | 165 | 53 | 62.6% |

The Receiver sends an event as its original text, at full size, when the pairs would not rebuild its text exactly, such as a value with a line break, or when the compact event would be more than 0.7 of the original's size (`compactFieldsMaxRatio` in the shipped profiles). Splunk searches events sent as original text as raw events. A FortiGate line is already a list of `key=value` pairs, so in the same test the Receiver sent all 250,000 FortiGate traffic events and all 257,477 UTM events of one Boss of the SOC v1 firewall as original text, and Splunk counted them as raw.

A template record carries the text that every event of one template shares. The Receiver sends it the first time it writes an event of that template, and again after a Receiver start, a lost write or a new forward connection.

## What Splunk Stores

A field profile on the Receiver lists the fields a source's add-on reads. In the labelled form (`compactFieldsForm: labelled`), each compact event is one line: `~(`, the id of its template (10 letters and digits), the mark `!` of [indexed fields](#what-splunk-stores), the event's time as an epoch, and its values as `code|value` pairs.

A code is two characters from one fixed list of field names, shipped with the engine and the app ([`tools/label-codes.tsv`](tools/label-codes.tsv)). A name the list does not carry is written in full. A key that joins codes with `+` gives each of those fields the pair's value. A `_` pair carries a value that no field names, such as the year in an XML namespace. A value with a space, `"`, `|` or `=`, or an empty value, is written in double quotes.

The Receiver writes a short list of fields by name instead, such as `EventCode=4663`, when the value has no space, `"`, `|` or `=`. On these fields `TERM(EventCode=4663)` and `| tstats count where index=<index> by PREFIX(eventcode=)` work as typed.

Splunk breaks words at `|`, so where the raw text bounds the value of a field the profile names with white space, quotes or XML tags, a search for that value as a whole word, `TERM()` included, finds compact events as it finds raw ones.

A Windows Security event in XML, with invented values:

```
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name="Microsoft-Windows-Security-Auditing" Guid="54849625-5478-4994-A5BA-3E3B0328C30D">    </Provider>    <EventID>4663</EventID>    <Version>1</Version>    <Level>0</Level>    <Task>12800</Task>    <Opcode>0</Opcode>    <Keywords>0x8020000000000000</Keywords>    <TimeCreated SystemTime='2026-03-02T14:05:11.482913Z'>    </TimeCreated>    <EventRecordID>884213</EventRecordID>    <Correlation>    </Correlation>    <Execution ProcessID="4" ThreadID="7316">    </Execution>    <Channel>Security</Channel>    <Computer>FS01.corp.example</Computer>    <Security>    </Security></System><EventData><Data Name='SubjectUserSid'>S-1-5-21-1111111111-2222222222-3333333333-1104</Data>    <Data Name='SubjectUserName'>jdoe</Data>    <Data Name='SubjectDomainName'>CORP</Data>    <Data Name='SubjectLogonId'>0x4a2c1</Data>    <Data Name='ObjectServer'>Security</Data>    <Data Name='ObjectType'>File</Data>    <Data Name='ObjectName'>D:\Shares\Finance\budget-2026.xlsx</Data>    <Data Name='HandleId'>0x1f4</Data>    <Data Name='AccessList'>%%4416
				</Data>    <Data Name='AccessMask'>0x1</Data>    <Data Name='ProcessId'>0x1a2c</Data>    <Data Name='ProcessName'>C:\Windows\explorer.exe</Data>    <Data Name='ResourceAttributes'>S:AI</Data></EventData></Event>
```

is written as:

```
~(DtwAbArubl! 1772460311482913000 EventCode=4663 AE|4663 AD|FS01.corp.example AH|0x8020000000000000 AJ|Microsoft-Windows-Security-Auditing AL|12800 AR|jdoe AP|CORP AT|S-1-5-21-1111111111-2222222222-3333333333-1104 AQ|0x4a2c1 AV+GE|C:\Windows\explorer.exe AU+G1|0x1a2c AX+GS|D:\Shares\Finance\budget-2026.xlsx AZ|File B1|%%4416 AccessMask=0x1 AY+AC|Security AB|4 AF|884213 AI|0 AK|0 AG|54849625-5478-4994-A5BA-3E3B0328C30D AM|1 AO|7316 AW|0x1f4 B2|S:AI _|2004 _|08 AN|2026-03-02T14:05:11.482913Z
```

| Pair | Fields at search time |
|---|---|
| `EventCode=4663` | `EventCode` |
| `AE\|4663` | `EventID` |
| `AD\|FS01.corp.example` | `Computer` |
| `AX+GS\|D:\Shares\Finance\budget-2026.xlsx` | `ObjectName` and `object_file_path` |
| `AV+GE\|C:\Windows\explorer.exe` | `ProcessName` and `process` |
| `AY+AC\|Security` | `ObjectServer` and `Channel` |
| `_\|2004 _\|08` | None: the year and month in the XML namespace |
| `AN\|2026-03-02T14:05:11.482913Z` | `event_time` |

The template record of `DtwAbArubl` carries the rest of the text once, with the number of the pair whose value goes in each place and a mark for the time. Filling those places with the event's values gives the line the Receiver read, byte for byte; here the compact event is 474 bytes against 1,341. The id is computed from the template's text, its time format and its zone, so the app checks each template record it receives against its id.

Splunk indexes a compact event under the source's original sourcetype, with the indexed field `tenx_sourcetype`, which the licence counts as no bytes. Template records go to the `tenx_dml` index, and the app keeps them in its template store.

**Indexed fields.** The Receiver writes `!` after the template id of a labelled event, `~(<id>! <epoch> ...`. The Receiver option `compactFieldsIndexed` sets which templates carry the mark: `all`, the default, `json` for the templates with a field read from JSON text, or `none`. Where the app parses a marked event, on the indexers or the heavy forwarder, it writes each coded pair, and each pair written under its full name whose value has no quote or backslash, as an indexed field under its name when the event's original sourcetype indexes its fields on raw events, as Splunk indexes the fields of a JSON source with `INDEXED_EXTRACTIONS = json`. `tstats` by those fields then reads the compact events as it reads the raw ones. The fields are read from the event text, which Splunk stores as the Receiver wrote it, without the `!` where the sourcetype does not index its fields. The app ships the list of those sourcetypes, `_json`, `csv`, `psv`, `tsv`, `iis` and `exchange`, and a site adds its own in a file an upgrade keeps (see [Indexed Fields by Sourcetype](tenx-for-splunk/README.md#indexed-fields-by-sourcetype)). Kubernetes JSON logs sent under `_json` keep the mark, so `tstats` by the keys the kubernetes-json profile names reads their compact events; the message and the other keys of the JSON text are read through `tx`. Every other labelled event takes its fields at search time.

A source without a field profile arrives as plain compact events, `~<hash>,<time>,<values>`, with a template record for each template. Searches by field or by word on such a source go through `tx`.

## Searches on Compact Events

**As typed.** The app ships one search-time rule for each code, the class `REPORT-000tenxl` in `default/props.conf`, which gives each pair its field name at every search mode. REPORT classes run in the order of their names, and `REPORT-000tenxl` sorts ahead of the add-on's REPORT classes, so the add-on's aliases, calculated fields, lookups, event types and tags read the names they read on raw events. A search by field, a `stats` by field, a CIM data model and a detection read the compact events as indexed, with no `tx`.

The Windows and Sysmon add-ons read some fields from the XML text of a raw event. Two more classes give a compact event the same fields from its pairs: `REPORT-000tenxl_win` on `source::XmlWinEventLog:Security` gives `dest`, `dest_ip`, `src_ip`, `app`, `rule`, `dest_port`, `object_attrs` and `SystemTime`, and `REPORT-000tenxl_sysmon` splits Sysmon's `Details` into `RegistryValueType` and `RegistryValueData`. On classic Windows Security text, `REPORT-00tenxl_classic` gives the fields the Windows add-on reads from the lines of the message, such as `Subject_Account_Name` and `src_nt_domain`.

Measured on the sets of [Measured Licence Bytes](#measured-licence-bytes), on Splunk Enterprise 10.4.3 with the Splunk Add-on for Microsoft Windows 12.0.0, the Splunk Add-on for Sysmon 5.0.1 and the Splunk Common Information Model 8.8.0, against the same events indexed raw:

- Fields as typed, at fast, smart and verbose mode: of the fields raw events carry, Windows XML 309 of 321, Windows classic 283 of 293, Kubernetes JSON 28 of 34 and Sysmon 202 of 206 hold the same values on the same events. The Kubernetes JSON events of this run were sent under the sourcetype `otel_k8s_json` with its `REPORT-000tenxl` line, so their fields were read at search time.
- `EventCode=<code> | stats count` at fast and smart mode: Windows XML 67 of 67, Windows classic 56 of 56, Sysmon 19 of 19.
- CIM data models: 41 of 41 datasets equal to raw by `tstats` count, and 53 of 53 dataset fields equal by value.
- Splunk's security_content Windows and Sysmon detections, run as written: 149 of 150 return the rows they return on raw, 93 of them with rows and 56 with none.
- `tx` text against raw by MD5: Windows XML 263,199 of 263,199, Windows classic 23,724 of 23,724, Kubernetes JSON 197,430 of 197,430, Sysmon 2,963 of 2,963.
- `_time`: for events dated within 2,000 days of indexing, Windows XML 263,190 of 263,190, Windows classic 11,251 of 11,251 and Sysmon 71 of 71, and Kubernetes JSON 134,723 of the 134,751 that carry a date and time in their text, the other 28 within 10 milliseconds.
- `tstats` on Kubernetes JSON fields, sent under `_json`: of the 197,430 events, the Receiver sent 197,428 compact and 2 as original text; on one Splunk Enterprise node, `tstats` by each of 22 Kubernetes keys returned the same rows over the 197,428 compact events as over the same events indexed raw.

On Splunk Cloud Platform 10.8.0.2, one node, with the Splunk Add-on for Microsoft Windows 12.0.0, the Splunk Add-on for Sysmon 5.0.2 and the Splunk Common Information Model 8.9.0, the app was checked over 20,000 Kubernetes JSON events sent under `_json`, 20,000 Windows XML, 5,000 Windows classic and 2,963 Sysmon events, each set indexed raw and compact. Each compact event was indexed under its original sourcetype, with the mark kept on the Kubernetes JSON events and removed on the others. `tstats` by 5 Kubernetes keys and the counts by event code were equal to raw; the fields as typed at fast and verbose mode (25 Kubernetes JSON fields, 30 of each Windows and Sysmon set) and the `tx` text by MD5 were equal to raw on every event; and of 20 security_content detections, 17 return the rows they return on raw and the other 3 the same rows, with `firstTime` and `lastTime` set by the [event time](#event-time-on-compact-events) of events older than 2,000 days.

The Labelled Field Check saved search runs daily and shows its last result on the Health page. For each sourcetype with compact events in the labelled form, it compares the fields at fast and verbose mode, lists events whose template is not stored and template records Consume KV refused, and names any code the app does not know.

**Through `tx`.** Searches that read the original text go through `tx`:

- A phrase of the original text in quotes, or `TERM()` of text that spans more than one value.
- A word of the text the events of one template share, such as a word of a Kubernetes log message: `tx` finds the templates that carry the word and expands their events.
- `rex`, `regex`, `xmlkv`, `spath` or any other command that reads `_raw`.
- The fields the add-ons read from the whole XML text: `EventData_Xml`, `System_Props_Xml`, `UserData_Xml` and `RenderingInfo_Xml`.
- On Kubernetes JSON logs, the message and the JSON keys outside the profile, and the event types and tags that match them. The fields of the kubernetes-json profile, such as `kubernetes.pod_name` and the pod's labels, read as typed.

Write `tx` after the index and any metadata or time terms, in front of the search terms, so that it reads that index alone: ``index=app_logs `tx` error "payment failed"``. The words after it are ordinary SPL, applied to the rebuilt lines, and a command that reads the text, such as `rex`, `spath`, a phrase search or a regular expression, works on them as on raw events. Run `tx` over a bounded time range. Read the hour or weekday from `_time`, as in `eval date_hour=strftime(_time,"%H")`.

Consume KV stores new templates every five minutes. Until then, `tx` returns an event of a new template in its compact text with `tenx_expand_refused=no-template`, so an alert through `tx` looks back more than five minutes.

**Event time.** A compact event's `_time` is the time the Receiver read from the event, written as the epoch after the template id. The Sysmon profile reads each event's time from `UtcTime`, as the Sysmon add-on does.

## Setup by Splunk Pricing Type

**Ingest pricing.** Splunk's ingest-based subscription is sized by the daily volume of uncompressed data indexed. Splunk counts a compact event as its text, a template record as its whole text in the `tenx_dml` index, and `tenx_sourcetype` as no bytes ([Splunk Licence Terms](tenx-for-splunk/README.md#splunk-licence-terms), [What Splunk Counts](tenx-for-splunk/README.md#what-splunk-counts)). [Measured Licence Bytes](#measured-licence-bytes) gives the measured sets, template records counted.

**Activity-based pricing.** Two counters draw down the commitment: an ingest counter for "each GB of uncompressed data indexed", which counts compact events and template records as under ingest pricing above, and a search counter that weights each search by the volume of data it scans. For the search counter:

- On a source with a field profile, indexed under its original sourcetype, searches by the profile's fields and its data models read the compact events as indexed, and on any source `tstats` and counts by index, host or source read the compact events as indexed ([Searches on Compact Events](#searches-on-compact-events)).
- A search through `tx` expands each compact event its prefilter selects: a search for a word of the template text, a search that reads the event text, and any field or tag search over a source without a profile. The `tx` macro writes three subsearches into a search: `tenxprefilter`, `tenxjobfield plan` and `tenxjobfield words` (`default/macros.conf`; see [What `tx` Runs](tenx-for-splunk/README.md#what-tx-runs)).
- By their schedules, the app's scheduled searches run 698 times a day (`default/savedsearches.conf`): Consume KV and Rebuild Field Replay When New every 5 minutes, 288 runs each; Recompile Compiled Alerts every 15 minutes, 96 runs; Rebuild Field Replay every hour, 24 runs; Template Store Integrity daily at 04:23, which reads every template record in `index=tenx_dml` and the template store; and Labelled Field Check daily at 05:41. Recompile Compiled Alerts also runs after a Consume KV run that stores a new template. Keep Template Answers ships unscheduled. [Background Searches](tenx-for-splunk/README.md#background-searches) gives what each run reads.

**Workload pricing.** The setup is a budget per service in the Receiver's rate regulator. Outside Kubernetes, two Fluent Bit filters key it by Splunk sourcetype. A security sourcetype stays uncapped with no row of its own ([Security Sources](#security-sources)). On a one-node Splunk Cloud Platform 10.8.0.2 trial, the OpenTelemetry demo's 36 services were sent to the HTTP Event Collector with one service, `kafka`, at 10 times its rate for 150 seconds, in two arms: one with no budget, and one with a budget on `kafka`, the action `offload` and `outputOffload true`, which sends every line in full text. In the budget arm the 625,323 `kafka` lines over the budget, 31% of the 1,987,368 lines fed, were written to the offload output and not indexed, and every line of the other 35 services was indexed: Splunk indexed 1,361,863 events and `license_usage.log` counted 302,477,083 bytes, against 1,987,187 events and 431,704,456 bytes with no budget ([Budgets by Splunk Sourcetype](tenx-for-splunk/README.md#budgets-by-splunk-sourcetype)). With no source compact, Splunk indexes each event as its original text and no search goes through `tx`. Set budgets on sources that feed no Enterprise Security content, such as application logs, and leave each security sourcetype without a row ([Security Sources](#security-sources)).

**Compact sources under workload pricing.** A budget and compaction are set separately, and a budget needs no compact source. Compact the sources that have a field profile, indexed under their original sourcetype: searches saved on the profile's fields, and their data models, read the compact events as indexed and expand no event. A search through `tx` with a word of the event text expands the events whose templates carry the word, and a `tx` search with no narrowing word expands every event in range ([Field and Tag Searches Through `tx`](tenx-for-splunk/README.md#field-and-tag-searches-through-tx-on-a-source-without-a-field-profile)). Before a source moves, [the search report](tenx-for-splunk/README.md#which-searches-change-when-a-source-moves) lists which of a search head's saved searches, alerts and dashboard panels need an edit.

The budget per service is a setting of the Receiver's [rate regulator](https://doc.log10x.com/run/receive/rate/). The regulator ships with no budget, so every line passes to Splunk until an operator sets one. A budget has two parts: a cap for each log pattern per window, and an optional total for each service per window.

The operator writes them per service in the regulator's cap and total files. A service is a Kubernetes container. Outside Kubernetes, two Fluent Bit filters make each Splunk sourcetype, index or host a service of its own: see [Budgets by Splunk Sourcetype](tenx-for-splunk/README.md#budgets-by-splunk-sourcetype). Without them, every source on a Receiver outside Kubernetes shares one budget. The regulator's action file sets what happens to a service's lines over its budget. Where it sets no action, those lines pass to Splunk.

For Splunk, the action for the lines over a budget is one of four:

- `compact` keeps every line indexed in Splunk, as compact events this app expands.
  With `outputSoftDrop true` and `receiverOptimize` unset, Fluent Bit can send the lines within the budget to the main index as written and the lines above it to a compact index, indexed without a word index and searched through `tx`: see [Lines Above a Budget in a Compact Index](tenx-for-splunk/README.md#lines-above-a-budget-in-a-compact-index).
- `tier_down` sends the lines in full text by the HTTP Event Collector to a Splunk Cloud Platform Machine Data Lake raw table, in the form Splunk documents for landing events in a raw table.
- `offload` writes the lines in full text to an S3 bucket the customer owns, laid out in the form Splunk documents for a Federated Search for Amazon S3 dataset.
- `drop` leaves the lines out, and they are lost.

[Lines Over a Budget in a Raw Table or a Federated Dataset](tenx-for-splunk/README.md#lines-over-a-budget-in-a-raw-table-or-a-federated-dataset) gives the Fluent Bit blocks for `tier_down` and `offload` and the steps in Splunk. [Security Sources](#security-sources) gives the cap file that leaves a security sourcetype uncapped.

## How It Works

A [compact event](https://doc.log10x.com/run/transform/#compact) carries the id of its template and the event's values: on a source with a field profile, as `code|value` pairs; on any other source, as plain values after a template hash. The Receiver sends each template once, the app keeps it in its template store, and `tx` puts the shared text back. A word that exists only in a template is not in the index, so a keyword search goes through `tx` to find it.

When a panel of a classic dashboard saved in this app names its source type or source in a plain `sourcetype=` or `source=` term, `dashboard.js` routes the panel's search through the app's REST endpoint, which rewrites it to expand the compact events, and the panel's SPL stays unchanged. A panel that reads compact events without naming that source type or source, or whose search the endpoint cannot rewrite, runs no job and shows a message saying what to change. Dashboards in other apps, and Dashboard Studio dashboards, write `tx` in their SPL. An alert created on the app's **Alerts** page compiles once into a native saved search.

### Ingestion Flow

The [Receiver](https://doc.log10x.com/apps/receiver/) running in [Compact mode](https://doc.log10x.com/apps/receiver/compact/) [compacts](https://doc.log10x.com/run/transform/#compact) events at the edge, and Splunk ingests them at reduced size:

```
Receiver  -->  Ingest (HEC)  -->  Template store (tenx_dml)
                             -->  Index (compact events, tenx_sourcetype as an indexed field)
```

### Search Flow

Each path through `tx` selects the compact events that can match, then [expands](https://doc.log10x.com/run/transform/#expand) them and applies the search to the original lines:

```
Search bar, Dashboard Studio, saved search:  `tx` macro  -->  prefilter (tenxprefilter)  --\
                                                                                           +-->  Expand  -->  Full results
Classic dashboard panel:  dashboard.js hook  -->  /tenx-search rewrite  -------------------/
```

[Search Cost on Compact Events](tenx-for-splunk/README.md#search-cost-on-compact-events) says what `tx` runs and what it costs per search and per expanded event.

Scheduled alerts run server-side, where the browser hook never fires. An alert created on the **Alerts** page, or through the `/tenx-alert` endpoint, is **compiled once at save time** into native SPL, a template prefilter plus the `tenx-inflate` macro, so the scheduler runs an ordinary saved search. A recompile pass refreshes prefilters as templates appear. See [SAVE_TIME_ALERTS.md](SAVE_TIME_ALERTS.md).

## Receiver-side configuration

Start the Receiver with five options in every arrangement that feeds this app; [Step 1 of the
Quickstart](#step-1-choose-where-the-receiver-runs) chooses the arrangement. `receiverOptimize true` makes it send events compact, and `groupJoinLines false` keeps each
forwarder record one Splunk event. The other three are options of the
Receiver's configuration; they can also follow `@apps/receiver` on the command line,
which replaces the values in the Receiver's configuration files. The add-on `TA-tenx-pipe` sets all five itself and takes the
field profile as its `fields` setting. With the published image, beside a Fluent
Bit container:

```
docker run -d --name tenx-receiver --network container:<Fluent Bit container> log10x/edge-10x:1.1.184 \
  @run/input/forwarder/fluentbit @apps/receiver receiverOptimize true varMaxRecurIndexes 0 \
  timestampZone UTC timestampMaxPerObject 1 groupJoinLines false @run/fields/windows-security-xml.yaml
```

The first argument names the input module for the forwarder in use, here Fluent Bit; the
[forwarder inputs](https://doc.log10x.com/run/input/forwarder/) page lists the others. The last
argument is the source's field profile, which turns on the labelled form. One Receiver takes one
profile. Sources of one sourcetype that take different profiles, such as Windows Security and Sysmon,
both `XmlWinEventLog`, are routed by `source` to a Receiver each, for example with Fluent Bit's
`rewrite_tag` filter on `$source`.

The Receiver runs in Fluent Bit's network, so restart the Receiver after each restart of Fluent Bit.
With `Retry_Limit False`, Fluent Bit keeps the records it reads in the meantime and sends them when the
Receiver is back.
Fluent Bit's side, two processes with their buffers on disk, is in the app's README:
[Fluent Bit Beside the Receiver](tenx-for-splunk/README.md#fluent-bit-beside-the-receiver), and
how the Receiver behaves through restarts and a slow destination is in
[Running the Receiver](tenx-for-splunk/README.md#running-the-receiver).

The three options live in two files of the Receiver's config folder (`$TENX_CONFIG`, mounted at
`/etc/tenx/config` in the container image):

```yaml
# pipelines/run/template/config.yaml
var:
  maxRecurIndexes: 0

# pipelines/run/transform/timestamp/config.yaml
timestamp:
  maxPerObject: 1
  zone: UTC
```

The arguments and these file settings are equivalent.

### Back-references

**Set `varMaxRecurIndexes: 0`.** The app expands templates whose values all travel in the event.
The Receiver's [`varMaxRecurIndexes`](https://doc.log10x.com/run/template/#varmaxrecurindexes)
setting lets a template refer back to an earlier value (`$N`) instead. The setting applies to the
whole Receiver process. At 0, every event expands exactly.

### Timestamps

**Set `timestampZone: UTC`** for plain compact events and for a labelled source whose timestamps
are written in UTC or carry an offset.

A timestamp with no zone marker, such as `2025-10-02 06:35:34,498`, takes the zone of the
Receiver's host clock unless `timestampZone` is set, and a plain compact event does not record
the zone. This app's `tenx-inflate` macro renders in UTC, so a Receiver on another zone shifts
expanded times by that zone's offset from UTC.

A timestamp written in UTC, ending in `Z`, `+0000` or `+00:00`, is unaffected.

A labelled template records its zone: `timestampZone` comes with it when the Receiver reads the
timestamp as local time in a zone other than UTC, such as `America/New_York`, and without it the
timestamp is in UTC. `tx` rebuilds the event from the template its id names, writing the timestamp
in the template's zone. Consume KV reads a zone from the search head's time zone files. When it
cannot read a zone, the events of that template stay compact and show on the Health page as
`no-timestamp-format`.

For a labelled source that writes local time without an offset, such as a FortiGate set to its local
zone, give the zone of the source instead, for example `timestampZone America/New_York`. The zone
applies to every source of the Receiver, so sources in different zones go to a Receiver each.

### One timestamp per event

**Set `maxPerObject: 1`** in the Receiver's timestamp configuration (`timestamp.maxPerObject`).

The Receiver records every timestamp it finds in an event as its own slot. This app stores one
timestamp format per template. At `1` the first
timestamp keeps its slot and any later one becomes an ordinary variable whose text round-trips
unchanged.

### Store-time checks

Back-references and multi-timestamp templates are detected when stored, so every expanded line is
the line the Receiver read. Through Fluent Bit, an expanded line carries LF line ends; a record that
a multiline parser joins ends with a line feed, and so does the event `tx` rebuilds from it. An
expanded line carries the `linecount` of the compact event and no `punct`
([What Splunk Indexes for a Compact Event](tenx-for-splunk/README.md#what-splunk-indexes-for-a-compact-event)).

A plain template is stored only when its text gives its template hash; a
labelled template only when its text, format and zone give its id, and refused as `template-id`
otherwise. The first template stored under a hash or an id stays: a record whose id is stored with
another template is listed on the Health page as `hash-conflict`
([Template Store Integrity](tenx-for-splunk/README.md#template-store-integrity)). A plain compact
event carries no zone, so `timestampZone: UTC` is a required setting for a source sent as plain
compact events.

An event that `tx` cannot expand stays compact and carries `tenx_expand_refused`, and the Health
page lists every refused template:

| `tenx_expand_refused` | Cause |
|---|---|
| `back-reference`, `multiple-timestamps` | The template refers back to an earlier value, or has more than one timestamp |
| `no-template` | The template is not stored |
| `empty-expansion` | The template is found and the expansion gives no text |
| `label-values` | A labelled event lacks a value its template needs |
| `no-timestamp-format` | The template contains the timestamp with no format, or in a zone the search head that runs Consume KV cannot read |

### Event time on compact events

A compact event's `_time` is the time in its original log line when the Receiver wrote one and
that time is within 2,000 days of indexing, and otherwise the time its forwarder gave it. The Receiver writes a template's timestamp as
an epoch, 13 digits for milliseconds or 19 for nanoseconds: in a plain compact event as its first
variable, and in a labelled event after its id.
The `tenx-event-time` transform sets `_time` from that epoch
while the event is parsed, when that time falls between 2,000 days before indexing and 2 days
after. The window is fixed in the transform; `MAX_DAYS_AGO` and `MAX_DAYS_HENCE` do not change
it. An event outside the window, such as a replay of logs more than 2,000 days old, takes the time
its forwarder gave it. Searches and alerts over a time range select late and replayed logs by
the time in the line. A time of day without a date takes the date on which the Receiver read the
line, and a Sysmon event is dated by its `UtcTime`, as the Sysmon add-on dates it.

The transform adds no bytes to the licence count: in the licence run published in
[log-10x/benchmarks](https://github.com/log-10x/benchmarks/tree/main/splunk-license), on Splunk 10.4.3,
`license_usage.log` counted exactly the raw text of the compact events, 74,338,244 bytes, with the transform on. The transform is a
parsing setting, so it runs where compact events are parsed (see Step 2).

### Timestamps in expanded lines

Every timestamp of a plain compact event renders in UTC for every viewer, at every hour of the year.
Checked on Splunk 9.4.15, 10.4.3 and 10.6.0.5 with 10,708 events across both 2026 daylight-saving
transitions, viewed from eight zones: every line is the UTC text. A zone in the timestamp format prints
`+0000` or `UTC`.

## Quickstart

### Prerequisites

| Requirement | Description |
|-------------|-------------|
| Splunk platform | Splunk Enterprise 9.4 through 10.6, or Splunk Cloud Platform (checked on 10.7 and 10.8 with plain compact events). Compact events in the labelled form were checked on Splunk Enterprise 10.4.3 and 10.6.2.5 and on Splunk Cloud Platform 10.8.0.2, one node, with the add-ons named in [Searches on Compact Events](#searches-on-compact-events) |
| Admin Access | Required for app installation and KV Store setup |

### Step 1: Choose Where the Receiver Runs

One question decides it: do the source's raw events depend on a heavy forwarder's index-time masks
(`SEDCMD`, `_raw` rewrites), `nullQueue` filters or index routing?

- **Yes:** the add-on `TA-tenx-pipe` runs the Receiver on the heavy forwarder. The heavy forwarder applies
  those rules to the raw events and writes the result to files the add-on reads, so the compact events carry the masked text
  and filtered events never reach it, and no HEC token is needed. When the disk of those files is full,
  Splunk does not write the events and does not report it. Steps:
  [Receiver Beside a Heavy Forwarder](tenx-for-splunk/README.md#receiver-beside-a-heavy-forwarder).
- **No:** the Receiver runs beside Fluent Bit or Fluentd, which sends to the HTTP Event Collector
  ([Fluent Bit Beside the Receiver](tenx-for-splunk/README.md#fluent-bit-beside-the-receiver)), or in
  the add-on `TA-tenx-pipe` on a Linux x86_64 Universal Forwarder
  ([setup](https://doc.log10x.com/run/input/forwarder/splunkUF/#setup)).
  There the Receiver reads each event as the host wrote it, and index-time rules apply to raw events
  only (see
  [Index-Time Rules on Compact Events](tenx-for-splunk/README.md#index-time-rules-on-compact-events)).

The Receiver writes a compact event's fields from the text of the event it receives. On a heavy
forwarder that is the text after its masks; on the other two arrangements it is the text as the host
wrote it. [Where the Receiver Runs](tenx-for-splunk/README.md#where-the-receiver-runs) compares the
three.

### Step 2: Install Splunk App

Download the package from Splunkbase, install it with Splunk's app install, and restart:

```bash
$SPLUNK_HOME/bin/splunk install app tenx-for-splunk-<version>.tar.gz
$SPLUNK_HOME/bin/splunk restart
```

In a shell without a Splunk login, add `-auth <user>:<password>` to the install.

In a distributed deployment, install the app on the search heads and on the indexers or heavy
forwarders that parse compact events, and restart each before the Receiver starts in step 5; beside
a heavy forwarder, that heavy forwarder parses them.
The compact sourcetype's parsing settings, `TRUNCATE` and the event time, apply on the instance
that parses the data. [What to Install on Each Tier](tenx-for-splunk/README.md#what-to-install-on-each-tier) lists every tier.

### Step 3: Create the Index, and the HEC Token on the HEC Route

Create an index named `tenx_dml` for template records. On the HTTP Event Collector route, create one HTTP
Event Collector token whose allowed indexes include `tenx_dml` and the compact index. The forwarder
sets the index and source type of each event it sends with that token:

| Events | Index | Source type |
|--------|-------|-------------|
| Template records | `tenx_dml` | `tenx_dml_raw_json` |
| Compact events | The compact index | `tenx_encoded` |

### Step 4: Index Compact Events Under Their Original Sourcetype

Where the compact events are parsed, on the indexers or the heavy forwarder, add this stanza to a
`local/props.conf` of the app:

```
[tenx_encoded]
TRANSFORMS-tenx_type = tenx-original-sourcetype
```

Each compact event is then indexed under the sourcetype named by its `tenx_sourcetype`, so the
add-on's field rules, event types, tags and data models read it. On Splunk Enterprise, restart
Splunk on each instance where the stanza was added, before the Receiver starts in step 5. On Splunk
Cloud Platform, set the same key through the REST API as a user with the sc_admin role, and reload
props and transforms: see step 3 of
[Compact Events Under the Original Sourcetype](tenx-for-splunk/README.md#compact-events-under-the-original-sourcetype).
Where the CIM macros that name each model's indexes, such as `cim_Authentication_indexes`, list
indexes, add the compact index to them.

The app's rules read compact events of the sourcetypes `XmlWinEventLog`, `WinEventLog`,
`fortigate_traffic`, `fortigate_utm`, `stream:dns`, `stream:ip`, `stream:tcp` and `tenx_encoded`.
Kubernetes JSON logs sent under `_json`, a sourcetype on the list of
[Indexed Fields by Sourcetype](tenx-for-splunk/README.md#indexed-fields-by-sourcetype), take indexed
fields and need no line. For a sourcetype on neither list, such as a site's own Kubernetes
JSON sourcetype, add one line to `local/props.conf` on the search heads:

```
[my_sourcetype]
REPORT-000tenxl = tenxl, tenxl-2, tenxl-any
```

The line gives each code its field name at search time. See [Labelled Compact Events](tenx-for-splunk/README.md#labelled-compact-events).

### Step 5: Configure the Receiver and Forwarder

Start the Receiver with `receiverOptimize true`, `varMaxRecurIndexes 0`, `timestampZone UTC`,
`timestampMaxPerObject 1` and `groupJoinLines false`, and with the source's field profile as the last
argument (see [Receiver-side configuration](#receiver-side-configuration); a labelled source that
writes local time without an offset takes its own zone, as in [Timestamps](#timestamps)). The image ships the
labelled profiles `windows-security-xml`, `windows-security-classic`, `sysmon`, `kubernetes-json` and
`fortigate` in `/etc/tenx/config/pipelines/run/fields/`. Set up the forwarder as the section of the
chosen arrangement shows. On the HTTP Event Collector route, the forwarder sends with the token:
templates to `tenx_dml`, and each compact event as the message with the record's metadata, among it
`tenx_sourcetype`, as indexed fields. [Fluent Bit Beside the Receiver](tenx-for-splunk/README.md#fluent-bit-beside-the-receiver)
gives the Fluent Bit configuration, with the multiline parsers of the Windows sources, and the
[setup guide](https://doc.log10x.com/apps/receiver/compact/splunk/) the Fluentd configuration.

### Step 6: Point the App at the Compact Index and Build the Field Replay

Set the `tenx-events` macro to the compact index under **Settings > Advanced search > Search macros**, for example `index=my_compact_index (sourcetype::tenx_encoded OR tenx_sourcetype::*)`. Every `tx` search, the Overview and Health pages and the field replay searches start from this macro, so it decides which indexes they read. Write each sourcetype in the indexed form `sourcetype::`, as in the example. The shipped definition names no index, so until it names the compact index they read the indexes each role searches by default.

Where an index also stores raw events of the same sources, such as those indexed before the Receiver, name them in the `tenx-raw-events` macro so that `tx` returns them too: see [Raw Events from Before the Receiver](tenx-for-splunk/README.md#raw-events-from-before-the-receiver).

`tx` applies search-time rules of a rebuilt event's original sourcetype through the field replay, which the app writes from the search head's props for the original sourcetypes it finds in the indexes the `tenx-events` macro names. With the macro set, the **Rebuild Field Replay When New** saved search, which runs every five minutes, builds the field replay of each original sourcetype within five minutes of its first compact events, and `| tenxreplay`, run once compact events are indexed, builds it at once (see [Field Replay](tenx-for-splunk/README.md#field-replay)). The Health page lists the original sourcetypes `tx` reads without their field replay, and the Labelled Field Check fails for them.

### Step 7: Load Existing Templates

The **Consume KV** saved search stores new templates every five minutes, and its first run after an install or an upgrade reads every template record in the index. To load them again after the KV collection was emptied or restored, run this once as a user with the admin or sc_admin role:

```spl
| makeresults | sendalert tenx_dml_to_kv param.from=0
```

The app's **Backfill KV** saved search carries the same search; run it from the search bar as shown above. See [Loading Templates Indexed Earlier](tenx-for-splunk/README.md#loading-templates-indexed-earlier).

As shipped, every role can read the template text in the `tenx_dml` collection and its lookup `tenx-dml-lookup`. A template record does not name the index of its compact events, so a role that reads the collection reads the templates of every compact index. To keep them to named roles, follow [Who Reads the Templates](tenx-for-splunk/README.md#who-reads-the-templates).

A Receiver writes each template record with the first event of its template after it starts, so keep the `tenx_dml` index at least as long as the longest-kept index of compact events plus the longest time a Receiver runs between restarts, and include the collection in the KV store backups. The search above rebuilds the template store from that index.

### Step 8: Verify End-to-End

Run these searches to check each stage. The searches through `tx`, the Overview page and the Health
page select compact events by the time written in each event, so for logs replayed from earlier dates,
set the time range to cover those dates. `| tenxlabelcheck` reads the labelled events of the five
minutes ending ten minutes ago, so on older logs it reports no labelled event in the window.

**Check templates are arriving:**
```spl
index=tenx_dml sourcetype=tenx_dml_raw_json | head 10
```

**Check that templates are stored:**
```spl
| inputlookup tenx-dml-lookup | stats count
```

**Check compact events expand:**
```spl
index=your_logs_index `tx` | head 10
```

**Check the fields of compact events in the labelled form, as a user with the admin or sc_admin role:**
```spl
| tenxlabelcheck
```

### Step 9: Compile Scheduled Searches

A scheduled saved search of another app, such as a detection, runs its search as written. To compile every scheduled search that can read compact events, in the app it lives in, in one scheduled run, schedule the **Compile Scheduled Searches** saved search of the Log10x App: **Settings > Searches, reports, and alerts**, then **Edit Schedule** on that search. The search ships unscheduled.

The run skips the saved searches of the apps that ship with Splunk, and a search that names only indexes or sourcetypes without compact events, such as `index=_internal`. Its results list each search and what the run did with it, and Health lists the searches it leaves for a person. `| tenxcompile restore=all` puts every search it compiled back as written.

A compiled search is the local copy of that saved search in its app. When an update of that app changes the search it ships in its `default/savedsearches.conf`, the next run of **Recompile Compiled Alerts** compiles the new search by the same rules, and a restore puts back the new search; a compiled search a person edited keeps the person's text. See [Compiling Every Scheduled Search](SAVE_TIME_ALERTS.md#compiling-every-scheduled-search).

### Upgrading

Install the new package over the installed app with the command of step 2 on the search heads and on every indexer and heavy forwarder that parses compact events, and restart Splunk on each before any Receiver that writes the labelled form starts. The app keeps its local settings: the `tenx-events` macro, saved search schedules and the template collection. Upgrade the app before the Receiver, so that the app knows every code the Receiver writes. The Labelled Field Check names on the Health page any code it meets that the app does not know, and `tx` rebuilds those events from their templates. See [Upgrading](tenx-for-splunk/README.md#upgrading).

### Moving a Source Back to Raw

A compact event's text shows every value beside its code, and the app's rules give each code its field name (`tools/label-codes.tsv` lists them). Compact events expand with the `tenx-inflate` macro, which is SPL and a lookup on the `tenx_dml` KV store collection. The app is open source under the MIT license and makes no outbound calls, so compact history stays readable with this app alone, whether or not a Receiver still runs.

To move a source back:

1. Keep the app installed: it reads the compact events already indexed, by field and through `tx`.
2. Send the source's events raw again and name them in the `tenx-raw-events` macro: one `tx` search then returns the compact events of the earlier period and the raw events of the later one.
3. Where an index must keep raw text, one search reads the compact events through `tx` and writes them into another index with `collect`: see [Re-expanding History to Raw](tenx-for-splunk/README.md#re-expanding-history-to-raw). Splunk counts the written events against the licence as new data.

## Security Sources

In compact mode the Receiver sends every event of a source to Splunk, and Splunk indexes all of them: the compact events and the events the Receiver sends as their own text.

**Detections.** A security source with a field profile, indexed under its original sourcetype, gives Splunk's detections the fields the add-on reads, from the compact events as indexed; [Searches on Compact Events](#searches-on-compact-events) gives the detection results. A detection that reads the event text goes through `tx`: the `/tenx-alert` endpoint compiles one detection, and, once scheduled, the **Compile Scheduled Searches** saved search compiles every scheduled search in the app it lives in ([Step 9](#step-9-compile-scheduled-searches)).

**Bursts.** A burst of security events, such as a brute-force run or a scan, reaches Splunk whole unless an operator has set a budget that covers its source. The Receiver's [rate regulator](https://doc.log10x.com/run/receive/rate/) ships with no cap, no total and the action `pass`. Budgets are set per service in the regulator's cap, total and action files. A service without a cap row of its own takes the cap file's `*` row, and without a `*` row the fleet-wide `absoluteCap`, which is unset by default (`absoluteCap` in the regulator's configuration file, `rateReceiverAbsoluteCap` as a Receiver launch option). A cap of 0 exempts a service from every cap, the `*` row and `absoluteCap` included. A service without an action row takes the action file's `*` row, and without one the action `pass`, under which its lines over a budget reach Splunk too.

A security source stays uncapped by configuration. Outside Kubernetes, key the budgets by sourcetype, as [Budgets by Splunk Sourcetype](tenx-for-splunk/README.md#budgets-by-splunk-sourcetype) shows; without that key every source on a Receiver shares one budget, and a `*` row caps the security source with the rest. A security sourcetype is never capped when the cap file has no row for it, no `*` row and `absoluteCap` unset, or when its row has a cap of 0, which applies under a `*` row too. With no row for it, all 4,200 lines of a burst of Windows Security events at 10 times their rate reached the Receiver's Splunk output, as the runs in that section show.

Where a budget does cover a source, its action decides where the lines over the budget go:

- `compact`: Splunk indexes them as compact events, like the rest of the source.
  Routed to a compact index ([Lines Above a Budget in a Compact Index](tenx-for-splunk/README.md#lines-above-a-budget-in-a-compact-index)), they are searched through `tx`. Keep every line of a source that feeds Enterprise Security in the main index, because correlation searches and data models read events without `tx`.
- `tier_down`: Fluent Bit sends them in full text to a Machine Data Lake raw table, and Splunk does not index them.
- `offload`: Fluent Bit writes them in full text to the customer's S3 bucket for Federated Search for Amazon S3, and Splunk does not index them.
- `drop`: the lines are lost.

Correlation searches, risk rules and data models read only what Splunk has indexed in an index. Lines in a raw table or a federated dataset are in no index, and dropped lines are gone, so a source that feeds Enterprise Security takes no budget, or the action `compact`. [Lines Over a Budget in a Raw Table or a Federated Dataset](tenx-for-splunk/README.md#lines-over-a-budget-in-a-raw-table-or-a-federated-dataset) gives how Splunk searches each store.

**Index-time masks, filters and index routing.** Sources whose raw events depend on a heavy forwarder's `SEDCMD` masks, `nullQueue` filters or index routing take the add-on `TA-tenx-pipe` on the heavy forwarder. There the heavy forwarder applies those rules to the raw events before compaction: see [Where the Receiver Runs](tenx-for-splunk/README.md#where-the-receiver-runs) and [Index-Time Rules on Compact Events](tenx-for-splunk/README.md#index-time-rules-on-compact-events).

**Data models.** For security sources, index compact events under their original sourcetype, as in [Step 4](#step-4-index-compact-events-under-their-original-sourcetype). A search by a field of the profile and a data-model search then read the compact events as indexed, and the `tx` macro returns the text the Receiver read. The [search report](tenx-for-splunk/README.md#which-searches-change-when-a-source-moves) gives `needs tx` to each saved search, alert and dashboard panel whose search terms contain a word; a search typed in the search bar runs as written.

- Sources, routes and measured results: [Sources and Routes](tenx-for-splunk/README.md#sources-and-routes)
- Event time per source: [Event Time by Source](tenx-for-splunk/README.md#event-time-by-source)
- Setup: [Fields of the Original Sourcetype](tenx-for-splunk/README.md#fields-of-the-original-sourcetype), [Labelled Compact Events](tenx-for-splunk/README.md#labelled-compact-events), [What to Install on Each Tier](tenx-for-splunk/README.md#what-to-install-on-each-tier)

## Pages

| Page | What it shows |
|------|---------------|
| **Overview** | Compact events for the chosen time range, the event text volume they save, and the reduction with the template records indexed in the range (`tenx_dml`) counted against the saving; per index and source type, the reduction of the event text alone. A row opens a search of that source over the 15 minutes up to its newest event in the range: through `tx` for a source indexed as `tenx_encoded`, and as typed for a source indexed under its original sourcetype, which returns its events in compact form until `tx` is written in the search. Event text sizes are counted in characters, estimated from a sample of the compact events; template record sizes are read from every record in the range, and event counts are exact. |
| **Health** | Eleven checks: compact events and template records arriving, templates stored and not yet stored, templates the app refuses to expand, the latest 2,000 compact events in range expanded with none left in compact form, the template store against the template index, the original sourcetypes `tx` reads without their field replay, with the fix (set the `tenx-events` macro to the compact indexes, then run `| tenxreplay`), and the original sourcetypes indexed raw with `INDEXED_EXTRACTIONS` whose compact events index no fields, with the row to add to the site lookup (see [Labelled Compact Events](tenx-for-splunk/README.md#labelled-compact-events)), the lines above budget in compact indexes (see [Lines Above a Budget in a Compact Index](tenx-for-splunk/README.md#lines-above-a-budget-in-a-compact-index)), and the searches recorded in `_audit` that read those lines without `tx`. Five events are shown as indexed beside the text a search returns, with the template store's last load. When there are any, the page lists templates the app refuses to expand, template records the app did not store, and source types with index-time masks in the search head's props, which act on raw events only (see [Index-Time Rules on Compact Events](tenx-for-splunk/README.md#index-time-rules-on-compact-events)). |
| **Search** | Splunk's search page; write `tx` in front of the search terms. |
| **Alerts** | Compile a search and a name into a saved search that runs as native SPL. Its schedule, time range and actions are set on the saved search afterwards, or sent with the search to the `/tenx-alert` endpoint (see [SAVE_TIME_ALERTS.md](SAVE_TIME_ALERTS.md)). |

## Components

| Component | Description |
|-----------|-------------|
| **Labelled Field Rules** | The transforms `tenxl`, `tenxl-2` and `tenxl-any` in `default/transforms.conf`, called by the `REPORT-000tenxl` class in `default/props.conf`, giving each pair of a compact event its field name; generated from `tools/label-codes.tsv` by `tools/gen_label_rules.py` |
| **Search Hook** | `dashboard.js`, routing each classic dashboard panel's search to the Search Handler |
| **Search Handler** | `/tenx-search` REST endpoint rewriting a search for compact events |
| **tx Macro** | Written in front of a search to search compact events by what the lines say, from the search bar, Dashboard Studio, saved searches and alerts; see [Fields of the Original Sourcetype](tenx-for-splunk/README.md#fields-of-the-original-sourcetype) |
| **tenxreplay Command** | Writes the replay macros `tx` runs, from the search head's props; run by the Rebuild Field Replay saved searches |
| **Search Report** | `bin/tenx_search_report.py`: says which saved searches, alerts and dashboard panels run unchanged or need `tx` when a source moves to compact events; see [Which Searches Change](tenx-for-splunk/README.md#which-searches-change-when-a-source-moves) |
| **tenxprefilter Command** | Run once per search by the `tx` macro; reads the search, looks up the templates that carry its words, and selects the compact events to expand |
| **tx and tenxsearch Commands** | `\| tx <search>` and `\| tenxsearch searchstring="..."`: generating commands that write every event out through Python |
| **tenxrecompile Command** | Recompiles every compiled alert so it picks up new templates |
| **tenxcompile Command** | Compiles the scheduled saved searches of every app for compact events, in the app each lives in, and puts them back with `restore` |
| **tenxlabelcheck Command** | Compares the fields of each sourcetype's compact events in the labelled form at fast and verbose mode, lists events whose template is not stored and template records Consume KV refused, names any code the app does not know, and fails when compact events of an original sourcetype sit in indexes the `tenx-events` macro does not read or have no field replay; run by admin and sc_admin |
| **Alert Compiler** | `/tenx-alert` REST endpoint compiling a search into a native scheduled alert at save time, recompiled as templates arrive |
| **Alerts Page** | Compiles, reviews and recompiles save-time alerts |
| **Template Store** | The templates searches use to expand events, in the `tenx_dml` KV store collection; a labelled template is stored under its id, marked `template_encoding=labelled` |
| **tenx-inflate Macro** | Expands each compact event with its template |
| **Consume KV Search** | Scheduled search storing new templates in the template store: a plain template only when its text gives its template hash, a labelled template only when its text, format and zone give its id; a stored template is never replaced |
| **Backfill KV Search** | The same template load from the start of the index, after the template store was emptied or restored |
| **Keep Template Answers Search** | Runs `tenxdictwarm` every 15 minutes once it is scheduled, keeping the `tx` prefilter's template answers for the words any role searched; the `tx` searches of admin and sc_admin use the kept answers, and a search by another role reads every template record; ships unscheduled |
| **Template Store Integrity and Template Store Writes** | The template text of each stored template against the template records in the index, an alert run daily; and the writes to the store, a report run by hand |
| **Recompile Compiled Alerts Search** | Runs `tenxrecompile` every 15 minutes, and after a Consume KV run that stores a new template |
| **Compile Scheduled Searches Search** | Runs `tenxcompile` every 15 minutes once it is scheduled; ships unscheduled |
| **Rebuild Field Replay Searches** | Run `tenxreplay` every hour, and every five minutes for sourcetypes not yet covered and after an app upgrade |
| **Labelled Field Check Search** | Runs `tenxlabelcheck` daily at 05:41 and alerts when a sourcetype fails |
| **Overview Page** | Compact events, volume saved and reduction per source |
| **Health Page** | Checks that events arrive, templates are stored, the latest 2,000 compact events expand and each original sourcetype has its field replay, with the last Labelled Field Check result |

## Estimate the Saving on Existing Splunk Data

To estimate the saving on existing Splunk data, point the [Log10x MCP server](https://doc.log10x.com/apps/mcp/) at the Splunk backend with read-only credentials and ask it to run a cost POC. The server pulls a representative sample via SPL, runs the 10x engine locally to rank message types, and returns a per-pattern cost and savings report with drop/compact/offload actions. Install with `claude mcp add --transport stdio --env LOG10X_API_KEY=your-api-key log10x -- npx -y log10x-mcp`.

## Documentation

For troubleshooting, advanced configuration and integration guides, see:

- [Log10x App documentation](https://doc.log10x.com/apps/receiver/compact/splunk/)
- [Save-time alert compilation](SAVE_TIME_ALERTS.md): how scheduled alerts on compact data are compiled and kept current
- [Receiver Documentation](https://doc.log10x.com/apps/receiver/)
- [Log10x Documentation](https://doc.log10x.com/)

## License

This repository is licensed under the [MIT License](LICENSE).

### Log10x Receiver license

This repository contains a Splunk app for expanding Log10x compact events. The app is open source. The Log10x Receiver that produces compact events is priced per node, at the same price for any volume, and runs on the built-in Free tier with no license token on up to 10 nodes, with no expiry. Prices and how nodes are counted are on [log10x.com/pricing](https://www.log10x.com/pricing?utm_source=github&utm_medium=readme&utm_campaign=splunk-app&utm_content=license).

| Component | License |
|-----------|---------|
| This repository (Splunk app) | MIT (open source) |
| Log10x Receiver | Free tier on up to 10 nodes; priced per node above 10 |

**What this means:**
- This Splunk app may be used, modified and distributed freely under the MIT License
- The Log10x Receiver runs with no license token on up to 10 nodes
- Above 10 nodes, the Receiver is priced per node, at the same price for any volume
- Compact events stay readable with this app alone, which makes no outbound calls: see [Keeping History Readable](tenx-for-splunk/README.md#keeping-history-readable)

**Get Started:**
- [Log10x Pricing](https://www.log10x.com/pricing?utm_source=github&utm_medium=readme&utm_campaign=splunk-app&utm_content=footer)
- [Documentation](https://doc.log10x.com)
- [Contact Sales](mailto:sales@log10x.com)

## Contributing

Contributions are welcome as pull requests to this repository.

## Support

For issues and feature requests:
- Open an issue on [GitHub](https://github.com/log-10x/splunk-app/issues)
- Contact the Log10x team at [support@log10x.com](mailto:support@log10x.com)
