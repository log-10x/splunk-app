# Log10x App

[![License](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)

The [Log10x](https://www.log10x.com/?utm_source=github&utm_medium=readme&utm_campaign=splunk-app&utm_content=hero) App searches, charts and alerts on events the Log10x Receiver made smaller before Splunk indexed them. It gives the smaller events their field names and returns the original text at search time.

- Splunk counted 48% to 63% of the raw bytes on the [test sets](#measured-licence-bytes) for Windows Security, Sysmon and Kubernetes logs.
- Splunk indexes every event.
- Field searches, data models and detections on these sources run as typed.
- The macro `tx` returns each event as the Receiver read it, byte for byte.

## Install

Download the package from [Splunkbase](https://splunkbase.splunk.com/app/9866), then install it on the search heads and on the indexers or heavy forwarders that parse the events:

```bash
$SPLUNK_HOME/bin/splunk install app tenx-for-splunk-<version>.tar.gz
$SPLUNK_HOME/bin/splunk restart
```

On Splunk Cloud Platform, install the package as an uploaded app.

The app takes effect once a Receiver sends compact events. The [Quickstart](#quickstart) has every step. A first search then looks like this:

```spl
index=app_logs earliest=-4h `tx` "payment failed" | stats count by host
```

To see what compact events would save on existing Splunk data first, [run an estimate](#estimate-the-saving-on-existing-splunk-data).

## Measured Licence Bytes

Bytes Splunk's `license_usage.log` counted, template records included, as a share of the same events indexed raw:

| Source | % of raw |
|---|---:|
| Windows Security in XML (`XmlWinEventLog`) | 47.7% |
| Windows Security as classic text (`WinEventLog`) | 53.2% |
| Kubernetes application logs in JSON | 55.6% |
| Sysmon (`XmlWinEventLog`) | 62.6% |

- The Windows XML set has 263,199 events, 95.4% of them event 4663. The classic set has 23,724 events.
- The Kubernetes set has 197,430 lines of the OpenTelemetry demo. The Sysmon set has 2,963 events.
- FortiGate events are already short `key=value` lines, so they are indexed at full size.

A separate study of 70 million events is in [log-10x/benchmarks](https://github.com/log-10x/benchmarks/tree/main/splunk-security-sources).

## What Splunk Stores

A Windows Security event in XML, with invented values:

```
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name="Microsoft-Windows-Security-Auditing" Guid="54849625-5478-4994-A5BA-3E3B0328C30D">    </Provider>    <EventID>4663</EventID>    <Version>1</Version>    <Level>0</Level>    <Task>12800</Task>    <Opcode>0</Opcode>    <Keywords>0x8020000000000000</Keywords>    <TimeCreated SystemTime='2026-03-02T14:05:11.482913Z'>    </TimeCreated>    <EventRecordID>884213</EventRecordID>    <Correlation>    </Correlation>    <Execution ProcessID="4" ThreadID="7316">    </Execution>    <Channel>Security</Channel>    <Computer>FS01.corp.example</Computer>    <Security>    </Security></System><EventData><Data Name='SubjectUserSid'>S-1-5-21-1111111111-2222222222-3333333333-1104</Data>    <Data Name='SubjectUserName'>jdoe</Data>    <Data Name='SubjectDomainName'>CORP</Data>    <Data Name='SubjectLogonId'>0x4a2c1</Data>    <Data Name='ObjectServer'>Security</Data>    <Data Name='ObjectType'>File</Data>    <Data Name='ObjectName'>D:\Shares\Finance\budget-2026.xlsx</Data>    <Data Name='HandleId'>0x1f4</Data>    <Data Name='AccessList'>%%4416
				</Data>    <Data Name='AccessMask'>0x1</Data>    <Data Name='ProcessId'>0x1a2c</Data>    <Data Name='ProcessName'>C:\Windows\explorer.exe</Data>    <Data Name='ResourceAttributes'>S:AI</Data></EventData></Event>
```

is written as:

```
~(DtwAbArubl! 1772460311482913000 EventCode=4663 AE|4663 AD|FS01.corp.example AH|0x8020000000000000 AJ|Microsoft-Windows-Security-Auditing AL|12800 AR|jdoe AP|CORP AT|S-1-5-21-1111111111-2222222222-3333333333-1104 AQ|0x4a2c1 AV+GE|C:\Windows\explorer.exe AU+G1|0x1a2c AX+GS|D:\Shares\Finance\budget-2026.xlsx AZ|File B1|%%4416 AccessMask=0x1 AY+AC|Security AB|4 AF|884213 AI|0 AK|0 AG|54849625-5478-4994-A5BA-3E3B0328C30D AM|1 AO|7316 AW|0x1f4 B2|S:AI _|2004 _|08 AN|2026-03-02T14:05:11.482913Z
```

The raw event is 1,341 bytes and the compact event is 494. Each value travels beside a two-character code, and the app gives each code its field name:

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

The text that all events of one kind share goes to Splunk once after each Receiver start, as a template record in the `tenx_dml` index. `tx` puts it back at search time.

## Searches on Compact Events

On a source with a field profile, these run as typed:

- Searches and `stats` by field, and `tstats` by a field the raw source also indexes.
- CIM data models and detections. Of 150 Splunk security_content detections, 149 returned the same rows on compact events as on raw events.
- A search for a field's value as a whole word, where white space, quotes or XML tags bound the value in the original text.

A field profile is the list of fields a source's Splunk add-on reads. The Receiver ships profiles for Windows Security, Sysmon, Kubernetes JSON and FortiGate.

Add `tx` to search the original text:

```spl
index=app_logs earliest=-4h `tx` error "payment failed"
index=app_logs earliest=-4h `tx` NOT retry status=500 | stats count by host
index=app_logs earliest=-4h `tx` checkout | rex "order=(?<order>\d+)"
```

- Write the index and time terms before `tx`, and the search terms after it.
- Use `tx` for words and phrases, for `rex`, `spath` and other commands that read `_raw`, and for sources without a field profile.
- Use `tx` for the fields add-ons read from the whole XML text, such as `EventData_Xml`.
- On Kubernetes JSON logs, use `tx` for the message and the JSON keys outside the profile.
- Set a time range. `tx` with no narrowing word expands every event in it.

More: [what `tx` runs](tenx-for-splunk/README.md#search-cost-on-compact-events), and [which saved searches need it](tenx-for-splunk/README.md#which-searches-change-when-a-source-moves) before a source moves.

## Quickstart

### Prerequisites

- Splunk 10, Enterprise or Cloud Platform, with an admin role (sc_admin on Splunk Cloud Platform).
- The Log10x Receiver at release 1.1.184 or later.

### Step 1: Choose Where the Receiver Runs

Choose by one question: do the source's events depend on a heavy forwarder's masks (`SEDCMD`), `nullQueue` filters or index routing?

| Answer | Where the Receiver runs |
|---|---|
| Yes | In the add-on `TA-tenx-pipe` on that heavy forwarder, Linux x86_64 ([steps](https://doc.log10x.com/run/input/forwarder/splunkUF/#heavy-forwarder)) |
| No | Beside Fluent Bit or Fluentd ([steps](tenx-for-splunk/README.md#fluent-bit-beside-the-receiver)), or in the add-on on a Linux x86_64 Universal Forwarder ([steps](https://doc.log10x.com/run/input/forwarder/splunkUF/#setup)) |

On a heavy forwarder, masks and filters run before compaction. In the other two places they act on raw events only.

### Step 2: Install the App

Run the [install commands](#install) on the search heads and on the instances that parse compact events, and restart each before the Receiver starts. In a shell without a Splunk login, add `-auth <user>:<password>`.

Beside a heavy forwarder, that heavy forwarder parses the events and needs the app only for a sourcetype with a field profile. [What to Install on Each Tier](tenx-for-splunk/README.md#what-to-install-on-each-tier) lists every tier.

### Step 3: Create the Index and the Token

Create an index named `tenx_dml`. On the HTTP Event Collector route, also create one token whose allowed indexes are `tenx_dml` and the compact index. The forwarder sets these on each event:

| Events | Index | Source type |
|--------|-------|-------------|
| Template records | `tenx_dml` | `tenx_dml_raw_json` |
| Compact events | The compact index | `tenx_encoded` |

Keep `tenx_dml` at least as long as the longest-kept index of compact events plus the longest time a Receiver runs between restarts. The app rebuilds its template store from that index.

### Step 4: Index Compact Events Under Their Original Sourcetype

Where the compact events are parsed, add this to a `local/props.conf` of the app and restart Splunk before the Receiver starts:

```
[tenx_encoded]
TRANSFORMS-tenx_type = tenx-original-sourcetype
```

On Splunk Cloud Platform, set the same key [through the REST API](tenx-for-splunk/README.md#compact-events-under-the-original-sourcetype) as a user with the sc_admin role.

- Where CIM macros such as `cim_Authentication_indexes` list indexes, add the compact index to them.
- The app covers `XmlWinEventLog`, `WinEventLog`, `_json`, `fortigate_traffic`, `fortigate_utm`, `stream:dns`, `stream:ip` and `stream:tcp`.

For any other sourcetype with a field profile, add one line to `local/props.conf` on the search heads:

```
[my_sourcetype]
REPORT-000tenxl = tenxl, tenxl-2, tenxl-any
```

### Step 5: Start the Receiver

With the published image, beside a Fluent Bit container:

```
docker run -d --name tenx-receiver --network container:<Fluent Bit container> log10x/edge-10x:1.1.184 \
  @run/input/forwarder/fluentbit @apps/receiver receiverOptimize true varMaxRecurIndexes 0 \
  timestampZone UTC timestampMaxPerObject 1 groupJoinLines false @run/fields/windows-security-xml.yaml
```

The last argument is the source's field profile: `windows-security-xml`, `windows-security-classic`, `sysmon`, `kubernetes-json` or `fortigate`. [Receiver-side configuration](#receiver-side-configuration) explains the other options.

`TA-tenx-pipe` sets them itself and takes the profile as its `fields` setting. On a heavy forwarder, the rules `tenx_compact_sysmon` and `tenx_compact_windows_security_xml` carry their own profile, and `fields` applies to `tenx_compact`.

Then set up the forwarder: [Fluent Bit](tenx-for-splunk/README.md#fluent-bit-beside-the-receiver), or the [other forwarders](https://doc.log10x.com/apps/receiver/compact/splunk/).

### Step 6: Point the App at the Compact Index

Under **Settings > Advanced search > Search macros**, set `tenx-events` to the compact index:

```spl
index=my_compact_index (sourcetype::tenx_encoded OR tenx_sourcetype::*)
```

`tx`, Overview and Health read the indexes this macro names. On the heavy forwarder route, compact events keep the index of their raw events, so name that index.

- To include raw events indexed before the Receiver, name them in the [`tenx-raw-events` macro](tenx-for-splunk/README.md#raw-events-from-before-the-receiver).
- Within five minutes of the first events, the app builds the add-on fields `tx` returns. `| tenxreplay` builds them at once.

### Step 7: Check

Set a time range that covers the times written in the events. The first search shows templates arriving, the second shows them stored, and the third returns events in their original text:

```spl
index=tenx_dml sourcetype=tenx_dml_raw_json | head 10
```
```spl
| inputlookup tenx-dml-lookup | stats count
```
```spl
index=my_compact_index `tx` | head 10
```

The app stores new templates every five minutes. Until then, `tx` returns an event of a new template in its compact form. An alert through `tx` therefore looks back more than five minutes.

`| tenxlabelcheck`, run with an admin role, compares the fields of recent compact events at fast and verbose mode.

To load every template again after the KV store was emptied or restored, run this as admin or sc_admin:

```spl
| makeresults | sendalert tenx_dml_to_kv param.from=0
```

### Step 8: Limit Who Reads the Templates

As shipped, every role can read the template text in the `tenx_dml` collection and its lookup `tenx-dml-lookup`. A template record does not name the index of its compact events, so a role that reads the collection reads the templates of every compact index. To keep them to named roles, follow [Who Reads the Templates](tenx-for-splunk/README.md#who-reads-the-templates).

### Step 9: Compile Scheduled Searches

To run the scheduled searches of other apps on compact events, schedule **Compile Scheduled Searches** under **Settings > Searches, reports, and alerts**. Each search stays in its own app, and `| tenxcompile restore=all` puts them all back as written.

See [Compiling Every Scheduled Search](SAVE_TIME_ALERTS.md#compiling-every-scheduled-search).

## Receiver-side configuration

| Option | Value | What it does |
|---|---|---|
| `receiverOptimize` | `true` | Sends events compact |
| `varMaxRecurIndexes` | `0` | Sends every value with its event, so each event expands exactly |
| `timestampZone` | `UTC` | Reads a time with no offset as UTC |
| `timestampMaxPerObject` | `1` | Keeps one timestamp per event, and later ones as plain text |
| `groupJoinLines` | `false` | Keeps one forwarder record as one Splunk event |

One Receiver takes one field profile. Sources of one sourcetype with different profiles, such as Windows Security and Sysmon, go to a Receiver each, for example with Fluent Bit's `rewrite_tag` filter on `$source`.

Restart the Receiver after each restart of Fluent Bit. [Running the Receiver](tenx-for-splunk/README.md#running-the-receiver) covers restarts and a slow destination.

### Timestamps

Keep `timestampZone UTC` for a source without a field profile, and for times written in UTC or with an offset.

A source with a field profile that writes local time without an offset takes its own zone, for example `timestampZone America/New_York`. The zone applies to the whole Receiver, so sources in different zones go to a Receiver each.

### Event time on compact events

A compact event's `_time` is the time in its original line, when that time is between 2,000 days before indexing and 2 days after. Otherwise it is the time the forwarder gave the event.

- A time of day without a date takes the date on which the Receiver read the line.
- A Sysmon event is dated by its `UtcTime`, as the Sysmon add-on dates it.

## Setup by Splunk Pricing Type

- On ingest pricing, Splunk counts a compact event as its text and a template record as its whole text. See [What Splunk Counts](tenx-for-splunk/README.md#what-splunk-counts).
- On activity-based pricing, the ingest counter counts the same bytes. The search counter weights each search by the data it scans.
- On workload pricing, set a budget per service in the Receiver. Lines over the budget can go to an S3 bucket the customer owns.

The Receiver's [rate regulator](https://doc.log10x.com/run/receive/rate/) holds the budgets, and every line passes until an operator sets one. A service is a Kubernetes container, or a [Splunk sourcetype](tenx-for-splunk/README.md#budgets-by-splunk-sourcetype) outside Kubernetes. Each service takes one action for its lines over the budget:

| Action | Where the lines go |
|---|---|
| `compact` | Splunk, as compact events, optionally to a [compact index](tenx-for-splunk/README.md#lines-above-a-budget-in-a-compact-index) |
| `tier_down` | A Splunk Cloud Platform [Machine Data Lake raw table](tenx-for-splunk/README.md#lines-over-a-budget-in-a-raw-table-or-a-federated-dataset), in full text |
| `offload` | The customer's S3 bucket, in full text, in the layout of a [Federated Search dataset](tenx-for-splunk/README.md#lines-over-a-budget-in-a-raw-table-or-a-federated-dataset) |
| `drop` | Nowhere: the lines are lost |

## Security Sources

Keep every line of a source that feeds Enterprise Security in the main index. Correlation searches, risk rules and data models read only what Splunk has indexed in an index.

- Give the source a field profile and index it under its original sourcetype ([Step 4](#step-4-index-compact-events-under-their-original-sourcetype)).
- Leave it without a budget, or give it the action `compact`.
- Outside Kubernetes, [key the budgets by sourcetype](tenx-for-splunk/README.md#budgets-by-splunk-sourcetype). Without that key, every source on a Receiver shares one budget.
- Under a `*` row or an `absoluteCap`, add a row for the source with a cap of 0, which exempts it.
- Compile a detection that reads the event text on the **Alerts** page, or with [Step 9](#step-9-compile-scheduled-searches).

Reference: [sources and routes](tenx-for-splunk/README.md#sources-and-routes) and [event time by source](tenx-for-splunk/README.md#event-time-by-source).

## Pages

| Page | What it shows |
|------|---------------|
| **Overview** | Events, volume saved and reduction, per index and source type |
| **Health** | Whether events arrive, templates are stored and events expand |
| **Search** | Splunk's search page |
| **Alerts** | Compiles a search into a saved search that runs as native SPL ([Save-time alerts](SAVE_TIME_ALERTS.md)) |

Overview gives the event text volume saved, and the reduction with the template records indexed in the range (`tenx_dml`) counted against the saving.

A row opens a search of that source over the 15 minutes up to its newest event in the range: through `tx` for a source indexed as `tenx_encoded`, and as typed for a source indexed under its original sourcetype.

Panels of a classic dashboard saved in this app need no edit when they name the sourcetype or source of the compact events. Panels elsewhere, and in Dashboard Studio, write `tx`.

## Upgrading

1. Install the new package with the commands of [Install](#install) on the search heads and on every instance that parses compact events.
2. Restart Splunk on each.
3. Upgrade the Receiver after the app, so that the app knows every field code the Receiver writes.

The app keeps its macros, schedules and templates.

## Moving a Source Back to Raw

Compact history stays readable with this app alone, whether or not a Receiver still runs.

1. Keep the app installed.
2. Send the source's events raw again, and name them in the `tenx-raw-events` macro. One `tx` search then returns both periods.
3. Where an index must hold raw text, [write the expanded events into it](tenx-for-splunk/README.md#re-expanding-history-to-raw). Splunk counts them as new data.

## Troubleshooting

An event that `tx` cannot expand stays compact and carries the reason in the field `tenx_expand_refused`:

| `tenx_expand_refused` | What to do |
|---|---|
| `no-template` | Wait for the next template load, within five minutes, or run the load in [Step 7](#step-7-check) |
| `back-reference` | Start the Receiver with `varMaxRecurIndexes 0` |
| `multiple-timestamps` | Start the Receiver with `timestampMaxPerObject 1` |
| `label-values`, `empty-expansion`, `no-timestamp-format`, `hash-mismatch` | Open the Health page, which lists the template |

Searches that stop or return nothing: [Troubleshooting](tenx-for-splunk/README.md#troubleshooting) in the app's reference.

## Estimate the Saving on Existing Splunk Data

The [Log10x MCP server](https://github.com/log-10x/log10x-mcp) reads a sample of Splunk events through an AI assistant and runs the engine locally. To add it to Claude Code:

```bash
claude mcp add --env SPLUNK_HOST=https://<search head>:8089 --env SPLUNK_TOKEN=<token> --transport stdio log10x -- npx -y log10x-mcp
```

Then ask: "Run a cost POC on our Splunk index `main`."

## Price

The Log10x engine is free on up to 10 nodes with no licence token, and priced per node above that. See [pricing](https://www.log10x.com/pricing?utm_source=github&utm_medium=readme&utm_campaign=splunk-app&utm_content=license).

This app is open source under the [MIT License](LICENSE).

## Documentation and Support

- [Setup guide](https://doc.log10x.com/apps/receiver/compact/splunk/) for each forwarder
- [App reference](tenx-for-splunk/README.md): macros, commands, settings and distributed deployments
- [Save-time alerts](SAVE_TIME_ALERTS.md)
- [Blog: Search compact logs in Splunk](https://www.log10x.com/blog/cutting-splunk-log-storage/?utm_source=github&utm_medium=readme&utm_campaign=splunk-app&utm_content=blog)
- Issues and feature requests: [GitHub](https://github.com/log-10x/splunk-app/issues) or [support@log10x.com](mailto:support@log10x.com)

## Contributing

Contributions are welcome as pull requests. To run the tests:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r tests/requirements-test.txt
pytest tests/
```
