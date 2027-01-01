# Log10x App

The Log10x App searches, charts and alerts on events the Log10x Receiver made smaller before Splunk indexed them. Splunk indexes every event, and its licence counts fewer bytes. The app gives the smaller events their field names and returns the original text at search time.

Setup takes six steps, in [Setup](#setup). A first search looks like this:

```spl
index=myindex earliest=-4h `tx` "payment failed" NOT retry status=500 | stats count by host
```

## Contents

- [One Event, Before and After](#one-event-before-and-after)
- [Measured Licence Bytes](#measured-licence-bytes)
- [Requirements](#requirements)
- [Setup](#setup)
- [Searching Compact Events](#searching-compact-events)
- [Which Searches Change When a Source Moves](#which-searches-change-when-a-source-moves)
- [Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver)
- [Receiver Beside a Heavy Forwarder](#receiver-beside-a-heavy-forwarder)
- [Budgets by Splunk Sourcetype](#budgets-by-splunk-sourcetype)
- [Administration](#administration)
- [Reference](#reference)
- [Troubleshooting](#troubleshooting)

## One Event, Before and After

A Windows Security event 4663 in XML, 1,341 bytes with invented values, is indexed as these 494 bytes:

```
~(DtwAbArubl! 1772460311482913000 EventCode=4663 AE|4663 AD|FS01.corp.example AH|0x8020000000000000 AJ|Microsoft-Windows-Security-Auditing AL|12800 AR|jdoe AP|CORP AT|S-1-5-21-1111111111-2222222222-3333333333-1104 AQ|0x4a2c1 AV+GE|C:\Windows\explorer.exe AU+G1|0x1a2c AX+GS|D:\Shares\Finance\budget-2026.xlsx AZ|File B1|%%4416 AccessMask=0x1 AY+AC|Security AB|4 AF|884213 AI|0 AK|0 AG|54849625-5478-4994-A5BA-3E3B0328C30D AM|1 AO|7316 AW|0x1f4 B2|S:AI _|2004 _|08 AN|2026-03-02T14:05:11.482913Z
```

Each value travels beside a two-character code, and the app gives each code its field name: `AE|4663` is `EventID`, and `AD|FS01.corp.example` is `Computer`. The text all events of one kind share goes to Splunk once after each Receiver start, as a template record in the `tenx_dml` index.

## Measured Licence Bytes

Bytes Splunk's `license_usage.log` counted, template records included, as a share of the same events indexed raw:

| Source | % of raw |
|---|---:|
| Windows Security in XML, 95.4% of it event 4663 | 47.7% |
| Windows Security as classic text | 53.2% |
| Kubernetes application logs in JSON | 55.6% |
| Sysmon | 62.6% |

FortiGate events are already short `key=value` lines, so they are indexed at full size.

## Requirements

- Splunk 10, Enterprise or Cloud Platform, with an admin role (sc_admin on Splunk Cloud Platform).
- The Log10x Receiver at release 1.1.184 or later.
- Linux x86_64 for the forwarder add-on `TA-tenx-pipe`.

## Setup

### Step 1: Choose Where the Receiver Runs

Choose by one question: do the source's events depend on a heavy forwarder's masks (`SEDCMD`), `nullQueue` filters or index routing?

| Answer | Where the Receiver runs |
|---|---|
| Yes | In the add-on `TA-tenx-pipe` on that heavy forwarder, Linux x86_64 ([steps](https://doc.log10x.com/run/input/forwarder/splunkUF/#heavy-forwarder)) |
| No | Beside Fluent Bit or Fluentd ([steps](#fluent-bit-beside-the-receiver)), or in the add-on on a Linux x86_64 Universal Forwarder ([steps](https://doc.log10x.com/run/input/forwarder/splunkUF/#setup)) |

On a heavy forwarder, masks and filters run before compaction. In the other two places they act on raw events only.

### Step 2: Install the App

Install the package on the search heads and on the instances that parse compact events ([What to Install on Each Tier](#what-to-install-on-each-tier)). Restart each before the Receiver starts:

```bash
$SPLUNK_HOME/bin/splunk install app tenx-for-splunk-<version>.tar.gz
$SPLUNK_HOME/bin/splunk restart
```

In a shell without a Splunk login, add `-auth <user>:<password>`. On Splunk Cloud Platform, install the package as an uploaded app.

### Step 3: Create the Index and the Token

Create an index named `tenx_dml` for template records:

- On a standalone instance: `curl -k -u admin https://localhost:8089/services/data/indexes -d name=tenx_dml`
- On an indexer cluster: a `[tenx_dml]` stanza with `repFactor = auto` in an `indexes.conf` of the cluster bundle.

On the HTTP Event Collector route, create a token whose allowed indexes include `tenx_dml` and the compact index. Template records arrive as sourcetype `tenx_dml_raw_json`, and compact events as `tenx_encoded`.

### Step 4: Index Compact Events Under Their Original Sourcetype

For a source with a field profile, add the `props.conf` line of [Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype) where the compact events are parsed.

### Step 5: Start the Receiver

Start the Receiver with `receiverOptimize true`, `varMaxRecurIndexes 0`, `timestampZone UTC`, `timestampMaxPerObject 1` and `groupJoinLines false`, and the source's field profile last.

`TA-tenx-pipe` sets these itself and takes the profile as its `fields` setting. On a heavy forwarder, the rules `tenx_compact_sysmon` and `tenx_compact_windows_security_xml` carry their own profile, and `fields` applies to `tenx_compact`.

The image `log10x/edge-10x:1.1.184` ships the profiles `windows-security-xml`, `windows-security-classic`, `sysmon`, `kubernetes-json` and `fortigate`. One Receiver takes one profile.

A source with a field profile that writes local time without an offset takes its own zone in place of UTC.

### Step 6: Point the App at the Compact Index

Under **Settings > Advanced search > Search macros**, set `tenx-events` to the compact index:

```spl
index=my_compact_index (sourcetype::tenx_encoded OR tenx_sourcetype::*)
```

`tx`, Overview and Health read the indexes this macro names. Without an index in it, they read the indexes each role searches by default.

On the heavy forwarder route, compact events keep the index of their raw events, so name that index.

Within five minutes of the first events, **Rebuild Field Replay When New** builds the add-on fields `tx` returns. `| tenxreplay` builds them at once.

### Check the Setup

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

`| tenxlabelcheck`, run as admin or sc_admin, compares the fields of each sourcetype's compact events at fast and verbose mode.

### What to Install on Each Tier

| Tier | What to install |
|---|---|
| Search heads (through the deployer for a search head cluster) | the `_search_heads` package or the whole app, and the add-ons of the original sourcetypes |
| Indexers (through the cluster manager's bundle) | the `_indexers` package and the add-ons |
| Heavy forwarders that parse the compact events | the `_indexers` package and the add-ons, and `TA-tenx-pipe` where the heavy forwarder compacts events |
| Universal Forwarders | the add-on `TA-tenx-pipe` where the forwarder compacts its own log files, and nothing of 10x elsewhere |

In a distributed deployment, run this once on a clean copy of the package. It writes the `_indexers` and `_search_heads` packages:

```bash
$SPLUNK_HOME/bin/slim partition tenx-for-splunk-<version>.tar.gz
```

Each archive it writes holds a folder with the package archive inside.

- The whole app also works on indexers and heavy forwarders.
- Replacing the whole app with the `_indexers` package, or the reverse, takes one rolling restart.
- The templates reach the indexers in the knowledge bundle, about a minute after they are stored.

### Splunk Cloud Platform

Install the app as an uploaded app, and set the `props.conf` line of the next section through the REST API as sc_admin.

### Compact Events Under the Original Sourcetype

Use this for every source with a field profile. An add-on keys its field rules, event types and tags on its sourcetype, and this setting gives compact events that sourcetype.

1. Give the Receiver the source's field profile as its last argument, such as `@run/fields/windows-security-xml.yaml`.
2. Send `tenx_sourcetype`, the original sourcetype, as an indexed field of each event. [Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver) has the lines.
3. Where the compact events are parsed, add this to a `local/props.conf` of the app and restart Splunk:

   ```
   [tenx_encoded]
   TRANSFORMS-tenx_type = tenx-original-sourcetype
   ```

4. Where CIM macros such as `cim_Authentication_indexes` list indexes, add the compact index to them.
5. Check the result with `| tstats count where index=<compact index> by sourcetype`.

On Splunk Cloud Platform, step 3 is a REST call as a user with the sc_admin role:

- POST `TRANSFORMS-tenx_type=tenx-original-sourcetype` to `/servicesNS/nobody/tenx-for-splunk/configs/conf-props/tenx_encoded`.
- GET `/services/configs/conf-props/_reload` and `/services/configs/conf-transforms/_reload`.
- Through Splunk Web's REST proxy, put `/en-US/splunkd/__raw` before the path.

To limit the rule to some sources, put the line in a `[source::<source>]` or `[host::<host>]` stanza in place of `[tenx_encoded]`.

The app covers `XmlWinEventLog`, `WinEventLog`, `_json`, `fortigate_traffic`, `fortigate_utm`, `stream:dns`, `stream:ip` and `stream:tcp`. For any other sourcetype, add one line to `local/props.conf` on the search heads:

```
[my_sourcetype]
REPORT-000tenxl = tenxl, tenxl-2, tenxl-any
```

### Indexed Fields by Sourcetype

For the sourcetypes Splunk ships with `INDEXED_EXTRACTIONS` (`_json`, `csv`, `psv`, `tsv`, `iis` and `exchange`), `tstats` by a profile field works on compact events as it does on raw ones.

To add a sourcetype to that list, or take one off:

1. Copy the `[tenxi-contract]` stanza of `default/transforms.conf` to `local/transforms.conf` of this app, on the indexers, heavy forwarders and search heads.
2. Change the list in its `in(...)`, and restart the indexers and heavy forwarders.
3. For a sourcetype taken off the list, add its `REPORT-000tenxl` line to `local/props.conf` on the search heads.

An upgrade keeps the `local` folder. Compare the stanza with the new default after an upgrade. Check 9 of the Health page names each sourcetype the list is missing.

### Raw Events from Before the Receiver

To have `tx` return the raw events of a source as well, name them in the `tenx-raw-events` macro by index and sourcetype:

```spl
index=web (sourcetype::access_combined OR sourcetype::fortigate_traffic)
```

`tx` shows a warning when the indexes it reads hold raw events of a compact source that this macro does not name.

## Searching Compact Events

On a source with a field profile, indexed under its original sourcetype, field searches, `stats`, data models and detections run as typed. Of 150 Splunk security_content detections, 149 returned the same rows on compact events as on raw events.

Write `tx` in front of the search terms for anything that reads the original text:

```spl
index=myindex earliest=-4h `tx` "payment failed"
index=wineventlog `tx` EventCode=4625 4625 | stats count by user
index=myindex earliest=-4h `tx` checkout | spath
```

### Rules for `tx`

- The index, host and time terms go before `tx`. The search terms go after it.
- After `tx`, phrases, `field=value`, `IN (...)`, `NOT`, `OR` and parentheses behave as on the original data.
- To search by the original sourcetype, write `tenx_sourcetype=<sourcetype>` before `tx`.
- Inside `append`, `join` or another macro, `tx` expands every event in range, so set a narrow range there.
- On Kubernetes JSON logs, use `tx` for the message and the JSON keys outside the profile.
- The app stores new templates every five minutes. An alert through `tx` therefore looks back more than five minutes.
- Use the **Alerts** page for alerts, which compiles each one to native SPL.

The sourcetype before `tx` is the compact sourcetype (`sourcetype=tenx_encoded`); each event's original sourcetype is in the field `tenx_sourcetype`, and `tx` gives it to each event as `sourcetype`.

A search word after `tx` with a comma outside quotes, such as `4625,` in `4625, 4624`, is matched literally by Splunk, so the search stops with a message. Remove the comma, or put the text in quotes.

### Dashboards

Panels of a classic dashboard saved in this app need no edit when they name the sourcetype or source of the compact events. Panels in other apps, and in Dashboard Studio, write `tx`.

To cover the classic dashboards of another app, copy `appserver/static/dashboard.js` into it.

### Search Cost on Compact Events

| Search | What it reads |
|---|---|
| Fields of a field profile, data models, `tstats` and counts by index, host or source | The compact events as indexed, with nothing expanded |
| `tx` with a word or phrase | The events whose value or template carries the word |
| `tx` with only a field, a tag or `NOT` | Every compact event in range |

To narrow a field search through `tx`, write the value as a word too: `EventCode=4625 4625`.

An alert compiled on the **Alerts** page runs no Python at run time ([Save-time alert compilation](https://github.com/log-10x/splunk-app/blob/main/SAVE_TIME_ALERTS.md)).

### Words Under `NOT`

Under `NOT`, write whole words or `field=value`.

Outside `NOT`, a wildcard inside a word (`Se*Privilege`) and `TERM()` of part of a longer term
(`TERM(10.2.236.94)` inside `client_ip=10.2.236.94`) match as on the original lines. Under `NOT`
through the `tx` macro, these two kinds of word can return fewer events than on the original
lines. Under `NOT` in `| tx`, the same words give the exact opposite of the word, which can be more
events than Splunk's own `NOT` returns on the original lines. `TERM()` of text that contains a
major breaker, outside `NOT`, and `NOT CASE()` return every event they return on the original
lines and can return more. Under `NOT` through the macro, such a `TERM()` can return fewer.

## Which Searches Change When a Source Moves

`bin/tenx_search_report.py` lists the saved searches, alerts and dashboard panels of a search head, and says what each needs when a source moves to compact events. It changes nothing, starts no search, and runs with Python 3.9 or later.

```sh
TENX_SPLUNKD_TOKEN=<token> python3 tenx-for-splunk/bin/tenx_search_report.py \
  --splunkd https://<search head>:8089 --sourcetype XmlWinEventLog --index wineventlog \
  --csv report.csv
```

- `--sourcetype` and `--index` name what moves, each as often as needed.
- `--tls-verify off` is for a management port with Splunk's default self-signed certificate.
- `--app <app>` reports one app.
- `--dir <copy of etc>` in place of `--splunkd` reads a copy of the `etc/apps` and `etc/users` folders.
- `--indexed-as original` or `--indexed-as tenx_encoded` names the sourcetype compact events take.

The CSV file gives each search with `tx` in place where one is needed.

| Verdict | Meaning |
|---|---|
| unchanged | Returns what it returns on the raw events |
| runs as typed | Reads only fields listed as attached |
| needs tx | Takes `tx` in front of its search terms |
| check by hand | Has a part the report does not read, named in the reason |
| limit | Matches one of the rules below, quoted in the reason |
| not classified | Has a macro, subsearch or token the report cannot expand |
| not affected | Reads none of the moved data |

For events indexed under their original sourcetype, list the fields the Receiver attaches to every event of a sourcetype. The report then finds the searches that run as typed:

```sh
python3 tenx-for-splunk/bin/tenx_search_report.py --dir <copy of etc> \
  --sourcetype XmlWinEventLog --index wineventlog --indexed-as original \
  --attached-field XmlWinEventLog:EventCode --attached-fields-file attached.txt --csv report.csv
```

### Rules the Report Quotes

- A word that exists only in a template is not in the index, so a plain keyword search over compact data finds the events where the word is a value and misses the others.
- Without `tx`, a keyword search over compact data returns only the events where the word is a value, and a search with no keywords returns compact `~hash,...` rows.

For events indexed as `tenx_encoded`:

- Data models and their accelerations read the original sourcetype's fields. A compact event does not carry them, so data models do not count it.
- `tstats` reads the indexed sourcetype, which on a compact event stays the compact one. A `tstats` search by or on the original sourcetype therefore counts no compact events. The original sourcetype is in `tenx_sourcetype`, for example `where (sourcetype=XmlWinEventLog OR tenx_sourcetype=XmlWinEventLog)`.

For events indexed under their original sourcetype:

- Compact events indexed under their original sourcetype carry the attached fields and that sourcetype: the data models that [Sources and Routes](#sources-and-routes) lists for their source count them.
- Over the compact index, `| tstats count where index=<compact index> by sourcetype` counts the source's compact events under the original sourcetype.
- A search on the attached fields and a data-model search return what raw returns.

For expanded events:

- Splunk computes `linecount` from the compact text it indexes, and an event the Receiver sends has no `punct`, so on expanded events the two differ from the raw event's.
- With the Windows add-on's index-time XML profile, three fields that depend on that indexing (`xmlns`, `vendor_privilege`, `privilege_id`) are not on expanded events.

## Fluent Bit Beside the Receiver

Two Fluent Bit processes run beside the Receiver. The first reads the logs and hands each record to the Receiver. The second takes the events back and sends them to the HTTP Event Collector (HEC).

```sh
docker run -d --name tenx-fluentbit-in --network <network> \
  -v <fluent-bit-in.conf>:/fluent-bit/etc/fluent-bit.conf:ro \
  -v <tenx-parsers.conf>:/fluent-bit/etc/tenx-parsers.conf:ro -v <log folder>:/logs fluent/fluent-bit:5.1.5
docker run -d --name tenx-receiver --network container:tenx-fluentbit-in log10x/edge-10x:1.1.184 \
  @run/input/forwarder/fluentbit @apps/receiver receiverOptimize true varMaxRecurIndexes 0 \
  timestampZone UTC timestampMaxPerObject 1 groupJoinLines false @run/fields/<field profile>.yaml
docker run -d --name tenx-fluentbit-back --network container:tenx-fluentbit-in --env-file <env file> \
  -v <fluent-bit-back.conf>:/fluent-bit/etc/fluent-bit.conf:ro -v <log folder>:/logs fluent/fluent-bit:5.1.5
```

- `<network>` is a Docker network from which the HEC is reachable.
- The env file sets `HEC_TOKEN=<HEC token>`, for a token that may write to `tenx_dml` and the compact index.
- Each source with another field profile runs its own set of three containers.
- After each restart of the first container, restart the other two, which share its network.

The first process, `fluent-bit-in.conf`, with one `tail` input per log file:

```
[SERVICE]
    storage.path      /logs/flb-storage
    Parsers_File      /fluent-bit/etc/tenx-parsers.conf

[INPUT]
    Name              tail
    Path              /logs/<log file>
    DB                /logs/<log file>.db
    Tag               src.app
    Read_from_Head    true
    storage.type      filesystem
    Buffer_Chunk_Size 64k
    Buffer_Max_Size   2M
    multiline.parser  <parser of the source>

[OUTPUT]
    Name              forward
    Match             src.*
    Host              127.0.0.1
    Port              24224
    Retry_Limit       False
```

`tenx-parsers.conf` has a multiline parser for each source whose events span several lines. Use `win_xml` for Windows Security and Sysmon XML, and `win_classic` for classic text. Leave the `multiline.parser` line out for one event per line.

```
[MULTILINE_PARSER]
    name          win_xml
    type          regex
    flush_timeout 30000
    rule          "start_state"  "/^<Event/"       "cont"
    rule          "cont"         "/^(?!<Event)/"   "cont"

[MULTILINE_PARSER]
    name          win_classic
    type          regex
    flush_timeout 30000
    rule          "start_state"  "/^\d{2}\/\d{2}\/\d{4} \d{1,2}:\d{2}:\d{2} [AP]M$/"       "cont"
    rule          "cont"         "/^(?!\d{2}\/\d{2}\/\d{4} \d{1,2}:\d{2}:\d{2} [AP]M$)/"   "cont"
```

The second process, `fluent-bit-back.conf`:

```
[SERVICE]
    storage.path      /logs/flb-storage-back
    HTTP_Port         2021

[INPUT]
    Name              forward
    Listen            0.0.0.0
    Port              24225
    Tag_Prefix        tenx.
    storage.type      filesystem

[OUTPUT]
    Name              splunk
    Match             tenx.tenx-template
    Host              <HEC host>
    Port              8088
    Splunk_Token      ${HEC_TOKEN}
    TLS               On
    TLS.Verify        Off
    event_index       tenx_dml
    event_source      fluent-bit-tenx
    event_sourcetype  tenx_dml_raw_json
    Retry_Limit       False

[FILTER]
    Name              modify
    Match             tenx.src.app
    Add               tenx_sourcetype <original sourcetype>
    Add               host <host of the raw events>

[OUTPUT]
    Name              splunk
    Match             tenx.src.app
    Host              <HEC host>
    Port              8088
    Splunk_Token      ${HEC_TOKEN}
    TLS               On
    TLS.Verify        Off
    event_index       <compact index>
    event_sourcetype  tenx_encoded
    event_host        $host
    event_source      <source of the raw events>
    event_key         $log
    event_field       tenx_sourcetype $tenx_sourcetype
    Retry_Limit       False
```

- `event_source` is the source of the raw events, which the add-ons read, such as `XmlWinEventLog:Security`.
- Where records carry their own `host` and `source` keys, use `event_host $host` and `event_source $source`, and leave the `host` line out of the filter.
- Match each source's own tag, since `tenx.*` also matches the Receiver's status record.
- `TLS.Verify Off` is for Splunk's default self-signed certificate. With a certificate from a trusted authority, use `TLS.Verify On`.
- For FortiGate, set `tenx_sourcetype` to `fortigate_traffic`, `fortigate_utm`, `fortigate_event` or `fortigate_anomaly` by the line's `type=`.

A file from a Windows event collector holds the events of many hosts. To keep each event's host, add this filter to `fluent-bit-in.conf` and leave the `host` line out of the `modify` filter:

```
[FILTER]
    Name              parser
    Match             src.*
    Key_Name          log
    Parser            win_computer
    Reserve_Data      On
    Preserve_Key      On
```

and this parser to `tenx-parsers.conf`:

```
[PARSER]
    Name              win_computer
    Format            regex
    Regex             <Computer>(?<host>[^<]+)</Computer>
```

### Buffer Settings

- On every `rewrite_tag` filter, set `Emitter_Storage.type filesystem` and `Emitter_Mem_Buf_Limit 0`.
- On a `tail` input, leave `storage.pause_on_chunks_overlimit`, `rate_gate` and `Mem_Buf_Limit` unset.
- On the second process's `forward` input, leave `Mem_Buf_Limit` and any pause option unset.
- On every output, leave `storage.total_limit_size` unset.

### Running the Receiver

- While the Receiver restarts, Fluent Bit keeps its records on disk and sends them when the Receiver is back.
- Each start of the Receiver sends its template records again, and Splunk counts them.
- `forward output buffer full` in the Receiver's log is a warning: the destination is slow, and events wait.
- Alert on `forward output: an event was not written` and `forward output closed with events not`. They name lost events.
- After HEC answers 503, a chunk Fluent Bit sends again can be indexed twice, as on any Fluent Bit path to HEC.

For the forwarder add-on, see [Restarts and outages](https://doc.log10x.com/run/input/forwarder/splunkUF/#restarts-and-outages).

## Receiver Beside a Heavy Forwarder

Where Universal Forwarders send to a heavy forwarder, the add-on `TA-tenx-pipe` can run the Receiver on
the heavy forwarder, and the Universal Forwarders stay as they are.

The heavy forwarder runs Splunk 10 on a Linux x86_64 host.

1. Install the add-on `TA-tenx-pipe` on the first heavy forwarder the events pass through.
2. Add two lines for each sourcetype to the add-on's `local/props.conf`:

   ```
   [XmlWinEventLog]
   TRANSFORMS-zzz_tenx = tenx_compact
   ```

   For Windows Security in XML, use `[source::XmlWinEventLog:Security]` with `TRANSFORMS-zzz_tenx = tenx_compact_windows_security_xml`. For Sysmon, use `[source::XmlWinEventLog:Microsoft-Windows-Sysmon/Operational]` with `TRANSFORMS-zzz_tenx = tenx_compact_sysmon`. Both also need the `[tenx_encoded]` lines of Step 4 on this heavy forwarder.

3. Restart Splunk on the heavy forwarder.

Splunk's S3 output sends the events of those sourcetypes to the add-on on the same host, and the add-on
hands the compact events back to Splunk. Each event keeps its time, host, source and index.

For a sourcetype with a field profile, the heavy forwarder also takes this app's `_indexers` package.

The steps, the removal and the delivery limits are on the add-on's page:
[Heavy forwarder](https://doc.log10x.com/run/input/forwarder/splunkUF/#heavy-forwarder).

## Budgets by Splunk Sourcetype

The Receiver's [rate regulator](https://doc.log10x.com/run/receive/rate/) holds a budget per service, and every line passes until an operator sets one. A service is a Kubernetes container, read from the record's `kubernetes.container_name`.

Outside Kubernetes, every source on a Receiver shares one budget until these filters name the sourcetype as the service. Add them to the first Fluent Bit process, with one `modify` filter per input:

```
[FILTER]
    Name              modify
    Match             src.app
    Add               k8s_container_name <sourcetype>

[FILTER]
    Name              nest
    Match             src.*
    Operation         nest
    Wildcard          k8s_*
    Nest_under        kubernetes
    Remove_prefix     k8s_
```

Write `index` or `host` in place of `sourcetype` to key the budgets by index or host. The Receiver reads the budget files from the paths in `CAP_LOOKUP_FILE`, `TOTAL_LOOKUP_FILE` and `ACTION_LOOKUP_FILE`. A cap file:

```
container,cap
app_kafka,1000000000
XmlWinEventLog,0
*,1000000000
```

A row with a cap of 0 exempts its sourcetype from every cap. A sourcetype is also never capped when the file has no row for it and no `*` row, and `rateReceiverAbsoluteCap` is unset.

With `receiverOptimize true`, `outputSoftDrop true` and the action `offload`, lines under a budget reach Splunk compact and lines over it reach the bucket in full text. `outputOffload true` in place of `outputSoftDrop true` sends every line in full text.

## Lines Over a Budget in a Raw Table or a Federated Dataset

Two budget actions send a service's lines over its budget in full text to storage that Splunk Cloud
Platform searches from its Catalog, in the forms Splunk documents. The action `tier_down` sends them by
the HTTP Event Collector to a Machine Data Lake raw table (route A). The action `offload` writes them to
an S3 bucket the customer owns, laid out for a Federated Search for Amazon S3 dataset (route B).

**When to use each route.** Route A suits a stack enabled for Machine Data Lake, where the lines stay
in Splunk Cloud Platform and can be promoted from the Catalog into a new index. Route B suits a stack in
an AWS region with Federated Search for Amazon S3 activated, where the lines stay in the customer's
bucket and are searched in SPL2. A source that feeds Enterprise Security takes neither route, since
correlation searches, risk rules and data models read only what Splunk has indexed in an index (see
[Security Sources](https://github.com/log-10x/splunk-app/blob/main/README.md#security-sources)).

**The Receiver.** Start it with `outputSoftDrop true` added to the arguments of
[Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver), and key the budgets by sourcetype as
above. With `outputSoftDrop true`, the lines a `tier_down` or `offload` action takes leave the Receiver
in full text, marked with the action in `routeState`, and the lines under the budget stay compact. The
action file names the route of each sourcetype:

```
container,action
app_kafka,tier_down
linux_secure,offload
```

**Route A in Fluent Bit.** In the second Fluent Bit process, ahead of the compact events output, a
`rewrite_tag` filter moves the records marked `tier_down` to a tag of their own, which `Match tenx.src.*`
does not match. A `splunk` output sends them, with a token of their own, to the raw table:

```
[FILTER]
    Name                  rewrite_tag
    Match                 tenx.src.*
    Rule                  $routeState ^tier_down$ tenx-lake false
    Emitter_Storage.type  filesystem

[OUTPUT]
    Name              splunk
    Match             tenx-lake
    Host              <HEC host>
    Port              <HEC port>
    Splunk_Token      ${HEC_TOKEN_LAKE}
    event_index       ~.federated.<raw table>
    event_sourcetype  <sourcetype>
    event_key         $log
    TLS               On
    Retry_Limit       False
```

**Route B in Fluent Bit.** In the same process, a second `rewrite_tag` filter moves the records marked
`offload` to the bucket's tag, and an `s3` output writes one JSON object per line, with the text in
`log` and the record's time as a number in `time`, under a key whose `dt=` day is that time's UTC day:

```
[FILTER]
    Name                  rewrite_tag
    Match                 tenx.src.*
    Rule                  $routeState ^offload$ tenx-offload false
    Emitter_Storage.type  filesystem

[FILTER]
    Name              record_modifier
    Match             tenx-offload
    Remove_key        routeState

[OUTPUT]
    Name              s3
    Match             tenx-offload
    bucket            <bucket>
    region            <bucket region>
    s3_key_format     /app/dt=%Y-%m-%d/$UUID.jsonl
    use_put_object    On
    json_date_key     time
    json_date_format  double
    total_file_size   1M
    upload_timeout    10s
    store_dir         /state/s3-plain
```

For gzip objects, add `compression gzip` and end the key with `.jsonl.gz`.

**Other record shapes.** With Kubernetes metadata lifted to top-level keys by a `nest` filter, both
`rewrite_tag` filters take `Match_Regex ^tenx\.(?!tenx-template|tenx-stdout).*` in place of
`Match tenx.src.*`.

**In Splunk, route A.**

1. Confirm the stack is enabled for Machine Data Lake; Splunk's page says to contact Splunk Support
   before onboarding otherwise.
2. With a role such as admin or sc_admin, create the raw table: Catalog > Datasets > Create > Dataset >
   Machine Data Lake (MDL), then define, permissions, data landing and review.
3. Under Settings > Add Data > Monitor > HTTP Event Collector, create a token with
   `~.federated.<raw table>` as its default index and in its allowed indexes. This is the token of the
   raw table output.
4. To search, open the raw table in the Catalog and select Search or Open in search.

**In Splunk, route B.**

1. Have the Amazon S3 option of Federated Search activated; Splunk's page says this takes a Splunk
   sales representative.
2. Under Catalog > Connections > Create > Connection, copy the custom trust policy into an IAM role
   tagged `splunk-assumable-role` = `true`, and paste the role's ARN.
3. Create a dataset on `s3://<bucket>/app/` as JSON, Gzip or uncompressed, with the partition `dt` and
   the time field `time` in the format `%UT`, and apply the dataset's resource access policy to the role.
4. To search, write SPL2 on the Search page.

**What was checked.** The Receiver ran between two Fluent Bit 5.1.5 processes with these blocks,
and each record shape took 4,000 lines of a `tier_down` sourcetype and 1,500 of an `offload` one. All
36 checks passed, 12 per shape:

| Shape | Raw table events, of 4,000 | `tier_down` lines under the budget | Bucket lines, of 1,500 | `offload` lines under the budget |
|---|---:|---:|---:|---:|
| HTTP Event Collector record (`log`) | 3,807 | 193 | 1,409 | 91 |
| Kubernetes record | 3,614 | 386 | 1,318 | 182 |
| Heavy forwarder file destination line | 3,931 | 69 | 1,467 | 33 |

Every raw table event went to `/services/collector/event` with the raw table's token and the index
`~.federated.<raw table>`, and equalled one input line, with equal bytes; no other event carried a
`~.federated.` index. Every bucket line was one input line with a numeric `time` on its key's `dt=`
day, and the gzip objects read back equal to the plain ones.

These blocks were checked against a stand-in HTTP Event Collector endpoint and an S3-compatible store,
with host, port, TLS, tokens, bucket and the store's endpoint pointed at them; they were not run on a
live Machine Data Lake table or Federated Search dataset. Splunk's pages for these features do not
state how lines landed in a raw table, promoted from it or searched in a federated dataset are licensed
or billed, or whether SVC applies.

## Lines Above a Budget in a Compact Index

A compact index keeps the lines above a service's budget in Splunk, at a lower indexing cost than the main index. The lines within the budget reach the main index as written. Search the compact index through `tx`.

1. Create the compact index, and allow the HEC token to write to `tenx_dml`, the main index and the compact index.
2. Start the Receiver with the budget files and `outputSoftDrop true`, and leave `receiverOptimize` unset:

   ```sh
   docker run -d --name tenx-receiver --network container:tenx-fluentbit-in \
     -e CAP_LOOKUP_FILE=/policy/caps.csv -e TOTAL_LOOKUP_FILE=/policy/totals.csv \
     -e ACTION_LOOKUP_FILE=/policy/actions.csv -v <policy folder>:/policy:ro \
     log10x/edge-10x:1.1.184 \
     @run/input/forwarder/fluentbit @apps/receiver outputSoftDrop true varMaxRecurIndexes 0 \
     timestampZone UTC timestampMaxPerObject 1 groupJoinLines false rateReceiverResetIntervalMs 60000 \
     @run/fields/kubernetes-json.yaml
   ```

   The policy folder has three files keyed by service. Caps and totals are bytes per window, and `rateReceiverResetIntervalMs` sets the window, 4 minutes unless set:

   ```
   caps.csv                      totals.csv                    actions.csv
   container,cap                 container,total               container,action
   checkout,8000000              checkout,8000000              checkout,compact
   cart,2500000                  cart,2500000                  cart,compact
   ```

   A service with no cap row has no budget.
3. In the first Fluent Bit process, give each record its service, ahead of the `forward` output. A record that already has the `kubernetes` map needs neither filter:

   ```
   [FILTER]
       Name              parser
       Match             src.app
       Key_Name          log
       Parser            k8s_container_name
       Reserve_Data      On
       Preserve_Key      On

   [FILTER]
       Name              nest
       Match             src.app
       Operation         nest
       Wildcard          k8s_*
       Nest_under        kubernetes
       Remove_prefix     k8s_
   ```

   with this parser in `tenx-parsers.conf`:

   ```
   [PARSER]
       Name    k8s_container_name
       Format  regex
       Regex   "kubernetes":\{"container_name":"(?<k8s_container_name>[^"]*)"
   ```

4. In the second Fluent Bit process, send the records marked `compact` to the compact index and the rest to the main index:

   ```
   [FILTER]
       Name                  rewrite_tag
       Match                 tenx.src.app
       Rule                  $routeState ^compact$ tenx-compact false
       Emitter_Name          route_compact
       Emitter_Storage.type  filesystem
       Emitter_Mem_Buf_Limit 0

   [OUTPUT]
       Name              splunk
       Match             tenx.tenx-template
       Host              <HEC host>
       Port              8088
       Splunk_Token      ${HEC_TOKEN}
       TLS               On
       TLS.Verify        Off
       event_index       tenx_dml
       event_source      fluent-bit-tenx
       event_sourcetype  tenx_dml_raw_json
       Retry_Limit       False

   [OUTPUT]
       Name              splunk
       Match             tenx.src.app
       Host              <HEC host>
       Port              8088
       Splunk_Token      ${HEC_TOKEN}
       TLS               On
       TLS.Verify        Off
       event_index       <main index>
       event_sourcetype  <original sourcetype>
       event_host        $host
       event_source      $source
       event_key         $log
       Retry_Limit       False

   [FILTER]
       Name              modify
       Match             tenx-compact
       Add               tenx_sourcetype <original sourcetype>

   [OUTPUT]
       Name              splunk
       Match             tenx-compact
       Host              <HEC host>
       Port              8088
       Splunk_Token      ${HEC_TOKEN}
       TLS               On
       TLS.Verify        Off
       event_index       <compact index>
       event_sourcetype  tenx_compact_index
       event_host        $host
       event_source      $source
       event_key         $log
       event_field       tenx_sourcetype $tenx_sourcetype
       Retry_Limit       False
   ```

   `event_host $host` and `event_source $source` apply where the records carry those keys. Otherwise set them as in [Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver).

5. Name the main index's events of these sources in the `tenx-raw-events` macro, and add the compact index to `tenx-events`:

   ```spl
   index=<main index> sourcetype::<original sourcetype>
   ```

6. Give every role that searches the main index read access to the compact index.

One search reads both indexes:

```spl
(index=<main index> OR index=<compact index>) `tx` failure
```

| To see | Use |
|---|---|
| Lines in compact indexes, per index, source and sourcetype | The macro `tenx-compact-index-lines`, after a pipe |
| The compact index lines beside each source a search returned | The macro `tenx-compact-index-beside`, after the search and a pipe |
| Searches that name a compact index without `tx` | The saved search Compact Index Searches Without tx, which runs daily |

Name the compact index in each search, and keep it out of every role's default indexes.

## Administration

### Upgrading

1. Install the new package over the installed app on the search heads and on every instance that parses compact events.
2. Restart Splunk on each.
3. Upgrade the Receiver after the app, so that the app knows every field code the Receiver writes.

The app keeps its macros, schedules and templates. Where the app was uninstalled first, set the `tenx-events` macro again. The first run of Consume KV stores the templates again from the `tenx_dml` index.

### Keeping History Readable

Compact events stay readable with this app alone, whether or not a Receiver still runs.

- Keep the `tenx_dml` index at least as long as the longest-kept index of compact events, plus the longest time a Receiver runs between restarts.
- Include the `tenx_dml` and `tenx_dml_refused` collections in the KV store backups.
- The add-on fields of a sourcetype stay for `replay_expire_days` after its last compact event, 400 by default. In `tenx_config.conf`, 0 keeps them forever.

To move a source back, send its events raw again and name them in the `tenx-raw-events` macro. One `tx` search then returns both periods.

#### Re-expanding History to Raw

This search writes compact events into another index as raw events, each with its own text, time, host, source and original sourcetype. Create the destination index first:

```spl
search index=<compact index> `tx` | eval sourcetype=coalesce(tenx_sourcetype, sourcetype) | fields _time host source sourcetype | collect index=<destination index> output_format=hec | stats count
```

- Splunk counts the written events against the licence as new data.
- On a large index, run one hour or day at a time, with `earliest` and `latest` before `tx`.
- Run each slice once, since `collect` adds events and replaces none.

### Loading Templates Indexed Earlier

**Consume KV** stores new templates every five minutes. To load every template again after the KV store was emptied or restored, run this as admin or sc_admin:

```spl
| makeresults | sendalert tenx_dml_to_kv param.from=0
```

The **Run** button of **Backfill KV** does not fire its alert action, so run the search itself.

### Template Store Integrity

**Who writes the store.** The `tenx_dml` collection, its lookup `tenx-dml-lookup`, the prefilter's
cache and the shared macros are writable by the admin and sc_admin roles alone
(`metadata/default.meta`). The Consume KV search of the app writes the template records into the
collection.

**What Consume KV stores.** Each template record carries a template hash, which the Receiver
computes from the template text. Consume KV computes the same hash from the text of each record it
reads (`bin/tenx_template_hash.py`) and stores the record only when the two agree. The
first text stored under a hash stays, and a different text that arrives under that hash later is
listed and left out of the store. A template sent again with the stored text, as every Receiver
does after a restart, writes nothing. Each record left out goes to the `tenx_dml_refused`
collection with its reason (`hash-mismatch` or `hash-conflict`), index time, host and source, and
the Health page lists it. When Consume KV reads a stored text again and that text does not give its
hash, as the first run after an upgrade does for every stored text, the record is marked
`hash-mismatch`: its events stay compact with `tenx_expand_refused=hash-mismatch` until a record
that gives the hash replaces it. The setting is `verify_template_hash = true` in
`tenx_config.conf`.

**Receiver releases.** The app supports the Receiver from release 1.1.184.

**The index record.** Every template record the Receiver sends is indexed in the `tenx_dml` index
as sourcetype `tenx_dml_raw_json`, and the app reads those records without changing them. They are
the reference the store is checked against and rebuilt from.

**The check.** The **Template Store Integrity** saved search, which Health runs as check 7 when
**Run check 7** is chosen on the page, compares template text only: by template hash, the MD5 of each
stored record's `pattern` with the MD5 of the `template` text of every template record in the index,
of all time. The search lists three findings, each with the first
index time, host and source of every text involved and whether that text is the stored one:

- a stored record whose `pattern` differs from the text of every record indexed under its hash;
- a stored record with no template record in the index;
- a hash with two or more different texts in the index.

The saved search runs daily at 04:23 over all time, as an alert that triggers when a run returns a
row.

**The audit report.** The **Template Store Writes** saved search lists the writes to and deletions
from the `tenx_dml` collection that splunkd's access log records
(`index=_internal sourcetype=splunkd_access`), with time, user, action, record key and status, and
the searches that write to the collection or its lookup with `outputlookup`, from the `_audit`
index. The report lists each batch write of Consume KV under the user that ran it. The report reads the last seven days by default; set the time range to the
audit period, within the retention of those two indexes.

**What to back up.** The `tenx_dml` index, kept as described in
[Keeping History Readable](#keeping-history-readable), and the `tenx_dml` and `tenx_dml_refused` KV
store collections.

### Who Reads the Templates

As shipped, every role can read the template text, plain and labelled, in the `tenx_dml` collection and
its lookup `tenx-dml-lookup`. The `tenx_dml_refused` collection and its lookup `tenx-dml-refused-lookup`, which
keep the first 2,000 characters of each text Consume KV left out, are read by the admin and sc_admin
roles alone (`metadata/default.meta`). The two lookups are shared with every app, and `tenx_dml`
reaches the indexers in the knowledge bundle (`default/collections.conf`). A template record does not
name the index of its compact events, so a role that reads the collection reads the templates of every
compact index, those of indexes the role cannot search included. The template records in the `tenx_dml`
index carry the same text and are read by the roles that search that index.

`tx`, the search rewrite and the Health page read the templates with the rights of the user who
runs them, so a role needs read access to `tenx_dml` and `tenx-dml-lookup` to expand compact events.
To keep the templates to named roles, add these stanzas to `metadata/local.meta` of the app on each
search head (through the deployer for a search head cluster), with the roles that search every compact
index in place of `<role>`, and restart Splunk:

```ini
[collections/tenx_dml]
access = read : [ admin, sc_admin, <role> ], write : [ admin, sc_admin ]
export = system

[transforms/tenx-dml-lookup]
access = read : [ admin, sc_admin, <role> ], write : [ admin, sc_admin ]
export = system
```

Through the REST API, as a user with the admin or sc_admin role, the same permissions are a POST to
the `acl` path of each object with `owner=nobody`, `perms.read`, `perms.write=admin,sc_admin`, and
`sharing=app` for a collection
(`/servicesNS/nobody/tenx-for-splunk/storage/collections/config/tenx_dml/acl`) or `sharing=global`
for a lookup (`/servicesNS/nobody/tenx-for-splunk/data/transforms/lookups/tenx-dml-lookup/acl`).

### Background Searches

| Saved search | Schedule | What it does |
|---|---|---|
| Consume KV | every 5 minutes | Stores new template records |
| Rebuild Field Replay When New | every 5 minutes | Builds the add-on fields of sourcetypes not covered yet |
| Recompile Compiled Alerts | every 15 minutes, and after new templates are stored | Compiles alerts again when an input changed |
| Rebuild Field Replay | every hour | Updates the field rules `tx` applies, when the configuration or the sources changed |
| Template Store Integrity | daily at 04:23 | Compares the stored templates with the `tenx_dml` index, over all time |
| Labelled Field Check | daily at 05:41 | Compares field names at fast and verbose mode |
| Compact Index Searches Without tx | daily at 05:37 | Lists searches that name a compact index without `tx` |
| Keep Template Answers | every 15 minutes once scheduled | Keeps word lookups of `tx` ready |
| Compile Scheduled Searches | every 15 minutes once scheduled | Compiles the scheduled searches of every app |

**Backfill KV**, **Template Store Gap**, **Template Store Writes** and **Compact Index Lines** run by hand. The app's saved searches are read by the admin and sc_admin roles alone.

To change a schedule, edit the cron schedule under **Settings > Searches, reports, and alerts**. A longer interval for Consume KV delays new templates and skips none.

## Reference

### Macros

| Macro | Purpose |
|---|---|
| `tx` | Searches compact events by what the original lines say |
| `tenx-events` | Where the compact events are: the index and sourcetype `tx` and the pages read |
| `tenx-raw-events` | Raw events of the same sources that `tx` returns as they are |
| `tenx-result` | One row with the Overview figures for the time range |
| `tenx-inflate` | Expands compact events to their original text |
| `tenx-inflate-debug` | The same, with its intermediate fields kept |

### Commands

| Command | Purpose |
|---|---|
| `\| tenxreplay` | Builds the field replay now. `full=true` reads every event and bucket |
| `\| tenxlabelcheck` | Compares the fields of compact events at fast and verbose mode |
| `\| tenxrecompile` | Compiles every compiled alert again |
| `\| tenxcompile` | Compiles the scheduled searches of every app. `dry_run=true` previews, `restore=all` undoes |
| `\| tx <search>`, `\| tenxsearch searchstring="..."` | Run saved searches written with them. Use the `tx` macro in new searches |

### Settings in `tenx_config.conf`

Write changes to `local/tenx_config.conf`.

| Setting | Default | What it sets |
|---|---|---|
| `collection_name` | `tenx_dml` | The KV store collection of templates |
| `verify_template_hash` | `true` | Stores a template only when its text gives its template hash |
| `field_narrowing` | `false` | Whether a field comparison narrows what `tx` expands: `splunk` by Splunk's index terms, `true` by the value as a word |
| `replay_expire_days` | `400` | Days a sourcetype keeps its add-on fields after its last compact event |
| `replay_max_sourcetypes` | `200` | How many original sourcetypes `tx` holds rules for, the busiest first |

### Index-Time Rules on Compact Events

Masks run before the Receiver. Put the add-on `TA-tenx-pipe` on the heavy forwarder that applies them. In the other arrangements, compact events carry each value as the host wrote it.

| Rule | Where to write it |
|---|---|
| `SEDCMD` or `_raw` mask | On the raw events, on a heavy forwarder that runs `TA-tenx-pipe` |
| `nullQueue` filter on a value | `INGEST_EVAL` on an attached field, on the compact sourcetype |
| Index route, host or sourcetype from a value | `INGEST_EVAL` on an attached field, on the compact sourcetype |
| Index route on the event's host | On the compact sourcetype, unchanged |

Examples, each reading a field the profile attaches:

```
[tenx-drop-4688]
INGEST_EVAL = queue=if(EventCode=="4688", "nullQueue", "indexQueue")

[tenx-route-dc]
INGEST_EVAL = index=if(like(Computer, "ar-win-dc.%"), "dc_security", index)

[tenx-host-from-computer]
INGEST_EVAL = host=if(isnotnull(Computer), Computer, host)
```

The examples were run on a sourcetype
without the `TRANSFORMS-tenx_type` line.

The Health page lists the original sourcetypes whose props on the search head carry an index-time mask.

### Sources and Routes

| Source | Add-on | CIM data models |
|---|---|---|
| Windows Security, XML and classic text | Splunk Add-on for Microsoft Windows | Authentication, Change, Endpoint (Processes) |
| Sysmon | Splunk Add-on for Sysmon | Endpoint (Processes) |

| Route | How `tenx_sourcetype` arrives | `_time` of a compact event |
|---|---|---|
| Fluent Bit or Fluentd to HEC | As a HEC indexed field | The first timestamp in the line |
| Heavy forwarder with `TA-tenx-pipe` | From the add-on | The time the heavy forwarder gave the raw event |
| Universal Forwarder with `TA-tenx-pipe` | From the stanza's `_meta` line | The first timestamp in the line |
| [Relay lines](#universal-forwarder-relay-lines) | From the line or the stanza's `_meta` | The line's time |

The app changes no field value a raw event already has. These aliases also run on raw events, and each fills a field only when it has no value:

| Stanza | Setting |
|---|---|
| `source::XmlWinEventLog:Security` | `FIELDALIAS-tenx_dest = Computer ASNEW dest` |
| `source::WinEventLog:Security` | `FIELDALIAS-tenx_dest = ComputerName ASNEW dest` |
| `source::stream:*` | `FIELDALIAS-tenx_src_dest = src_ip ASNEW src dest_ip ASNEW dest` |
| `source::XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | `FIELDALIAS-tenx_eventtype = extracted_EventType ASNEW EventType` |

### Fields of the Original Sourcetype

`tx` gives an expanded event the extractions, aliases, calculated fields, lookups, event types and tags of its original sourcetype. Install each add-on on the search heads, as for raw data.

The app rebuilds these rules, the field replay, every hour and when a new sourcetype arrives. `| tenxreplay` rebuilds them at once.

### Event Time by Source

| Source | `_time` of a compact event |
|---|---|
| Windows Security, XML | The event's `SystemTime` |
| Sysmon | The event's `UtcTime`, as the Sysmon add-on dates it |
| FortiGate | The line's own `date=` and `time=`, or the time of the syslog header when one comes first |
| Any other line with a timestamp | The first timestamp in the line |
| A time of day without a date | That time, on the date the Receiver read the line |
| An event marked `tenx_time=sender` | The time the sender gave the event |
| A line without a timestamp | The time Splunk indexed it |

A time from the line applies between 2,000 days before indexing and 2 days after. An event outside that window takes the time its forwarder gave it. A timestamp without a year takes the year in which the event is processed.

For AWS CloudTrail, the heavy-forwarder route gives each compact event the time the heavy forwarder gave the raw event with its add-ons. Without `tenx_time=sender`, `_time` is the first timestamp in the record, which in a CloudTrail record can be `userIdentity.sessionContext.attributes.creationDate`, before `eventTime`.

### What Splunk Counts

| Event | Written by | Index and sourcetype | Counted |
|---|---|---|---|
| Compact event, `~(<id>! <epoch> code\|value ...` or `~<hash>,<values>` | The Receiver, through the forwarder | The target index, `tenx_encoded` or the original sourcetype | Its compact text |
| Indexed fields sent with a compact event, such as `tenx_sourcetype`, as HTTP Event Collector indexed fields | The forwarder, with the compact event | The compact event's | No bytes |
| Fields in a relay line's `meta`, and `tenx_sourcetype` and `tenx_time` set at parsing | The instance that parses the relay line | The compact event's | No bytes |
| Template record, `{"templateHash":...,"template":...}` | The Receiver, once per template after each start | `tenx_dml`, `tenx_dml_raw_json` | Its whole text |
| Event sent as text | The Receiver, for an event it does not make compact (see [Events Sent as Text](#events-sent-as-text)) | As for a compact event | Its whole text |

The app itself writes no event into any index.

### Splunk Licence Terms

Splunk's ingest-based subscription is sized by the daily volume of uncompressed data indexed, and the ingest counter of activity-based pricing draws down for "each GB of uncompressed data indexed". In `license_usage.log`, a compact event counts as its text, a template record as its whole text in the `tenx_dml` index, and the indexed field `tenx_sourcetype` as no bytes ([What Splunk Counts](#what-splunk-counts)). Splunk indexes compact events and template records as it indexes any other event, and its `license_usage.log` records both.

The app writes no event into any index: its template store, word cache and load state are KV store collections, and its replay macros and compiled alerts are configuration. This README states what Splunk indexes and counts, and gives no opinion on Splunk's licence terms; a question about a Splunk contract goes to Splunk.

### Events Sent as Text

The Receiver sends an event as its original text, at full size, when:

- the event is 65,535 characters or more;
- the compact form would not rebuild its text exactly;
- the compact form would be more than 0.7 of its size (`compactFieldsMaxRatio` in the shipped profiles);
- a value is longer than `compactFieldsMaxValue`, 1,000 UTF-8 bytes by default.

`tx` returns these events as they are.

### Compact Event Format

| Form | Written for |
|---|---|
| `~(<id>! <epoch> <code>\|<value> ...` | A source with a field profile |
| `~<hash>,<value>,<value>,...` | Any other source |

- A code is two characters from `tools/label-codes.tsv` in the repository. A field without a code is written by name.
- A key that joins codes with `+` gives each of those fields the value.
- A `_` pair carries a value that no field names.
- A value with a space, `"`, `|` or `=`, or an empty value, is in double quotes.

Fields written by name, such as `EventCode=4663`, work with `TERM(EventCode=4663)` and with `| tstats count where index=<index> by PREFIX(eventcode=)`.

To use a sourcetype of its own for compact events without a field profile, add this to `props.conf` and name the sourcetype in `tenx-events`:

```ini
[my_custom_sourcetype]
REPORT-tenx = tenx-hash-vars-extraction
```

### Universal Forwarder Relay Lines

Where another program writes compact events to files that a Universal Forwarder reads, the app reads this line format:

```
tenx.app.logs: [1794013200.448351000, {"event":"~...","meta":"user::\"bob\""}]
```

It applies to files under `/opt/tenx/compact/events/`. For another folder, add a stanza to `local/props.conf` of the app on the instance that parses the events:

```
[source::<folder>/events/...]
TRANSFORMS-00_tenx_unwrap = tenx-relay-line, tenx-record-unwrap
```

- Install the `_indexers` package on the parsing instance first.
- In Fluent Bit, write the file with `Format out_file`, and give the `tail` input `Key event`.
- Give the Receiver `fluentbitInputMessageField event`, `compactFieldsForm text`, `compactFieldsKey meta` and `compactFieldsSeparator ::`.

To count events by pattern without expansion, start the Receiver with `symbolMessageHashField tenx_pattern` and run `| tstats count where index=<index> by tenx_pattern`.

### Certificate Checks on splunkd Calls

The app's Python code calls splunkd at the address Splunk gives each command, endpoint and alert
action. Each call follows the rules of Splunk's own Python client (`splunk.rest`) with the
certificate settings in the search head's `server.conf`, read from Splunk's merged configuration on
disk before the first call (`bin/tenx_tls.py`). A call to a loopback address (`127.0.0.1`,
`localhost`, `::1`) on splunkd's management port (`mgmtHostPort` in `web.conf`) is sent without a
certificate check, as `splunk.rest` sends it. For any other address, each setting of
`[pythonSslClientConfig]` replaces the same setting of `[sslConfig]` where it is set:

| `server.conf` | Certificate check on each call |
|---|---|
| `sslVerifyServerCert` false or unset | None |
| `sslVerifyServerCert = true`, with `sslRootCAPath` (or `caCertFile` in `caPath`) | The chain is checked against that CA file; a call that fails the check sends nothing |
| `sslVerifyServerCert = true`, with no CA file set | The chain is checked against the default CA store of Splunk's Python |

With the chain check on, `sslVerifyServerName = true` adds a check of the address against the
certificate: an IP address as written, a host name as its fully qualified name. A value in
`sslCommonNameToCheck` or `sslAltNameToCheck` requires the certificate's common name or one of its
alternative names to be listed there. When the merged configuration cannot be read, the app reads
the `server.conf` files under `$SPLUNK_HOME/etc` and turns a check on when any of them turns it on;
when no file can be read, it checks the chain and the host name against the default CA store.

## Troubleshooting

| Symptom | What to do |
|---|---|
| Overview and Health show zero events | Set the `tenx-events` macro to the compact index, as in [Step 6](#step-6-point-the-app-at-the-compact-index) |
| A search returns zero events | Write `tx` in front of the search terms, with the time range before it |
| `tx` stops with a message | Move `earliest=` and `latest=` before `tx`, and put text with a comma in quotes |
| `tx` stops and names a sourcetype | Write `tenx_sourcetype=<sourcetype>` before `tx` |
| A REST export of a `tx` search is empty | Read the message with `output_mode=xml` |
| `tx` reads no event just after an install | Retry in a minute, when the template lookup has reached the indexers |
| An all-time dashboard panel is empty | Set `<earliest>1</earliest>` and leave `<latest>` empty |

An event that `tx` cannot expand stays compact and carries the reason in `tenx_expand_refused`:

| `tenx_expand_refused` | What to do |
|---|---|
| `no-template` | Wait five minutes, or [load the templates](#loading-templates-indexed-earlier) |
| `back-reference` | Start the Receiver with `varMaxRecurIndexes 0` |
| `multiple-timestamps` | Start the Receiver with `timestampMaxPerObject 1` |
| `label-values`, `empty-expansion`, `no-timestamp-format`, `hash-mismatch` | Open the Health page, which lists the template |

### Templates Do Not Appear in the KV Store

Check the runs of Consume KV, then the log of its alert action:

```spl
index=_internal sourcetype=scheduler savedsearch_name="Consume KV" | table _time, status, run_time
```

```bash
tail -f $SPLUNK_HOME/var/log/splunk/tenx_dml_to_kv.log
```

### An Expanded Event Looks Wrong

This shows the template and the values of one event:

```spl
index=my_compact_index sourcetype=tenx_encoded tenx_hash="<your_hash>" | head 1 | `tenx-inflate-debug` | table *
```

Errors of the search commands are in `tenx_search_command.log` and `tenx_search_handler.log`, in `$SPLUNK_HOME/var/log/splunk/`.

## Price and License

The Log10x engine is free on up to 10 nodes with no licence token, and priced per node above that. See [pricing](https://www.log10x.com/pricing).

This app is released under the MIT License, see [LICENSE](LICENSE). The bundled libraries keep their own licenses, see [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).

## Support

- Setup guide: https://doc.log10x.com/apps/receiver/compact/splunk/
- Issues and feature requests: [GitHub Issues](https://github.com/log-10x/splunk-app/issues)
- Direct support: [support@log10x.com](mailto:support@log10x.com)
