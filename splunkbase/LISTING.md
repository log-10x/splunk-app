# Splunkbase listing: Log10x App

The text of the Splunkbase listing for the Log10x App. Each section is one part of the submission form, and each quoted block is the text of one field.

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

> Log10x makes events smaller before they reach Splunk. Splunk indexes every event, and its licence counts fewer bytes for Windows Security, Sysmon and Kubernetes application logs. This app gives the smaller events their field names and returns the original text at search time.
>
> In Splunk's own license_usage.log, Windows Security XML came to 48% of its raw bytes, classic Windows Security 53%, Kubernetes logs 56% and Sysmon 63%. The Windows XML test set was 95.4% event 4663.
>
> Field searches, data models and detections on these sources run as typed. To search for words of the original text, add the macro tx.
>
> Install this app on the search heads and on the indexers or heavy forwarders. The Log10x Receiver runs next to the log forwarder. The Log10x engine is free on up to 10 nodes with no licence token, and priced per node above that. https://www.log10x.com/pricing

**Short description**

> Fewer licence bytes for Windows Security, Sysmon and Kubernetes logs, with every event indexed. Log10x makes events smaller before Splunk, and this app returns the original text at search time.

**Details**

> **What the app does**
>
> - Gives compact events the field names a source's Splunk add-on reads, so field searches, data models and detections run as typed.
> - Returns the original text of every compact event through the macro `tx`.
> - Shows volume saved per index and source type on its Overview page.
> - Compiles alerts and scheduled searches to native SPL.
>
> **One event, before and after**
>
> A Windows Security event 4663 in XML, 1,341 bytes with invented values, is indexed as these 494 bytes:
>
> ```
> ~(DtwAbArubl! 1772460311482913000 EventCode=4663 AE|4663 AD|FS01.corp.example AH|0x8020000000000000 AJ|Microsoft-Windows-Security-Auditing AL|12800 AR|jdoe AP|CORP AT|S-1-5-21-1111111111-2222222222-3333333333-1104 AQ|0x4a2c1 AV+GE|C:\Windows\explorer.exe AU+G1|0x1a2c AX+GS|D:\Shares\Finance\budget-2026.xlsx AZ|File B1|%%4416 AccessMask=0x1 AY+AC|Security AB|4 AF|884213 AI|0 AK|0 AG|54849625-5478-4994-A5BA-3E3B0328C30D AM|1 AO|7316 AW|0x1f4 B2|S:AI _|2004 _|08 AN|2026-03-02T14:05:11.482913Z
> ```
>
> `EventCode=4663` is written by name, `AE|4663` gives `EventID`, and `AD|FS01.corp.example` gives `Computer`. The text that every event of this kind shares is indexed once after each Receiver start, in an index of its own.
>
> **Licence bytes**
>
> Compact events and their template records, as a share of the same events indexed raw:
>
> - Windows Security, XML: 47.7%. 263,199 events, 95.4% of them event 4663.
> - Windows Security, classic text: 53.2%. 23,724 events.
> - Kubernetes application logs: 55.6%. 197,430 lines of the OpenTelemetry demo.
> - Sysmon: 62.6%. 2,963 events.
>
> FortiGate events are indexed at full size.
>
> **Searching**
>
> - Field searches, data models and detections run as typed. 149 of 150 Splunk security_content detections returned the same rows as on raw events.
> - For a word or phrase of the original text, write `tx` after the index and time terms:
>
>   ```
>   index=myindex earliest=-4h `tx` "payment failed" NOT retry status=500 | stats count by host
>   ```
>
> - Before a source is moved, `bin/tenx_search_report.py` lists the saved searches, alerts and dashboard panels that need `tx`.
>
> **Requirements**
>
> - Splunk 10, Enterprise or Cloud Platform.
> - The Log10x Receiver, in one of two forms:
>   - Beside Fluent Bit or Fluentd: the container `log10x/edge-10x`, release 1.1.184 or later.
>   - On a Universal Forwarder 10, or a heavy forwarder on Splunk 10, Linux x86_64: the add-on [`TA-tenx-pipe`](https://doc.log10x.com/run/input/forwarder/splunkUF/).
> - For a source with index-time masks such as SEDCMD: the add-on on a heavy forwarder, which masks first.
>
> **Price and removal**
>
> - The Log10x engine is free on up to 10 nodes with no licence token, and priced per node above that. https://www.log10x.com/pricing
> - The app is open source under the MIT License and makes no outbound calls.
> - Indexed events stay readable with the app alone, without a Receiver.
>
> Full setup: https://github.com/log-10x/splunk-app/tree/main/tenx-for-splunk

**Installation**

> 1. **Choose where the Receiver runs.**
>    - Beside Fluent Bit or Fluentd, which sends to the HTTP Event Collector.
>    - On a Splunk forwarder, in the add-on `TA-tenx-pipe` ([how](https://doc.log10x.com/run/input/forwarder/splunkUF/)). The forwarder sends the events with its own outputs.
>    - On a heavy forwarder, Splunk sends the chosen sourcetypes to the add-on on the same host ([how, and its delivery limits](https://doc.log10x.com/run/input/forwarder/splunkUF/#heavy-forwarder)).
> 2. **Install the app** on the search heads and on the instances that parse compact events. Restart Splunk on each before step 5.
> 3. **Create the index and token.** Create an index named `tenx_dml`.
>
>    On the HTTP Event Collector route, create one token that allows `tenx_dml` and the index for compact events.
>
>    The forwarder sets each event's index and sourcetype:
>    - templates: sourcetype `tenx_dml_raw_json`, index `tenx_dml`
>    - compact events: sourcetype `tenx_encoded`, the index for compact events, with the original sourcetype in the indexed field `tenx_sourcetype`
> 4. **Index compact events under their original sourcetype.** Where the events are parsed, add this to a `local/props.conf` of the app, then restart Splunk there:
>
>    ```
>    [tenx_encoded]
>    TRANSFORMS-tenx_type = tenx-original-sourcetype
>    ```
>
>    On Splunk Cloud Platform, set it through the REST API, as the [guide](https://github.com/log-10x/splunk-app/tree/main/tenx-for-splunk#compact-events-under-the-original-sourcetype) shows.
>
>    Where CIM macros such as `cim_Authentication_indexes` list indexes, add the compact index to them.
> 5. **Start the Receiver** ([guide](https://doc.log10x.com/apps/receiver/deploy/)) with these arguments, the source's field profile last:
>
>    ```
>    receiverOptimize true varMaxRecurIndexes 0 timestampZone UTC timestampMaxPerObject 1 groupJoinLines false @run/fields/windows-security-xml.yaml
>    ```
>
>    A source with a field profile that writes local time without an offset takes its own zone in place of UTC.
>
>    The add-on `TA-tenx-pipe` sets these arguments itself and takes the profile as its `fields` setting. On a heavy forwarder, the rules `tenx_compact_sysmon` and `tenx_compact_windows_security_xml` carry their own profile, and `fields` applies to `tenx_compact`.
>
>    The [Fluent Bit example](https://github.com/log-10x/splunk-app/tree/main/tenx-for-splunk#fluent-bit-beside-the-receiver) has the parsers and outputs for Windows sources.
> 6. **Set the `tenx-events` macro** to the compact index, under Settings > Advanced search > Search macros:
>
>    ```
>    index=my_compact_index (sourcetype::tenx_encoded OR tenx_sourcetype::*)
>    ```
>
>    `tx` and the Overview and Health pages read the indexes this macro names.
> 7. **Load earlier templates.** Only where templates were indexed before the app was installed, run once as an admin:
>
>    ```
>    | makeresults | sendalert tenx_dml_to_kv param.from=0
>    ```
>
> To upgrade, install the new package on the same instances and restart Splunk on each, before the Receiver is upgraded.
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

Upload in this order, from `splunkbase/screenshots/`. Splunkbase takes up to five images at 1200 by 900 and no captions.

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
| CIM | 8.8.0 and 8.9.0 |
| Log10x Receiver | 1.1.184 |

**Release notes**

Splunkbase keeps notes per release. This block holds the notes of the version being uploaded.

1.4.9:

> - The search `` `tenx-result` `` returns the Overview figures as one row, for scripts and AI clients that cannot open the page.
> - Overview shows Volume saved and Reduction for a time range that holds events and no template records.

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
