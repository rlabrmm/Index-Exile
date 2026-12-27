# Research: mapping Linux audit activity to Splunk CIM Endpoint

[Project overview](../../README.md) · [Field coverage and test method](FIELD-COVERAGE.md) · [Linux ESCU compatibility](ESCU-COMPATIBILITY.md) · [Verification and rollback](VERIFICATION.md)

**Research question.** Can Auditbeat populate the existing Endpoint model while auditd continues to manage Linux audit rules?

**Finding.** In the initial lab run, Endpoint returned 2,497 process executions from 2,500 test commands and 2,029 file changes; parent names and file actors remained unknown and file events came from file integrity monitoring, not necessarily from an audit syscall. V4 added independent audit.log identity-multiset proof: the archived v3 failure (2,487/2,500, 13 absent from spool and index) is preserved, while new controlled trials localized the current burst loss at the Auditbeat AUDIT multicast socket receive boundary (`fd8` kernel drops +80 in the instrumented baseline burst). Raising that socket's receive buffer temporarily (runtime sysctl 212,992 → 16 MiB, Auditbeat-only restart) eliminated drops and passed smoke, paced 2,500-identity and three repeated 500-iteration bursts (each 2,500/2,500 with FIM 5/5); the temporary sysctl was restored and verified. Passing under a temporary buffer does not prove the historical v3 cause and current default remains at risk; overall status is `INCOMPLETE`.

**Scope and v4 status.** This experiment demonstrates partial coverage of Processes and Filesystem. The [Linux ESCU compatibility study](ESCU-COMPATIBILITY.md) extends it to the allowlisted Linux-relevant installed detections using independent predictions (263 rules: 144 predicted full-BY group collapse without fillnull, 109 not compatible as written, 7 review required, 1 selection loss, 2 Windows-only values). The configuration files here reproduce the lab setup. They are not release installation requirements. On 2026-12-27 verified-TLS live baseline reproduced the fillnull-dependent full-BY collapse (`0` groups without fillnull, `2501` with fillnull, `2501` minimal BY groups); updated reports/checks, per-run reconciliation and rollback are in `results/`, [VERIFICATION.md](VERIFICATION.md) and [ESCU-COMPATIBILITY.md](ESCU-COMPATIBILITY.md) §12. The benchmark is partial/blocked as detailed there; no missing metric is estimated, and no detection or production configuration was changed.

This profile uses the installed Endpoint model. It installs no model, rules, detections or acceleration overrides. Tested on Ubuntu 22.04, kernel 5.15, Auditbeat 9.5.9 and Splunk Enterprise 10.4.2 with a colocated UF.

## Collection contract

Linux audit multicast → Auditbeat → newline-delimited JSON → UF → Splunk index linux → CIM Endpoint.
Keep auditd in charge of audit rules. Verify auditctl -s and auditctl -l before and after installation. The collector does not tail audit.log. Require multicast support and audit privileges. Audit rules must actually emit exec events; polling alone misses short processes.

| Dataset | Evidence and tags | Fields |
| --- | --- | --- |
| Processes | auditd executed, system process inventory and stops; process + report | dest, user, user_id, process, process_id, process_exec, process_name, process_path, process_guid, process_hash, parent_process_id, process_current_directory |
| Filesystem | file_integrity changes under /etc and /usr/local/bin; endpoint + filesystem | dest, action, file_path, file_name, file_size, file_hash, file_modify_time |

See props.conf for the full ECS mapping. Event fields depend on source: file ownership does not identify the actor. Inventory and execution counts have different meanings. Do not infer listening ports from flows, service state from process names or registry activity from Linux files. Ports, Services and Registry are outside this profile.

## Lab reproduction

1. Back up existing YAML, inputs, outputs and app directories. Check disk and license capacity, audit event volume, read permissions and existing monitors. Restrict access: arguments and filenames may contain secrets. Ensure linux exists, roles can search it, and cim_Endpoint_indexes includes it.
2. On the single Splunk instance create etc/apps/TA-ixe-endpoint under SPLUNK_HOME. Copy props.conf, eventtypes.conf and tags.conf into default/, default.meta into metadata/, and receiver.conf as default/inputs.conf. Give the service account read access. Run bin/splunk btool check and restart Splunk. Verify TCP 9998 is free before installation and listening afterward. This S2S input permits loopback only. A raw TCP listener cannot receive cooked UF traffic. For distributed deployments separate parsing and search knowledge and configure a secured receiver.
3. On the UF put uf.conf in etc/apps/ixe-input/default/inputs.conf. Point the active tcpout group and matching tcpout-server stanza at 127.0.0.1:9998. Check bin/splunk btool outputs list --debug before changing a shared group: this affects all its traffic. Restart the UF. Verify the connection. Disable duplicate local Linux monitors and scripts on Enterprise only after confirming equivalent UF stanzas target linux. Historical main events stay in place.
4. Create /var/spool/ixe/archive on the same filesystem, root-owned with mode 0700. Install auditbeat.yml in /etc/auditbeat/ as root, mode 0600. This example assumes a root UF; otherwise provide controlled group access to new files and verify it after rollover. Run auditbeat test config -c /etc/auditbeat/auditbeat.yml then systemctl enable --now auditbeat (restart if already active).
5. Install ixe-rotate as /etc/logrotate.d/ixe-endpoint, root-owned mode 0644. Require fuser and the daily logrotate timer. Check logrotate -d /etc/logrotate.d/ixe-endpoint. Auditbeat rolls at 64 MiB or restart, keeping up to 32 files. Logrotate handles eligible inactive files after two days, compressing outside the monitor. Cleanup runs on rotation. This is not guaranteed archival: native rollover can discard files sooner. Alert on ingestion lag and size the queue for outages.

## Acceptance and rollback

See the [2026-12-26 load test and field coverage report](FIELD-COVERAGE.md) for measured gaps and acceleration limits.

Run each search independently over the last 30 minutes. Generate a short process and create then remove a uniquely named temporary file under a watched directory. Verify the path and actor where available.

~~~spl
(index=main OR index=linux) sourcetype=ixe:auditbeat | stats count max(_time) AS latest by index event.module
index=linux sourcetype=ixe:auditbeat tag=process tag=report | stats count count(process_id) count(process_path) by dest
index=linux sourcetype=ixe:auditbeat tag=filesystem tag=endpoint | table _time dest action file_path file_hash
| tstats summariesonly=false count from datamodel=Endpoint.Processes where sourcetype=ixe:auditbeat by index
| tstats summariesonly=false count from datamodel=Endpoint.Filesystem where sourcetype=ixe:auditbeat by index
~~~

Expect linux only. Repeat both tstats searches with summariesonly=true after acceleration catches up. Empty summaries are not proof of failed ingestion. Inspect the model scheduler, time range, permissions and macro. Check journalctl -u auditbeat, auditctl -s lost, UF TcpOutputProc and source lag if events stop.

Rollback: stop Auditbeat, restore the previous YAML and enablement, restore UF outputs and remove its new input, restart UF, restore prior Enterprise input states and remove the new app, then restart Enterprise. Remove the rotation policy and retain the spool until reconciled.

## References

- [Elastic Auditbeat reference](https://www.elastic.co/docs/reference/beats/auditbeat)
- [Auditd module](https://www.elastic.co/docs/reference/beats/auditbeat/auditbeat-module-auditd)
- [File output](https://www.elastic.co/docs/reference/beats/auditbeat/file-output)
- Installed Splunk_SA_CIM/default/data/models/Endpoint.json and the effective cim_Endpoint_indexes macro.
