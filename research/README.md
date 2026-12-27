# Research index

The [released Linux_Auditd model](../build/apps/SA_index_exile_auditd/default/data/models/Linux_Auditd.json) uses an Auditd root and 44 record-specific children. Keep its tags and dataset references when installing the release. Neither study is a prerequisite.

## Native auditd and ESCU

The [Study model](auditd-escu/README.md) projects 121 distinct fields onto one root. Filtering by record type alone can change membership because the original children also require tags. [Live validation](auditd-escu/LIVE-VALIDATION.md) found matching counts for 31,369 records in one window.

The [Compat experiment](auditd-escu/COMPATIBILITY.md) adds extraction and macro changes. Of 72 direct searches, 71 returned no rows. Execution alone does not establish detection coverage. The [qualification report](auditd-escu/PRODUCTION-QUALIFICATION.md) supersedes earlier readiness conclusions.

From the repository root run `python research/auditd-escu/escu_runner.py --mode offline`. On 2026-12-27 all 15 fixtures passed, but the command returned 1: the model lacks `msg` and the indirect Risk rule remains unresolved. Review the [remaining gates](auditd-escu/KNOWN-GAPS.md) before any promotion.

## Auditbeat and CIM Endpoint

This [independent study](auditbeat-endpoint/README.md) evaluates process and file mapping, [ESCU compatibility](auditbeat-endpoint/ESCU-COMPATIBILITY.md) and [verification trials](auditbeat-endpoint/VERIFICATION.md). Its collector measurements do not validate native auditd searches.
