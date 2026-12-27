set -euo pipefail
: "${start:?}" "${end:?}"
(( end > start && end - start <= 300 )) || exit 1
declare -F q >/dev/null || exit 1
base_search='search index=linux (sourcetype=linux_audit OR sourcetype=auditd)'
dataset='from datamodel=Linux_Auditd_Study.Auditd'
normalize() {
  sed '1d;s/"//g' | LC_ALL=C sort
}
reference=$(q "$base_search | stats count by type" | normalize)
[[ -n "$reference" ]] || exit 1
projected=$(q '| datamodel Linux_Auditd_Study Auditd search | stats count by Auditd.type' | normalize)
[[ "$reference" == "$projected" ]] || exit 1
for mode in false true; do
  actual=$(q "| tstats summariesonly=$mode count $dataset by Auditd.type" | normalize)
  [[ "$reference" == "$actual" ]] || exit 1
done
positive=$(q "$base_search type=SYSCALL comm=* | stats count" | tail -1)
[[ "$positive" =~ ^[1-9][0-9]*$ ]] || exit 1
for mode in false true; do
  [[ $(q "| tstats summariesonly=$mode count $dataset where Auditd.type=SYSCALL Auditd.comm=*" | tail -1) == "$positive" ]] || exit 1
  [[ $(q "| tstats summariesonly=$mode count $dataset where Auditd.type=SYSCALL Auditd.comm=ixe_no_match_QA_63478" | tail -1) == 0 ]] || exit 1
done
echo "PASS: counts and controls; SYSCALL=$positive"
