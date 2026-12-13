#!/usr/bin/env bash
# Start sys_generator in every Running Pod with the label app=<label>.
# sys_generator waits for SIGUSR1, so start the collectors first.
#
# usage: ./exe.sh [label] [container]
#   ./exe.sh sys-gen            # benchmark Pods only (centralized collectors)
#   ./exe.sh exp2 sys-gen       # Pods that also contain a Monitoring Container
#
# sys_generator is PID 1 of its container (exec-form CMD), so the signal is sent
# to PID 1 with the shell's kill builtin. The image does not need pkill.
set -euo pipefail

LABEL="${1:-sys-gen}"
CONTAINER="${2:-}"
NS="${NS:-default}"

C=()
[[ -n "$CONTAINER" ]] && C=(-c "$CONTAINER")

mapfile -t PODS < <(kubectl get pods -n "$NS" -l "app=$LABEL" \
  --field-selector=status.phase=Running -o name)

if ((${#PODS[@]} == 0)); then
  echo "No Running pods with label app=$LABEL in namespace $NS." >&2
  exit 1
fi

printf '%s\n' "${PODS[@]}" \
  | xargs -P 32 -I{} kubectl exec -n "$NS" {} ${C[@]+"${C[@]}"} -- sh -c 'kill -USR1 1'

echo "Sent SIGUSR1 to ${#PODS[@]} pod(s) with label app=$LABEL."
