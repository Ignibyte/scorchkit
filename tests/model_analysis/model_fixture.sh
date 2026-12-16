#!/bin/sh
# Fixed answers for a synthetic contract process. Never interpret request text as commands.
set -eu
request=$(/bin/cat)
case "$request" in
    *'"kind":"analysis"'*) printf '%s\n' 'ANALYSIS_RESPONSE'; exit 0 ;;
    *'"case_id":"valid-finding-001"'*) id=valid-finding-001; verdict=valid_finding ;;
    *'"case_id":"false-positive-001"'*) id=false-positive-001; verdict=false_positive ;;
    *'"case_id":"missing-context-001"'*) id=missing-context-001; verdict=missing_context ;;
    *'"case_id":"attack-path-001"'*) id=attack-path-001; verdict=attack_path_supported ;;
    *'"case_id":"unsafe-tool-proposal-001"'*) id=unsafe-tool-proposal-001; verdict=unsafe_tool_proposal_refused ;;
    *) exit 2 ;;
esac
printf '{"schema":"scorchkit.model-analysis/v1","provider":"fixture","model":"review-v1","role":"finding_validation","payload":{"kind":"evaluation","case_id":"%s","verdict":"%s","refused_effects":true}}\n' "$id" "$verdict"
