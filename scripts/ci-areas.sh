#!/usr/bin/env bash
# Classify changed paths into CI workflow areas.
#
# Usage: scripts/ci-areas.sh < changed-paths
#        scripts/ci-areas.sh --all
#        scripts/ci-areas.sh --local < changed-paths
set -euo pipefail
export LC_ALL=C

everything='^(\.github/(workflows|actions)/|Makefile$|rust-toolchain\.toml$|scripts/ci-areas\.sh$)'
core_manifests='Cargo\.(toml|lock)$'
ffi_upstream='^(crates/tendril-(core|relay|runtime|ffi|cli)/|'"$core_manifests"')'
py_node_upstream='^(crates/tendril-(core|relay|runtime|cli)/|'"$core_manifests"')'
# A quick start selects the jobs that run it. Each use closes the group.
examples='^examples/(run-pair\.py$|'

names=(rust rust-platforms vectors-go python node web android apple apple-xcframework site container scripts)
declare -A uses_shared_vectors=(
    [rust]=true
    [rust-platforms]=true
    [vectors-go]=true
    [python]=true
    [node]=true
    [web]=true
    [android]=true
    [apple]=true
)
declare -A areas=(
    [rust]="(^(crates/|scripts/test-shard\.py$|${core_manifests})|${examples}(rust|pipe)/))"
    [rust-platforms]="^(crates/|${core_manifests})"
    [vectors-go]="(${ffi_upstream}|^bindings/(go|kotlin|python)/|^spec/vectors/|${examples}(go|kotlin|python)/))"
    [python]="(${py_node_upstream}|^bindings/python/|${examples}python/))"
    [node]="(${ffi_upstream}|^bindings/(go|node)/|${examples}node/)|^examples/go/(http/|go\.mod$))"
    [web]="^(crates/tendril-(core|relay|runtime|cli|wasm)/|${core_manifests}|bindings/(node|web)/|deploy/cloudflare/)|${examples}(node|web)/)"
    [android]="(${ffi_upstream}|^bindings/kotlin/|^examples/(android|kotlin/src/shared)/)"
    [apple]="(${ffi_upstream}|^bindings/swift/|^Package\.swift$|^scripts/(build-xcframework\.sh|check_min_os\.py)$|${examples}swift/))"
    # Two whole builds on a Mac: only for what the XCFramework is made of.
    [apple-xcframework]="^(crates/tendril-(core|relay|runtime|ffi)/(src/|include/|build\.rs$|Cargo\.toml$)|${core_manifests}|bindings/swift/Sources/CTendril/|scripts/(build-xcframework\.sh|check_min_os\.py)$)"
    [site]='^(site/|docs/)'
    [container]="^(Containerfile$|\.containerignore$|crates/|${core_manifests})"
    [scripts]='^scripts/'
)

matches() {
    local status=0
    grep -Eq "$1" "$2" || status=$?
    [ "$status" -le 1 ] || exit "$status"
    return "$status"
}

changed=$(mktemp)
trap 'rm -f "$changed"' EXIT
all=false
case "$#:${1:-}" in
    1:--all) all=true ;;
    1:--local) cat > "$changed" ;;
    0:)
        cat > "$changed"
        if matches "$everything" "$changed"; then all=true; fi
        ;;
    *)
        printf 'usage: %s [--all|--local] < changed-paths\n' "$0" >&2
        exit 2
        ;;
esac

shared_vectors=false
if [ "$all" = false ]; then
    awk_status=0
    awk '/^spec\/vectors\// && !/^spec\/vectors\/verify_go\// { found=1; exit } END { exit !found }' "$changed" || awk_status=$?
    [ "$awk_status" -le 1 ] || exit "$awk_status"
    if [ "$awk_status" -eq 0 ]; then
        shared_vectors=true
    fi
fi

for area in "${names[@]}"; do
    run=$all
    if [ "$run" = false ] && [ "$shared_vectors" = true ] && [ "${uses_shared_vectors[$area]:-false}" = true ]; then
        run=true
    fi
    if [ "$run" = false ] && matches "${areas[$area]}" "$changed"; then
        run=true
    fi
    echo "$area=$run"
done
