#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
#
# Rule Zero host wrapper for qa-11x-fleet-sync.
# Zero host Python/jq dependencies and zero Docker socket mounting.

set -euo pipefail

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(dirname "${SCRIPT_PATH}")"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PY_IMG="${QA_PYTHON_IMAGE:-sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7}"
TRIVY_IMG="${QA_TRIVY_IMAGE:-aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb}"

QA_CPU_LIMIT="${QA_CPU_LIMIT:-2}"
QA_MEM_LIMIT="${QA_MEM_LIMIT:-2g}"
QA_PIDS_LIMIT="${QA_PIDS_LIMIT:-256}"

usage() {
  cat <<'EOF'
Usage: qa-11x-fleet-sync <command> [options]

Commands:
  check [--group qa-11x|third-party|ops-11x] [--workers <n>] [--timeout <sec>] [--output <path>] [--json] [--limit <n>] [--full] [--manifest <path>]
      Inspect upstream OCI digests via HEAD/GET without pulling images.
      Exit codes: 0=OK, 10=DRIFT_STALE, 20=BROKEN_404|ARCH_MISMATCH|ERROR.

  verify-contracts [--group qa-11x|third-party|ops-11x] [--all | --only <id>] [--manifest <path>]
      [--trivy-cache-dir <dir>] [--offline-trivy-db] [--image-tarball <tar>]
      Pull changed candidates (or scan local tarball) and certify sequentially (1 container at a time):
      non-root UID execution, declarative runtime probes, and Trivy gate.

  rotate [--dry-run | --apply] [--strict] [--report-md <path>] --repo <path> [--repo <path> ...] [--manifest <path>] [--json] [--limit <n>] [--full]
      Preview (--dry-run, :ro) or atomically apply (--apply, certified only)
      @sha256 digest rotations offline (--network none).

  audit-sources --docker-qa-dir <path> [--include-matrix] [--group qa-11x|third-party|ops-11x] [--manifest <path>] [--json]
      Cross-check fleet-manifest.json against local docker-qa docker-bake.hcl and buildqa.sh offline (:ro).

  export-lock [--group qa-11x|third-party|ops-11x] [--output dist/fleet.lock.json] [--manifest <path>] [--cosign-key <pem>] [--json] [--limit <n>] [--full]
      Generate deterministic fleet.lock.json offline (--network none) with optional detached Cosign sidecar.

  verify-lock [--lockfile dist/fleet.lock.json] [--cosign-pub <pem>] [--require-cosign] [--json] [--limit <n>] [--full]
      Verify fleet.lock.json .sha256, optional .hmac, and detached .cosign.bundle offline (--network none).

  verify-cosign --pub <pem> [--group qa-11x|third-party|ops-11x] [--manifest <path>] [--json] [--limit <n>] [--full]
      Verify pinned @sha256 OCI image signatures via Cosign (read-only, zero Docker socket/push).

  --version | -V    Show tool version.
  --help    | -h    Show this help message.

Examples:
  qa-11x-fleet-sync export-lock --output dist/fleet.lock.json --cosign-key ~/.keys/cosign.key --json
  qa-11x-fleet-sync verify-lock --lockfile dist/fleet.lock.json --cosign-pub ~/.keys/cosign.pub --require-cosign --json
  qa-11x-fleet-sync verify-cosign --pub ~/.keys/cosign.pub --group qa-11x --json

Exit codes:
  0   OK / PASS
  1   Verification, rotation, or CLI failure
  10  DRIFT_STALE (check)
  20  BROKEN_404 / ARCH_MISMATCH / ERROR (check)
EOF
}

die() {
  echo "ERROR: $*" >&2
  exit 1
}

guard_non_root_host() {
  local eff_uid="${FLEET_SYNC_EUID:-${EUID}}"
  local dockerenv="${FLEET_SYNC_DOCKERENV:-/.dockerenv}"
  if [ "${eff_uid}" -eq 0 ] && [ ! -f "${dockerenv}" ]; then
    die "Refusing to execute fleet-sync.sh as root on host (Rule Zero)."
  fi
}

require_docker() {
  command -v docker >/dev/null 2>&1 || die "Docker Engine is required on PATH (Rule Zero)."
}

resolve_cache_dir() {
  printf '%s\n' "${FLEET_SYNC_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/qa-11x-fleet-sync}"
}

resolve_abs_file() {
  local raw="$1"
  [ ! -L "${raw}" ] || die "Symlink rejected (SEC-PATH-01): ${raw}"
  [ -f "${raw}" ] || die "File not found: ${raw}"
  readlink -f "${raw}"
}

resolve_abs_dir() {
  local raw="$1"
  [ -d "${raw}" ] || die "Directory not found: ${raw}"
  readlink -f "${raw}"
}

run_python_container() {
  local net_mode="$1"
  shift
  local docker_args=(run --rm --restart=no --init)
  docker_args+=(--cpus="${QA_CPU_LIMIT}" --memory="${QA_MEM_LIMIT}" --pids-limit="${QA_PIDS_LIMIT}")
  docker_args+=(--read-only --tmpfs "/tmp:rw,nosuid,nodev" --cap-drop=ALL)
  docker_args+=(--security-opt=no-new-privileges:true -u "$(id -u):$(id -g)")
  docker_args+=(-e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONPATH=/app/src)
  docker_args+=(-v "${REPO_ROOT}:/app:ro" -w /app)
  if [ "${net_mode}" = "none" ]; then
    docker_args+=(--network none)
  fi
  if [ -n "${DOCKERHUB_USERNAME:-}" ] && [ -n "${DOCKERHUB_TOKEN:-}" ] && [ "${net_mode}" = "online" ]; then
    docker_args+=(-e DOCKERHUB_USERNAME -e DOCKERHUB_TOKEN)
  fi
  if [ -n "${FLEET_SIGNING_KEY:-}" ]; then
    docker_args+=(-e FLEET_SIGNING_KEY)
  fi
  if [ -n "${COSIGN_PASSWORD+x}" ]; then
    docker_args+=(-e COSIGN_PASSWORD)
  fi
  docker "${docker_args[@]}" "$@"
}

cmd_version() {
  run_python_container none "${PY_IMG}" python3 -m fleet_sync --version
}

cmd_check() {
  local manifest="${REPO_ROOT}/fleet-manifest.json"
  local output_file=""
  local extra_flags=()
  while [ "$#" -gt 0 ]; do
    case "$1" in
      -h | --help)
        usage
        return 0
        ;;
      --json | --full)
        extra_flags+=("$1")
        shift
        ;;
      --group | --workers | --timeout | --limit)
        [ "$#" -ge 2 ] || die "$1 requires a value"
        extra_flags+=("$1" "$2")
        shift 2
        ;;
      --output)
        [ "$#" -ge 2 ] || die "--output requires a file path"
        output_file="$2"
        shift 2
        ;;
      --manifest)
        [ "$#" -ge 2 ] || die "--manifest requires a file path"
        manifest="$2"
        shift 2
        ;;
      *)
        die "Unknown option for check: $1"
        ;;
    esac
  done
  local abs_manifest
  abs_manifest="$(resolve_abs_file "${manifest}")"
  local mount_args=(-v "${abs_manifest}:/config/fleet-manifest.json:ro")
  if [ -n "${output_file}" ]; then
    [ ! -L "${output_file}" ] || die "Symlink rejected for --output (SEC-PATH-01)"
    mkdir -p "$(dirname "${output_file}")"
    local out_dir out_base
    out_dir="$(resolve_abs_dir "$(dirname "${output_file}")")"
    out_base="$(basename "${output_file}")"
    mount_args+=(-v "${out_dir}:/check-out:rw")
    extra_flags+=(--output "/check-out/${out_base}")
  fi
  run_python_container online \
    "${mount_args[@]}" \
    "${PY_IMG}" \
    python3 -m fleet_sync check --manifest /config/fleet-manifest.json "${extra_flags[@]}"
}

check_non_root_candidate() {
  local image_ref="$1"
  local req_non_root="$2"
  if [ "${req_non_root}" != "1" ]; then
    return 0
  fi
  local default_user
  default_user="$(docker image inspect --format '{{.Config.User}}' "${image_ref}" 2>/dev/null || true)"
  case "${default_user}" in
    "" | "root" | "0" | 0:* | root:*)
      return 1
      ;;
  esac
  docker run --rm --restart=no --init \
    --network none \
    --read-only \
    --tmpfs /tmp:rw,exec,nosuid,nodev \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    -e HOME=/tmp \
    "${image_ref}" \
    sh -ec 'test "$(id -u)" != "0"' >/dev/null 2>&1
}

run_trivy_scan() {
  local slot_dir="$1"
  local trivy_cache_dir="$2"
  local offline_db="$3"
  local image_tarball="$4"
  local image_ref="$5"
  local trivy_docker=(run --rm --restart=no --init --cpus="${QA_CPU_LIMIT}" --memory="${QA_MEM_LIMIT}" --pids-limit="${QA_PIDS_LIMIT}" --cap-drop=ALL --security-opt=no-new-privileges:true -u "$(id -u):$(id -g)" -e HOME=/tmp -e TRIVY_CACHE_DIR=/tmp/trivy-cache)
  local trivy_args=(image --scanners vuln --severity "HIGH,CRITICAL" --ignore-unfixed --format json)
  if [ "${offline_db}" -eq 1 ] || [ -n "${image_tarball}" ]; then
    trivy_docker+=(--network none --read-only --tmpfs "/tmp:rw,nosuid,nodev")
  fi
  if [ "${offline_db}" -eq 1 ]; then
    trivy_docker+=(-v "${trivy_cache_dir}:/tmp/trivy-cache:ro")
    trivy_args+=(--skip-db-update --offline-scan)
  else
    trivy_docker+=(-v "${trivy_cache_dir}:/tmp/trivy-cache")
  fi
  if [ -n "${image_tarball}" ]; then
    trivy_docker+=(-v "${image_tarball}:/in/image.tar:ro")
    trivy_args+=(--input /in/image.tar)
  else
    trivy_args+=("${image_ref}")
  fi
  local trivy_rc=0
  docker "${trivy_docker[@]}" "${TRIVY_IMG}" "${trivy_args[@]}" \
    >"${slot_dir}/trivy.json" 2>"${slot_dir}/trivy.stderr" || trivy_rc=$?
  printf '%s\n' "${trivy_rc}" >"${slot_dir}/trivy_rc"
}

run_single_candidate() {
  local slot_dir="$1"
  local trivy_cache_dir="$2"
  local offline_db="${3:-0}"
  local image_tarball="${4:-}"
  local img_id image_ref req_non_root
  img_id="$(cat "${slot_dir}/id")"
  image_ref="$(cat "${slot_dir}/image_ref")"
  req_non_root="$(cat "${slot_dir}/require_non_root")"

  if [ -n "${image_tarball}" ]; then
    printf '1\n' >"${slot_dir}/tarball_mode"
    printf '1\n' >"${slot_dir}/non_root_ok"
    printf '0\n' >"${slot_dir}/probes_passed"
    printf '0\n' >"${slot_dir}/probes_total"
    run_trivy_scan "${slot_dir}" "${trivy_cache_dir}" "${offline_db}" "${image_tarball}" "${image_ref}"
    return 0
  fi

  local docker_timeout="${FLEET_SYNC_DOCKER_TIMEOUT:-300}"
  echo "[verify-contracts] Pulling candidate ${img_id} (${image_ref})..." >&2
  if ! timeout "${docker_timeout}" docker pull "${image_ref}" >/dev/null; then
    printf '0\n' >"${slot_dir}/non_root_ok"
    printf '0\n' >"${slot_dir}/probes_passed"
    printf '0\n' >"${slot_dir}/probes_total"
    printf '1\n' >"${slot_dir}/trivy_rc"
    printf 'docker pull failed for %s\n' "${image_ref}" >"${slot_dir}/error"
    return 0
  fi

  local non_root_ok=1
  if ! check_non_root_candidate "${image_ref}" "${req_non_root}"; then
    non_root_ok=0
  fi
  printf '%s\n' "${non_root_ok}" >"${slot_dir}/non_root_ok"

  local probes_total=0
  local probes_passed=0
  local probe_line
  while IFS= read -r probe_line; do
    [ -n "${probe_line}" ] || continue
    probes_total=$((probes_total + 1))
    if timeout "${docker_timeout}" docker run --rm --restart=no --init \
      --cpus="${QA_CPU_LIMIT}" \
      --memory="${QA_MEM_LIMIT}" \
      --pids-limit="${QA_PIDS_LIMIT}" \
      --network none \
      --read-only \
      --tmpfs /tmp:rw,exec,nosuid,nodev \
      --cap-drop=ALL \
      --security-opt=no-new-privileges:true \
      -u "$(id -u):$(id -g)" \
      -e HOME=/tmp \
      "${image_ref}" \
      sh -ec "${probe_line}" >/dev/null 2>&1; then
      probes_passed=$((probes_passed + 1))
    fi
  done <"${slot_dir}/probes.txt"
  printf '%s\n' "${probes_passed}" >"${slot_dir}/probes_passed"
  printf '%s\n' "${probes_total}" >"${slot_dir}/probes_total"

  run_trivy_scan "${slot_dir}" "${trivy_cache_dir}" "${offline_db}" "" "${image_ref}"
}

cmd_verify_contracts() {
  local manifest="${REPO_ROOT}/fleet-manifest.json"
  local select_all=0
  local offline_db=0
  local custom_trivy_cache=""
  local image_tarball=""
  local group_args=()
  local only_ids=()
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --all)
        select_all=1
        shift
        ;;
      --group)
        [ "$#" -ge 2 ] || die "--group requires a group name"
        group_args=(--group "$2")
        shift 2
        ;;
      --only)
        [ "$#" -ge 2 ] || die "--only requires an image id"
        only_ids+=("$2")
        shift 2
        ;;
      --manifest)
        [ "$#" -ge 2 ] || die "--manifest requires a file path"
        manifest="$2"
        shift 2
        ;;
      --trivy-cache-dir)
        [ "$#" -ge 2 ] || die "--trivy-cache-dir requires a directory path"
        custom_trivy_cache="$2"
        shift 2
        ;;
      --offline-trivy-db)
        offline_db=1
        shift
        ;;
      --image-tarball)
        [ "$#" -ge 2 ] || die "--image-tarball requires a tarball file path"
        image_tarball="$2"
        shift 2
        ;;
      *)
        die "Unknown option for verify-contracts: $1"
        ;;
    esac
  done

  local abs_manifest work_dir trivy_cache abs_tarball=""
  abs_manifest="$(resolve_abs_file "${manifest}")"
  work_dir="$(mktemp -d "${TMPDIR:-/tmp}/fleet-sync-verify.XXXXXX")"
  _FLEET_VERIFY_WORK_DIR="${work_dir}"
  cleanup_verify_work_dir() {
    [ -n "${_FLEET_VERIFY_WORK_DIR:-}" ] && rm -rf -- "${_FLEET_VERIFY_WORK_DIR}"
  }
  trap cleanup_verify_work_dir EXIT INT TERM
  if [ -n "${custom_trivy_cache}" ]; then
    [ ! -L "${custom_trivy_cache}" ] || die "Symlink rejected for --trivy-cache-dir (SEC-PATH-01)"
    trivy_cache="$(resolve_abs_dir "${custom_trivy_cache}")"
  else
    trivy_cache="${work_dir}/trivy-cache"
    mkdir -p "${trivy_cache}"
  fi
  if [ "${offline_db}" -eq 1 ] && [ ! -f "${trivy_cache}/db/trivy.db" ]; then
    die "Offline Trivy DB missing at ${trivy_cache}/db/trivy.db (--offline-trivy-db fail-closed)"
  fi
  if [ -n "${image_tarball}" ]; then
    abs_tarball="$(resolve_abs_file "${image_tarball}")"
  fi
  mkdir -p "${work_dir}/jobs"

  local plan_args=(--manifest /config/fleet-manifest.json --emit-dir /work/jobs ${group_args[@]+"${group_args[@]}"})
  if [ "${select_all}" -eq 1 ]; then
    plan_args+=(--all)
  elif [ "${#only_ids[@]}" -gt 0 ]; then
    local item
    for item in "${only_ids[@]}"; do
      plan_args+=(--only "${item}")
    done
  else
    local check_rc=0
    run_python_container online \
      -v "${abs_manifest}:/config/fleet-manifest.json:ro" \
      -v "${work_dir}:/work:rw" \
      "${PY_IMG}" \
      python3 -m fleet_sync check --manifest /config/fleet-manifest.json ${group_args[@]+"${group_args[@]}"} --json --output /work/check.json >/dev/null || check_rc=$?
    if [ "${check_rc}" -ne 0 ] && [ "${check_rc}" -ne 10 ] && [ "${check_rc}" -ne 20 ]; then
      die "OCI check failed before contract verification (exit ${check_rc})"
    fi
    plan_args+=(--check-report /work/check.json)
  fi

  run_python_container none \
    -v "${abs_manifest}:/config/fleet-manifest.json:ro" \
    -v "${work_dir}:/work:rw" \
    "${PY_IMG}" \
    python3 -m fleet_sync plan-contracts "${plan_args[@]}" >/dev/null

  if [ ! -s "${work_dir}/jobs/index.txt" ]; then
    echo "No candidate images require contract verification."
    return 0
  fi

  local slot
  while IFS= read -r slot; do
    [ -n "${slot}" ] || continue
    run_single_candidate "${work_dir}/jobs/${slot}" "${trivy_cache}" "${offline_db}" "${abs_tarball}"
  done <"${work_dir}/jobs/index.txt"

  local cache_dir
  cache_dir="$(resolve_cache_dir)"
  mkdir -p "${cache_dir}"
  chmod 0700 "${cache_dir}"
  run_python_container none \
    -v "${abs_manifest}:/config/fleet-manifest.json:ro" \
    -v "${work_dir}:/work:ro" \
    -v "${cache_dir}:/cert-cache:rw" \
    "${PY_IMG}" \
    python3 -m fleet_sync record-certification \
    --manifest /config/fleet-manifest.json \
    --results-dir /work/jobs \
    --cache-file /cert-cache/fleet-certification.json
}

cmd_rotate() {
  local manifest="${REPO_ROOT}/fleet-manifest.json"
  local apply_mode=0
  local strict_mode=0
  local json_mode=0
  local json_extra=()
  local report_md=""
  local repos=()
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --dry-run)
        apply_mode=0
        shift
        ;;
      --apply)
        apply_mode=1
        shift
        ;;
      --strict)
        strict_mode=1
        shift
        ;;
      --report-md)
        [ "$#" -ge 2 ] || die "--report-md requires a file path"
        report_md="$2"
        shift 2
        ;;
      --repo)
        [ "$#" -ge 2 ] || die "--repo requires a directory path"
        repos+=("$2")
        shift 2
        ;;
      --manifest)
        [ "$#" -ge 2 ] || die "--manifest requires a file path"
        manifest="$2"
        shift 2
        ;;
      --json)
        json_mode=1
        shift
        ;;
      --limit)
        [ "$#" -ge 2 ] || die "--limit requires a value"
        json_extra+=(--limit "$2")
        shift 2
        ;;
      --full)
        json_extra+=(--full)
        shift
        ;;
      *)
        die "Unknown option for rotate: $1"
        ;;
    esac
  done
  [ "${#repos[@]}" -gt 0 ] || die "rotate requires at least one --repo <path>"

  local abs_manifest manifest_dir manifest_base mount_mode
  abs_manifest="$(resolve_abs_file "${manifest}")"
  manifest_dir="$(dirname "${abs_manifest}")"
  manifest_base="$(basename "${abs_manifest}")"
  mount_mode="ro"
  local cli_args=(rotate)
  if [ "${apply_mode}" -eq 1 ]; then
    if [ ! -w "${manifest_dir}" ] || [ ! -w "${abs_manifest}" ]; then
      die "Manifest is read-only (${abs_manifest}); pass --manifest <writable-copy> for rotate --apply"
    fi
    mount_mode="rw"
    cli_args+=(--apply)
  else
    cli_args+=(--dry-run)
  fi
  [ "${strict_mode}" -eq 1 ] && cli_args+=(--strict)
  [ "${json_mode}" -eq 1 ] && cli_args+=(--json)
  [ "${#json_extra[@]}" -gt 0 ] && cli_args+=("${json_extra[@]}")

  local mount_args=(-v "${manifest_dir}:/manifest-dir:${mount_mode}")
  cli_args+=(--manifest "/manifest-dir/${manifest_base}")

  if [ -n "${report_md}" ]; then
    [ ! -L "${report_md}" ] || die "Symlink rejected for --report-md (SEC-PATH-01)"
    local report_dir report_base
    mkdir -p "$(dirname "${report_md}")"
    report_dir="$(resolve_abs_dir "$(dirname "${report_md}")")"
    report_base="$(basename "${report_md}")"
    mount_args+=(-v "${report_dir}:/report-out:rw")
    cli_args+=(--report-md "/report-out/${report_base}")
  fi

  local cache_dir
  cache_dir="$(resolve_cache_dir)"
  if [ -d "${cache_dir}" ]; then
    mount_args+=(-v "${cache_dir}:/cert-cache:${mount_mode}")
    cli_args+=(--cache-file /cert-cache/fleet-certification.json)
  else
    cli_args+=(--cache-file /tmp/missing-fleet-certification.json)
  fi

  local idx=0
  local repo abs_repo
  for repo in "${repos[@]}"; do
    abs_repo="$(resolve_abs_dir "${repo}")"
    mount_args+=(-v "${abs_repo}:/repos/repo_${idx}:${mount_mode}")
    cli_args+=(--repo "/repos/repo_${idx}")
    idx=$((idx + 1))
  done

  run_python_container none \
    "${mount_args[@]}" \
    "${PY_IMG}" \
    python3 -m fleet_sync "${cli_args[@]}"
}

cmd_audit_sources() {
  local manifest="${REPO_ROOT}/fleet-manifest.json"
  local docker_qa_dir=""
  local include_matrix=0
  local json_mode=0
  local group_args=()
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --docker-qa-dir)
        [ "$#" -ge 2 ] || die "--docker-qa-dir requires a directory path"
        docker_qa_dir="$2"
        shift 2
        ;;
      --include-matrix)
        include_matrix=1
        shift
        ;;
      --group)
        [ "$#" -ge 2 ] || die "--group requires a group name"
        group_args=(--group "$2")
        shift 2
        ;;
      --manifest)
        [ "$#" -ge 2 ] || die "--manifest requires a file path"
        manifest="$2"
        shift 2
        ;;
      --json)
        json_mode=1
        shift
        ;;
      *)
        die "Unknown option for audit-sources: $1"
        ;;
    esac
  done
  [ -n "${docker_qa_dir}" ] || die "audit-sources requires --docker-qa-dir <path>"
  [ ! -L "${docker_qa_dir}" ] || die "Symlink rejected for --docker-qa-dir (SEC-PATH-01)"
  local abs_manifest abs_docker_qa
  abs_manifest="$(resolve_abs_file "${manifest}")"
  abs_docker_qa="$(resolve_abs_dir "${docker_qa_dir}")"
  local cli_args=(audit-sources --manifest /config/fleet-manifest.json --docker-qa-dir /docker-qa ${group_args[@]+"${group_args[@]}"})
  [ "${include_matrix}" -eq 1 ] && cli_args+=(--include-matrix)
  [ "${json_mode}" -eq 1 ] && cli_args+=(--json)
  run_python_container none \
    -v "${abs_manifest}:/config/fleet-manifest.json:ro" \
    -v "${abs_docker_qa}:/docker-qa:ro" \
    "${PY_IMG}" \
    python3 -m fleet_sync "${cli_args[@]}"
}

cmd_export_lock() {
  local manifest="${REPO_ROOT}/fleet-manifest.json"
  local output="dist/fleet.lock.json"
  local cosign_key=""
  local json_mode=0
  local group_args=()
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --group)
        [ "$#" -ge 2 ] || die "--group requires a group name"
        group_args=(--group "$2")
        shift 2
        ;;
      --output)
        [ "$#" -ge 2 ] || die "--output requires a file path"
        output="$2"
        shift 2
        ;;
      --manifest)
        [ "$#" -ge 2 ] || die "--manifest requires a file path"
        manifest="$2"
        shift 2
        ;;
      --cosign-key)
        [ "$#" -ge 2 ] || die "--cosign-key requires a PEM key file path"
        cosign_key="$2"
        shift 2
        ;;
      --json)
        json_mode=1
        shift
        ;;
      *)
        die "Unknown option for export-lock: $1"
        ;;
    esac
  done

  local abs_manifest out_dir out_base
  abs_manifest="$(resolve_abs_file "${manifest}")"
  mkdir -p "$(dirname "${output}")"
  out_dir="$(resolve_abs_dir "$(dirname "${output}")")"
  out_base="$(basename "${output}")"

  local mount_args=(-v "${abs_manifest}:/config/fleet-manifest.json:ro" -v "${out_dir}:/out:rw")
  local cli_args=(export-lock --manifest /config/fleet-manifest.json --output "/out/${out_base}" ${group_args[@]+"${group_args[@]}"})
  if [ -n "${cosign_key}" ]; then
    local abs_key manifest_dir
    abs_key="$(resolve_abs_file "${cosign_key}")"
    manifest_dir="$(dirname "${abs_manifest}")"
    case "${abs_key}" in
      "${REPO_ROOT}/"* | "${manifest_dir}/"*)
        die "[QA-COSIGN-KEY-IN-REPO] Private key must reside outside repository: ${cosign_key}"
        ;;
    esac
    mount_args+=(-v "${abs_key}:/keys/cosign.key:ro")
    cli_args+=(--cosign-key /keys/cosign.key)
  fi
  local cache_dir
  cache_dir="$(resolve_cache_dir)"
  if [ -d "${cache_dir}" ]; then
    mount_args+=(-v "${cache_dir}:/cert-cache:ro")
    cli_args+=(--cache-file /cert-cache/fleet-certification.json)
  else
    cli_args+=(--cache-file /tmp/missing-fleet-certification.json)
  fi
  [ "${json_mode}" -eq 1 ] && cli_args+=(--json)

  run_python_container none \
    "${mount_args[@]}" \
    "${PY_IMG}" \
    python3 -m fleet_sync "${cli_args[@]}"
}

cmd_verify_lock() {
  local lockfile="dist/fleet.lock.json"
  local cosign_pub=""
  local require_cosign=0
  local json_mode=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --lockfile)
        [ "$#" -ge 2 ] || die "--lockfile requires a file path"
        lockfile="$2"
        shift 2
        ;;
      --cosign-pub)
        [ "$#" -ge 2 ] || die "--cosign-pub requires a public PEM file path"
        cosign_pub="$2"
        shift 2
        ;;
      --require-cosign)
        require_cosign=1
        shift
        ;;
      --json)
        json_mode=1
        shift
        ;;
      *)
        die "Unknown option for verify-lock: $1"
        ;;
    esac
  done
  local abs_lock lock_dir lock_base
  abs_lock="$(resolve_abs_file "${lockfile}")"
  lock_dir="$(dirname "${abs_lock}")"
  lock_base="$(basename "${abs_lock}")"
  local mount_args=(-v "${lock_dir}:/lock-dir:ro")
  local cli_args=(verify-lock --lockfile "/lock-dir/${lock_base}")
  if [ -n "${cosign_pub}" ]; then
    local abs_pub
    abs_pub="$(resolve_abs_file "${cosign_pub}")"
    mount_args+=(-v "${abs_pub}:/keys/cosign.pub:ro")
    cli_args+=(--cosign-pub /keys/cosign.pub)
  fi
  [ "${require_cosign}" -eq 1 ] && cli_args+=(--require-cosign)
  [ "${json_mode}" -eq 1 ] && cli_args+=(--json)
  run_python_container none \
    "${mount_args[@]}" \
    "${PY_IMG}" \
    python3 -m fleet_sync "${cli_args[@]}"
}

cmd_verify_cosign() {
  local manifest="${REPO_ROOT}/fleet-manifest.json"
  local pub=""
  local json_mode=0
  local group_args=()
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --pub)
        [ "$#" -ge 2 ] || die "--pub requires a public PEM file path"
        pub="$2"
        shift 2
        ;;
      --group)
        [ "$#" -ge 2 ] || die "--group requires a group name"
        group_args=(--group "$2")
        shift 2
        ;;
      --manifest)
        [ "$#" -ge 2 ] || die "--manifest requires a file path"
        manifest="$2"
        shift 2
        ;;
      --json)
        json_mode=1
        shift
        ;;
      *)
        die "Unknown option for verify-cosign: $1"
        ;;
    esac
  done
  [ -n "${pub}" ] || die "verify-cosign requires --pub <pem>"
  local abs_manifest abs_pub
  abs_manifest="$(resolve_abs_file "${manifest}")"
  abs_pub="$(resolve_abs_file "${pub}")"
  local cli_args=(verify-cosign --manifest /config/fleet-manifest.json --pub /keys/cosign.pub ${group_args[@]+"${group_args[@]}"})
  [ "${json_mode}" -eq 1 ] && cli_args+=(--json)
  run_python_container online \
    -v "${abs_manifest}:/config/fleet-manifest.json:ro" \
    -v "${abs_pub}:/keys/cosign.pub:ro" \
    "${PY_IMG}" \
    python3 -m fleet_sync "${cli_args[@]}"
}

main() {
  guard_non_root_host
  if [ "$#" -eq 0 ]; then
    usage
    exit 1
  fi
  case "$1" in
    -h | --help | help)
      usage
      exit 0
      ;;
    -V | --version)
      require_docker
      cmd_version
      ;;
    check)
      require_docker
      shift
      cmd_check "$@"
      ;;
    verify-contracts)
      require_docker
      shift
      cmd_verify_contracts "$@"
      ;;
    rotate)
      require_docker
      shift
      cmd_rotate "$@"
      ;;
    audit-sources)
      require_docker
      shift
      cmd_audit_sources "$@"
      ;;
    export-lock)
      require_docker
      shift
      cmd_export_lock "$@"
      ;;
    verify-lock)
      require_docker
      shift
      cmd_verify_lock "$@"
      ;;
    verify-cosign)
      require_docker
      shift
      cmd_verify_cosign "$@"
      ;;
    *)
      die "Unknown command: $1 (use --help for usage)"
      ;;
  esac
}

main "$@"
