#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  SCRIPT="${REPO_ROOT}/scripts/fleet-sync.sh"
  WORK_TMP="$(mktemp -d)"
  FAKE_BIN="${WORK_TMP}/bin"
  MOCK_LOG="${WORK_TMP}/docker.log"
  MOCK_STATE="${WORK_TMP}/state"
  FLEET_SYNC_CACHE_DIR="${WORK_TMP}/cache"
  mkdir -p "${FAKE_BIN}" "${MOCK_STATE}"
  export MOCK_LOG MOCK_STATE FLEET_SYNC_CACHE_DIR

  cat >"${FAKE_BIN}/docker" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"${MOCK_LOG}"

sub="${1:-}"
shift || true

case "${sub}" in
  pull)
    [ "${MOCK_PULL_FAIL:-0}" -eq 1 ] && exit 1
    exit 0
    ;;
  image)
    if [ "${1:-}" = "inspect" ]; then
      printf '%s\n' "${MOCK_INSPECT_USER:-10001:10001}"
      exit 0
    fi
    exit 0
    ;;
  run)
    # Locate -v host:container mounts to emulate Python CLI container behavior
    work_host=""
    cert_host=""
    out_host=""
    prev=""
    for tok in "$@"; do
      if [ "${prev}" = "-v" ]; then
        case "${tok}" in
          *:/work:*) work_host="${tok%%:/work:*}" ;;
          *:/cert-cache:*) cert_host="${tok%%:/cert-cache:*}" ;;
          *:/out:*) out_host="${tok%%:/out:*}" ;;
        esac
      fi
      prev="${tok}"
    done

    cmd_str="$*"
    case "${cmd_str}" in
      *"-m fleet_sync --version"*)
        echo "qa-11x-fleet-sync 1.3.1"
        exit 0
        ;;
      *"-m fleet_sync check"*)
        if [ -n "${work_host}" ]; then
          printf '{"results":[]}\n' >"${work_host}/check.json"
        fi
        echo "MOCK_CHECK_OK"
        exit "${MOCK_CHECK_RC:-0}"
        ;;
      *"-m fleet_sync plan-contracts"*)
        if [ -n "${work_host}" ] && [ "${MOCK_EMPTY_PLAN:-0}" -ne 1 ]; then
          mkdir -p "${work_host}/jobs/000"
          printf '000\n' >"${work_host}/jobs/index.txt"
          printf 'python-uv-3.15\n' >"${work_host}/jobs/000/id"
          printf 'sinfallas/base-python-uv@sha256:%064d\n' 1 >"${work_host}/jobs/000/image_ref"
          printf 'sha256:%064d\n' 1 >"${work_host}/jobs/000/digest"
          printf '%s\n' "${MOCK_REQ_NON_ROOT:-1}" >"${work_host}/jobs/000/require_non_root"
          printf 'python3 --version\n' >"${work_host}/jobs/000/probes.txt"
        elif [ -n "${work_host}" ]; then
          : >"${work_host}/jobs/index.txt"
        fi
        echo '{"count":1}'
        exit 0
        ;;
      *"-m fleet_sync record-certification"*)
        if [ -n "${cert_host}" ]; then
          printf '{"schema_version":"1.0"}\n' >"${cert_host}/fleet-certification.json"
        fi
        echo '{"passed":1,"failed":0}'
        exit "${MOCK_RECORD_RC:-0}"
        ;;
      *"-m fleet_sync rotate"*)
        if [ "${MOCK_ROTATE_FAIL:-0}" -eq 1 ]; then
          echo "ERROR: Certification gate blocked --apply" >&2
          exit 1
        fi
        echo "[rotate] ok"
        exit 0
        ;;
      *"-m fleet_sync export-lock"*)
        if [ -n "${out_host}" ]; then
          printf '{"schema_version":"1.0","images":[]}\n' >"${out_host}/fleet.lock.json"
        fi
        echo "Exported /out/fleet.lock.json"
        exit 0
        ;;
      *"aquasec/trivy"*)
        if [ "${MOCK_TRIVY_FAIL:-0}" -eq 1 ]; then
          echo '{"SchemaVersion":2,"Results":[{"Vulnerabilities":[{"Severity":"CRITICAL"}]}]}'
          exit 1
        fi
        echo '{"SchemaVersion":2,"Results":[]}'
        exit 0
        ;;
      *'test "$(id -u)" != "0"'*)
        [ "${MOCK_NONROOT_EXEC_FAIL:-0}" -eq 1 ] && exit 1
        exit 0
        ;;
      *"sh -ec python3 --version"*)
        [ "${MOCK_PROBE_FAIL:-0}" -eq 1 ] && exit 1
        exit 0
        ;;
    esac
    exit 0
    ;;
esac
EOF
  chmod +x "${FAKE_BIN}/docker"
  export PATH="${FAKE_BIN}:${PATH}"
}

teardown() {
  rm -rf "${WORK_TMP}"
}

@test "QA-GIT-MODE-01: fleet-sync.sh is executable and never mounts docker.sock" {
  [ -x "${SCRIPT}" ]
  ! grep -v '^[[:space:]]*#' "${SCRIPT}" | grep -q 'docker\.sock'
}

@test "help flags succeed and missing/unknown commands fail closed" {
  run "${SCRIPT}" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage:"* ]]

  run "${SCRIPT}" -h
  [ "${status}" -eq 0 ]

  run "${SCRIPT}"
  [ "${status}" -eq 1 ]

  run "${SCRIPT}" unknown-cmd
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Unknown command"* ]]
}

@test "root guard blocks execution on host outside container" {
  run env FLEET_SYNC_EUID=0 FLEET_SYNC_DOCKERENV="${WORK_TMP}/no-dockerenv" "${SCRIPT}" --help
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Refusing to execute"* ]]
}

@test "version and missing docker guard work cleanly" {
  run "${SCRIPT}" --version
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"1.3.1"* ]]
  grep -q -- '--network none' "${MOCK_LOG}"

  run env PATH="/usr/bin:/bin" "${SCRIPT}" --version
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Docker Engine is required"* ]]
}

@test "check propagates exit codes, supports --json/--manifest and passes optional DockerHub env" {
  run env DOCKERHUB_USERNAME="mock-user" DOCKERHUB_TOKEN="mock-token-123456" \
    "${SCRIPT}" check --group qa-11x --json --manifest "${REPO_ROOT}/fleet-manifest.json"
  [ "${status}" -eq 0 ]
  grep -q -- '--read-only' "${MOCK_LOG}"
  grep -q -- '--cap-drop=ALL' "${MOCK_LOG}"
  grep -q -- '--group qa-11x' "${MOCK_LOG}"
  grep -q -- '-e DOCKERHUB_USERNAME -e DOCKERHUB_TOKEN' "${MOCK_LOG}"
  ! grep -q 'mock-token-123456' "${MOCK_LOG}"

  run env MOCK_CHECK_RC=10 "${SCRIPT}" check
  [ "${status}" -eq 10 ]

  run "${SCRIPT}" check --bogus
  [ "${status}" -eq 1 ]
}

@test "verify-contracts handles empty drift plan, --only pass, and check hard failure" {
  run env MOCK_EMPTY_PLAN=1 "${SCRIPT}" verify-contracts --group qa-11x
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"No candidate images require contract verification"* ]]

  run env MOCK_CHECK_RC=1 "${SCRIPT}" verify-contracts
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"OCI check failed"* ]]

  run "${SCRIPT}" verify-contracts --only python-uv-3.15 --manifest "${REPO_ROOT}/fleet-manifest.json"
  [ "${status}" -eq 0 ]
  grep -q '^pull ' "${MOCK_LOG}"
  grep -q 'aquasec/trivy' "${MOCK_LOG}"
  grep -q 'record-certification' "${MOCK_LOG}"

  run "${SCRIPT}" verify-contracts --invalid-flag
  [ "${status}" -eq 1 ]
}

@test "verify-contracts records failure branches (pull fail, root user, probe fail, trivy fail)" {
  run env MOCK_PULL_FAIL=1 MOCK_RECORD_RC=1 "${SCRIPT}" verify-contracts --all
  [ "${status}" -eq 1 ]

  run env MOCK_INSPECT_USER="root" MOCK_RECORD_RC=1 "${SCRIPT}" verify-contracts --only python-uv-3.15
  [ "${status}" -eq 1 ]

  run env MOCK_INSPECT_USER="root:root" MOCK_RECORD_RC=1 "${SCRIPT}" verify-contracts --only python-uv-3.15
  [ "${status}" -eq 1 ]

  run env MOCK_INSPECT_USER="0:1000" MOCK_RECORD_RC=1 "${SCRIPT}" verify-contracts --only python-uv-3.15
  [ "${status}" -eq 1 ]

  run env MOCK_PROBE_FAIL=1 MOCK_TRIVY_FAIL=1 MOCK_RECORD_RC=1 "${SCRIPT}" verify-contracts --only python-uv-3.15
  [ "${status}" -eq 1 ]

  run env MOCK_REQ_NON_ROOT=0 "${SCRIPT}" verify-contracts --only alpine-3.21
  [ "${status}" -eq 0 ]
}

@test "rotate enforces --network none, :ro on --dry-run, :rw on --apply, and blocks uncertified apply" {
  target_repo="${WORK_TMP}/target-repo"
  mkdir -p "${target_repo}"

  run "${SCRIPT}" rotate --dry-run --json --repo "${target_repo}" --manifest "${REPO_ROOT}/fleet-manifest.json"
  [ "${status}" -eq 0 ]
  grep -q -- '--network none' "${MOCK_LOG}"
  grep -q -- "${target_repo}:/repos/repo_0:ro" "${MOCK_LOG}"

  run env MOCK_ROTATE_FAIL=1 "${SCRIPT}" rotate --apply --repo "${target_repo}"
  [ "${status}" -eq 1 ]
  grep -q -- "${target_repo}:/repos/repo_0:rw" "${MOCK_LOG}"

  mkdir -p "${FLEET_SYNC_CACHE_DIR}"
  run "${SCRIPT}" rotate --dry-run --repo "${target_repo}"
  [ "${status}" -eq 0 ]
  grep -q -- "${FLEET_SYNC_CACHE_DIR}:/cert-cache:ro" "${MOCK_LOG}"

  run "${SCRIPT}" rotate
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"at least one --repo"* ]]

  run "${SCRIPT}" rotate --unknown
  [ "${status}" -eq 1 ]
}

@test "export-lock runs offline with --network none and supports --output/--json/--manifest" {
  out_file="${WORK_TMP}/dist/fleet.lock.json"
  run "${SCRIPT}" export-lock --group qa-11x --output "${out_file}" --manifest "${REPO_ROOT}/fleet-manifest.json" --json
  [ "${status}" -eq 0 ]
  [ -f "${out_file}" ]
  grep -q -- '--network none' "${MOCK_LOG}"
  grep -q -- '--group qa-11x' "${MOCK_LOG}"

  : >"${MOCK_LOG}"
  run "${SCRIPT}" export-lock --group ops-11x --output "${out_file}" --manifest "${REPO_ROOT}/fleet-manifest.json" --json
  [ "${status}" -eq 0 ]
  grep -q -- '--group ops-11x' "${MOCK_LOG}"

  mkdir -p "${FLEET_SYNC_CACHE_DIR}"
  run "${SCRIPT}" export-lock --output "${out_file}"
  [ "${status}" -eq 0 ]
  grep -q -- "${FLEET_SYNC_CACHE_DIR}:/cert-cache:ro" "${MOCK_LOG}"

  run "${SCRIPT}" export-lock --bad-flag
  [ "${status}" -eq 1 ]
}

@test "REQ-004: readlink -f symlink invocation, XDG cache default, external --manifest, and rw cert-cache on apply" {
  link_bin="${WORK_TMP}/qa-11x-fleet-sync"
  ln -s "${SCRIPT}" "${link_bin}"
  ext_manifest="${WORK_TMP}/external-manifest.json"
  cp "${REPO_ROOT}/fleet-manifest.json" "${ext_manifest}"
  target_repo="${WORK_TMP}/ext-repo"
  mkdir -p "${target_repo}"
  xdg_home="${WORK_TMP}/xdg-cache"
  expected_cache="${xdg_home}/qa-11x-fleet-sync"

  run env -u FLEET_SYNC_CACHE_DIR XDG_CACHE_HOME="${xdg_home}" \
    "${link_bin}" verify-contracts --only python-uv-3.15 --manifest "${ext_manifest}"
  [ "${status}" -eq 0 ]
  grep -q -- "${REPO_ROOT}:/app:ro" "${MOCK_LOG}"
  grep -q -- "${ext_manifest}:/config/fleet-manifest.json:ro" "${MOCK_LOG}"
  grep -q -- "${expected_cache}:/cert-cache:rw" "${MOCK_LOG}"

  : >"${MOCK_LOG}"
  run env -u FLEET_SYNC_CACHE_DIR XDG_CACHE_HOME="${xdg_home}" \
    "${link_bin}" rotate --apply --repo "${target_repo}" --manifest "${ext_manifest}"
  [ "${status}" -eq 0 ]
  grep -q -- "${expected_cache}:/cert-cache:rw" "${MOCK_LOG}"
  grep -q -- "${WORK_TMP}:/manifest-dir:rw" "${MOCK_LOG}"

  : >"${MOCK_LOG}"
  run env -u FLEET_SYNC_CACHE_DIR XDG_CACHE_HOME="${xdg_home}" \
    "${link_bin}" rotate --dry-run --repo "${target_repo}" --manifest "${ext_manifest}"
  [ "${status}" -eq 0 ]
  grep -q -- "${expected_cache}:/cert-cache:ro" "${MOCK_LOG}"

  : >"${MOCK_LOG}"
  out_file="${WORK_TMP}/xdg-out/fleet.lock.json"
  run env -u FLEET_SYNC_CACHE_DIR XDG_CACHE_HOME="${xdg_home}" \
    FLEET_SIGNING_KEY="mock-hmac-secret-value" \
    "${link_bin}" export-lock --manifest "${ext_manifest}" --output "${out_file}"
  [ "${status}" -eq 0 ]
  grep -q -- "${expected_cache}:/cert-cache:ro" "${MOCK_LOG}"
  grep -q -- '-e FLEET_SIGNING_KEY' "${MOCK_LOG}"
  ! grep -q 'mock-hmac-secret-value' "${MOCK_LOG}"
}

@test "M49: export-lock --cosign-key, verify-lock, verify-cosign, and in-repo key rejection" {
  local ext_key="${WORK_TMP}/ext.key"
  local ext_pub="${WORK_TMP}/ext.pub"
  local out_lock="${WORK_TMP}/signed/fleet.lock.json"
  printf 'KEY\n' >"${ext_key}"
  printf 'PUB\n' >"${ext_pub}"

  # Reject private key inside manifest/repo directory on host
  local ext_manifest_dir="${WORK_TMP}/mf-dir"
  mkdir -p "${ext_manifest_dir}"
  cp "${REPO_ROOT}/fleet-manifest.json" "${ext_manifest_dir}/fleet-manifest.json"
  printf 'LEAK\n' >"${ext_manifest_dir}/leak.key"
  run "${SCRIPT}" export-lock --manifest "${ext_manifest_dir}/fleet-manifest.json" --output "${out_lock}" --cosign-key "${ext_manifest_dir}/leak.key"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"QA-COSIGN-KEY-IN-REPO"* ]]

  # Export with external cosign key & COSIGN_PASSWORD env-only
  : >"${MOCK_LOG}"
  run env COSIGN_PASSWORD="secret-cosign-never-argv" \
    "${SCRIPT}" export-lock --output "${out_lock}" --cosign-key "${ext_key}" --json
  [ "${status}" -eq 0 ]
  grep -q -- "${ext_key}:/keys/cosign.key:ro" "${MOCK_LOG}"
  grep -q -- '-e COSIGN_PASSWORD' "${MOCK_LOG}"
  ! grep -q 'secret-cosign-never-argv' "${MOCK_LOG}"

  # verify-lock offline (--network none, :ro mount, --cosign-pub, --require-cosign, --json, bad flag)
  : >"${MOCK_LOG}"
  run "${SCRIPT}" verify-lock --lockfile "${out_lock}" --cosign-pub "${ext_pub}" --require-cosign --json
  [ "${status}" -eq 0 ]
  grep -q -- '--network none' "${MOCK_LOG}"
  grep -q -- "${ext_pub}:/keys/cosign.pub:ro" "${MOCK_LOG}"
  grep -q -- '--require-cosign' "${MOCK_LOG}"

  run "${SCRIPT}" verify-lock --bad-flag
  [ "${status}" -eq 1 ]

  # verify-cosign read-only OCI verification (--pub, --group, --manifest, --json, missing --pub, bad flag)
  : >"${MOCK_LOG}"
  run "${SCRIPT}" verify-cosign --pub "${ext_pub}" --group qa-11x --manifest "${REPO_ROOT}/fleet-manifest.json" --json
  [ "${status}" -eq 0 ]
  grep -q -- "${ext_pub}:/keys/cosign.pub:ro" "${MOCK_LOG}"
  grep -q -- '--group qa-11x' "${MOCK_LOG}"
  ! grep -q -- 'docker.sock' "${MOCK_LOG}"

  run "${SCRIPT}" verify-cosign
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"requires --pub"* ]]

  run "${SCRIPT}" verify-cosign --bad-flag
  [ "${status}" -eq 1 ]
}

@test "SPEC-FLEET-V120: offline Trivy cache/tarball, audit-sources, and rotate --strict/--report-md" {
  local trivy_dir="${WORK_TMP}/trivy-cache"
  mkdir -p "${trivy_dir}/db"
  printf 'stub-db\n' >"${trivy_dir}/db/trivy.db"
  local tarball="${WORK_TMP}/sample-image.tar"
  printf 'tar-bytes\n' >"${tarball}"

  # Offline Trivy DB + tarball scan: --network none, --read-only, :ro cache, --input /in/image.tar, no docker pull
  : >"${MOCK_LOG}"
  run "${SCRIPT}" verify-contracts --only python-uv-3.15 \
    --trivy-cache-dir "${trivy_dir}" --offline-trivy-db --image-tarball "${tarball}"
  [ "${status}" -eq 0 ]
  ! grep -q '^pull ' "${MOCK_LOG}"
  grep -q -- '--skip-db-update --offline-scan' "${MOCK_LOG}"
  grep -q -- "${trivy_dir}:/tmp/trivy-cache:ro" "${MOCK_LOG}"
  grep -q -- "${tarball}:/in/image.tar:ro" "${MOCK_LOG}"
  grep -q -- '--input /in/image.tar' "${MOCK_LOG}"

  # Missing db/trivy.db fails closed under --offline-trivy-db
  local empty_trivy="${WORK_TMP}/empty-trivy"
  mkdir -p "${empty_trivy}"
  run "${SCRIPT}" verify-contracts --only python-uv-3.15 \
    --trivy-cache-dir "${empty_trivy}" --offline-trivy-db
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Offline Trivy DB missing"* ]]

  # Symlink rejections on --trivy-cache-dir & --image-tarball
  local sym_trivy="${WORK_TMP}/sym-trivy"
  ln -s "${trivy_dir}" "${sym_trivy}"
  run "${SCRIPT}" verify-contracts --only python-uv-3.15 --trivy-cache-dir "${sym_trivy}"
  [ "${status}" -eq 1 ]

  local sym_tar="${WORK_TMP}/sym.tar"
  ln -s "${tarball}" "${sym_tar}"
  run "${SCRIPT}" verify-contracts --only python-uv-3.15 --image-tarball "${sym_tar}"
  [ "${status}" -eq 1 ]

  # rotate --strict --report-md mounts /report-out:rw and forwards flags
  local target_repo="${WORK_TMP}/rot-repo"
  local report_md="${WORK_TMP}/reports/rot.md"
  mkdir -p "${target_repo}"
  : >"${MOCK_LOG}"
  run "${SCRIPT}" rotate --dry-run --strict --report-md "${report_md}" --repo "${target_repo}" --json
  [ "${status}" -eq 0 ]
  grep -q -- '--strict' "${MOCK_LOG}"
  grep -q -- '--report-md /report-out/rot.md' "${MOCK_LOG}"

  # audit-sources mounts docker-qa-dir :ro offline with --include-matrix/--group/--json and fails on missing/bad flags
  local dqa_dir="${WORK_TMP}/docker-qa"
  mkdir -p "${dqa_dir}"
  : >"${MOCK_LOG}"
  run "${SCRIPT}" audit-sources --docker-qa-dir "${dqa_dir}" --include-matrix --group qa-11x --manifest "${REPO_ROOT}/fleet-manifest.json" --json
  [ "${status}" -eq 0 ]
  grep -q -- '--network none' "${MOCK_LOG}"
  grep -q -- "${dqa_dir}:/docker-qa:ro" "${MOCK_LOG}"
  grep -q -- '--include-matrix' "${MOCK_LOG}"

  run "${SCRIPT}" audit-sources
  [ "${status}" -eq 1 ]
  run "${SCRIPT}" audit-sources --bad-flag
  [ "${status}" -eq 1 ]

  # Check subcommand extra flags (--help, --workers, --timeout, --output, --limit, --full) and symlink guard
  run "${SCRIPT}" check --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage:"* ]]

  local check_out="${WORK_TMP}/check-dir/report.json"
  : >"${MOCK_LOG}"
  run "${SCRIPT}" check --workers 4 --timeout 10 --output "${check_out}" --limit 5 --full --json
  [ "${status}" -eq 0 ]
  grep -q -- '--workers 4' "${MOCK_LOG}"
  grep -q -- '--timeout 10' "${MOCK_LOG}"
  grep -q -- '--output /check-out/report.json' "${MOCK_LOG}"
  grep -q -- '--limit 5' "${MOCK_LOG}"
  grep -q -- '--full' "${MOCK_LOG}"

  # Rotate --apply fails fast on read-only manifest and forwards --limit/--full
  local ro_dir="${WORK_TMP}/ro-mf"
  mkdir -p "${ro_dir}"
  cp "${REPO_ROOT}/fleet-manifest.json" "${ro_dir}/fleet-manifest.json"
  chmod 0444 "${ro_dir}/fleet-manifest.json"
  chmod 0555 "${ro_dir}"
  run "${SCRIPT}" rotate --apply --manifest "${ro_dir}/fleet-manifest.json" --repo "${target_repo}"
  chmod 0755 "${ro_dir}"
  chmod 0644 "${ro_dir}/fleet-manifest.json"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Manifest is read-only"* ]]

  : >"${MOCK_LOG}"
  run "${SCRIPT}" rotate --dry-run --repo "${target_repo}" --limit 5 --full --json
  [ "${status}" -eq 0 ]
  grep -q -- '--limit 5' "${MOCK_LOG}"
  grep -q -- '--full' "${MOCK_LOG}"
}
