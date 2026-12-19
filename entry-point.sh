#!/bin/sh

# Any failure fails the generation: host-manager records the codegen inputs
# when this Job succeeds, so a generation reported as a success that won't
# build is never retried. See kdex-tech/fngogen#24.
set -eu
# pipefail is not POSIX; busybox ash and bash both have it.
# shellcheck disable=SC3040
set -o pipefail

# Floor for github.com/kdex-tech/entitlements/go. The generated code imports it
# (NewEntitlementsChecker, ParseRequirements, BindRequirements, ...) and the
# FAT-only security model relies on v0.7.0's parsing, so a module resolving
# anything older is raised to this version. Never lowered: a newer pin wins.
# The above-floor branch can't be exercised against a real module until a
# release newer than v0.7.0 exists; entitlements_needs_raise is unit tested.
ENTITLEMENTS_MIN_VERSION=v0.7.0
ENTITLEMENTS_MODULE=github.com/kdex-tech/entitlements/go

# entitlements_needs_raise <current> <floor>: exit 0 when current must be raised.
# Compares the core version only: `sort -V` (GNU and busybox) ranks v0.7.0-rc.1
# and pseudo-versions ABOVE v0.7.0, whereas semver ranks them below, so a
# pre-release of the floor itself must also be raised.
entitlements_needs_raise() {
  _cur="$1"
  _floor="$2"
  _core="${_cur%%-*}"
  [ "${_core}" = "${_floor}" ] && [ "${_cur}" != "${_core}" ] && return 0
  [ "${_core}" != "${_floor}" ] &&
    [ "$(printf '%s\n%s\n' "${_floor}" "${_core}" | sort -V | head -n1)" != "${_floor}" ] && return 0
  return 1
}

# Tests source this file to reach the functions above without the pipeline.
[ -n "${ENTRY_POINT_FUNCTIONS_ONLY:-}" ] && return 0

cd "${WORKDIR}"
# .env is the caller's: it may read variables that are unset here.
set +u
source .env
set -u

cd "${TARGET_DIR}"

# API_IMPORT_PATH (kdex-tech/fngogen#11) places the head inside an existing
# module: it names that module's import path for TARGET_DIR/api, so no nested
# `module function` is created.
API_IMPORT_PATH="${API_IMPORT_PATH:-}"
[ -z "${API_IMPORT_PATH}" ] && [ ! -f "go.mod" ] && go mod init function

echo "${FUNCTION_API_SPEC}" > openapi-spec.json

# Route text/event-stream responses to ogen's RawHandler (kdex-tech/fngogen#9),
# and rewrite every security alternative to bearer-only, so the function
# accepts only the host-minted FAT (kdex-tech/fngogen#18).
fngogen --prepare --spec openapi-spec.json

# The ogen that generates api/ must be the ogen runtime the function builds
# against, never @latest: the version the module already requires (or replaces
# it with), else the one fngogen pins. generate.go records it for a developer's
# `go generate`. Here the image's ogen-<version> binary runs it offline when
# the version is the pinned one; `go run ogen@<version>`, the fallback for any
# other version, looks the module up over the network even when it is cached.
# See kdex-tech/fngogen#16.
OGEN_MODULE=github.com/ogen-go/ogen
ogen_version="$(go list -m -f '{{if .Replace}}{{.Replace.Version}}{{else}}{{.Version}}{{end}}' "${OGEN_MODULE}" 2>/dev/null || true)"
ogen_required="${ogen_version}"
[ -n "${ogen_version}" ] || ogen_version="$(fngogen --ogen-version)"

cat <<EOF > generate.go
package project

//go:generate go run ${OGEN_MODULE}/cmd/ogen@${ogen_version} --target api --clean openapi-spec.json
EOF

if command -v "ogen-${ogen_version}" >/dev/null 2>&1; then
  echo "entry-point: generating with ogen-${ogen_version}"
  "ogen-${ogen_version}" --target api --clean openapi-spec.json
else
  echo "entry-point: generating with go run ${OGEN_MODULE}/cmd/ogen@${ogen_version}"
  go run "${OGEN_MODULE}/cmd/ogen@${ogen_version}" --target api --clean openapi-spec.json
fi

fngogen --spec openapi-spec.json ${API_IMPORT_PATH:+-api-import "$API_IMPORT_PATH"}

# The function's ogen runtime is the generator's version: left to itself, `go
# mod tidy` would resolve the newest ogen for a module that requires none, and
# ogen promises no compatibility between its generated code and another
# version's runtime. A module that already requires ogen was generated with
# its own version above. From the module cache, this needs no network. See
# kdex-tech/fngogen#20.
[ -n "${ogen_required}" ] || go get "${OGEN_MODULE}@${ogen_version}"

go mod tidy

# Raise entitlements/go to the floor when the module resolves a lower version.
# A module with any replace directive is never raised, with a warning naming
# the replacement: the author who wrote the replace owns that pin, and `go get`
# would either move the require line past a versioned left-hand side, so the
# replace stops applying and a fork is silently dropped, or leave the replace
# in force at its low version. A replace by a version of the module itself
# that is below the floor fails the generation, which needs the floor; any
# other replacement (a fork, a local directory) has no comparable version, so
# the final `go build` decides. An empty version is left alone too. A module
# that isn't required at all (no security in the spec) is skipped; any other
# failure of `go list` fails the generation. Only stdout is the listing: a
# stray stderr line mixed into it would fail the comparison and trigger a `go
# get`, which above the floor is a downgrade. stderr is kept apart to classify
# the failure, and passed through otherwise. The listing is
# "<version>|<replacement path>[@<replacement version>]".
list_err="$(mktemp)"
if listing="$(go list -m -f '{{.Version}}|{{with .Replace}}{{.Path}}{{if .Version}}@{{.Version}}{{end}}{{end}}' "${ENTITLEMENTS_MODULE}" 2>"${list_err}")"; then
  cat "${list_err}" >&2
  version="${listing%%|*}"
  replacement="${listing#*|}"
  if [ -n "${replacement}" ]; then
    case "${replacement}" in
      "${ENTITLEMENTS_MODULE}@"*)
        if entitlements_needs_raise "${replacement##*@}" "${ENTITLEMENTS_MIN_VERSION}"; then
          echo "entry-point: ${ENTITLEMENTS_MODULE} is replaced by ${replacement}, below the ${ENTITLEMENTS_MIN_VERSION} floor the generated code needs; raise the replace in go.mod" >&2
          rm -f "${list_err}"
          exit 1
        fi
        ;;
    esac
    echo "entry-point: warning: ${ENTITLEMENTS_MODULE} is replaced by ${replacement}; not raising ${ENTITLEMENTS_MODULE} to ${ENTITLEMENTS_MIN_VERSION}" >&2
  elif [ -z "${version}" ]; then
    echo "entry-point: warning: ${ENTITLEMENTS_MODULE} resolves to no version; not raising ${ENTITLEMENTS_MODULE} to ${ENTITLEMENTS_MIN_VERSION}" >&2
  elif entitlements_needs_raise "${version}" "${ENTITLEMENTS_MIN_VERSION}"; then
    go get "${ENTITLEMENTS_MODULE}@${ENTITLEMENTS_MIN_VERSION}"
    go mod tidy
  fi
else
  list_stderr="$(cat "${list_err}")"
  case "${list_stderr}" in
    *"not a known dependency"*) ;;
    *)
      echo "entry-point: go list ${ENTITLEMENTS_MODULE} failed: ${list_stderr}" >&2
      rm -f "${list_err}"
      exit 1
      ;;
  esac
fi
rm -f "${list_err}"

# go vet's findings fail the generation. Its "generated by" lines are noise,
# filtered from the log only.
if ! vet_out="$(go vet ./... 2>&1)"; then
  printf '%s\n' "${vet_out}" | grep -v "generated by" >&2 || true
  echo "entry-point: go vet failed" >&2
  exit 1
fi
printf '%s\n' "${vet_out}" | grep -v "generated by" || true
go fmt ./...

# The last word: the generated function must build.
if ! go build ./...; then
  echo "entry-point: the generated function does not build" >&2
  exit 1
fi

cat <<EOF > project.toml
[_]
schema-version = "0.2"

[[io.buildpacks.build.env]]
name = "BP_GO_TARGETS"
value = "./cmd/"
EOF

tree .