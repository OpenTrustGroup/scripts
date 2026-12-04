# Copyright 2018 GoldenRiver Technology Co., Ltd. All rights reserved.
# Copyright 2017 The Fuchsia Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

if [[ -n "${ZSH_VERSION}" ]]; then
  devshell_lib_dir=${${(%):-%x}:a:h}
else
  devshell_lib_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

export FUCHSIA_DIR="$(dirname $(dirname $(dirname "${devshell_lib_dir}")))"
export FUCHSIA_OUT_DIR="${FUCHSIA_OUT_DIR:-${FUCHSIA_DIR}/out}"
export FUCHSIA_CONFIG="${FUCHSIA_CONFIG:-${FUCHSIA_DIR}/.config}"
export PREBUILTS_CONFIG="${FUCHSIA_DIR}/.prebuilts_config"
unset devshell_lib_dir

export ZIRCON_TOOLS_DIR="${FUCHSIA_OUT_DIR}/build-zircon/tools"

export BAZEL_DIR="${BAZEL_DIR:-${FUCHSIA_DIR}/bazel}"
export BAZEL_HOST_DIR="${BAZEL_HOST_DIR:-${BAZEL_DIR}/host}"
export BAZEL_REE_DIR="${BAZEL_REE_DIR:-${BAZEL_DIR}/ree}"
export BAZEL_HOST_OUT="${BAZEL_HOST_OUT:-${BAZEL_HOST_DIR}/bazel-bin}"
export BAZEL_REE_OUT="${BAZEL_REE_OUT:-${BAZEL_REE_DIR}/bazel-bin}"
export PATH="${FUCHSIA_DIR}/scripts/bazelisk:${PATH}"

HOST_ARCH="$(uname -m)"
HOST_OS="$(uname | tr '[:upper:]' '[:lower:]')"
HOST_TRIPLE="${HOST_ARCH}-${HOST_OS}"

export THIRD_PARTY_QEMU_BIN="${BAZEL_HOST_OUT}/qemu-${HOST_TRIPLE}/bin"

if [[ "${FUCHSIA_DEVSHELL_VERBOSITY}" -eq 1 ]]; then
  set -x
fi

# The aarch64 Linux GCC. NORA-dev's is the Arm GNU Toolchain, which
# .prebuilts_config names as ARM_GNU_AARCH64_TOOLCHAIN_HOME beside NORA's
# Linaro GCC: it takes Linaro's place under Linaro's names, which the
# build and the commands here read. Its tools are named by its triple,
# aarch64-none-linux-gnu.
function fx-aarch64-linux-gcc-select {
  if [[ -n "${ARM_GNU_AARCH64_TOOLCHAIN_HOME}" ]]; then
    LINARO_AARCH64_TOOLCHAIN_HOME="${ARM_GNU_AARCH64_TOOLCHAIN_HOME}"
    LINARO_AARCH64_TRIPLE=aarch64-none-linux-gnu
  else
    LINARO_AARCH64_TRIPLE=aarch64-linux-gnu
  fi
}

function fx-config-read-if-present {
  if [[ ! -f "${FUCHSIA_CONFIG}" ]]; then
    return 1
  fi

  source "${FUCHSIA_CONFIG}"

  if [[ -f "${PREBUILTS_CONFIG}" ]]; then
    source ${PREBUILTS_CONFIG}
    fx-aarch64-linux-gcc-select
    export LINARO_AARCH64_CROSS_COMPILE="${LINARO_AARCH64_TOOLCHAIN_HOME}/bin/${LINARO_AARCH64_TRIPLE}-"
    export ANDROID_NDK_HOME
  fi

  # Paths are relative to FUCHSIA_DIR unless they're absolute paths.
  if [[ "${FUCHSIA_BUILD_DIR:0:1}" != "/" ]]; then
    FUCHSIA_BUILD_DIR="${FUCHSIA_DIR}/${FUCHSIA_BUILD_DIR}"
  fi

  export FUCHSIA_BUILD_DIR FUCHSIA_ARCH

  export ZIRCON_BUILDROOT="${ZIRCON_BUILDROOT:-${FUCHSIA_OUT_DIR}/build-zircon}"
  export ZIRCON_BUILD_DIR="${ZIRCON_BUILD_DIR:-${ZIRCON_BUILDROOT}/build-${ZIRCON_PROJECT}}"
  export ZIRCON_BUILD_REL_DIR="${ZIRCON_BUILD_REL_DIR:-${ZIRCON_BUILDROOT}-release/build-${ZIRCON_PROJECT}}"

  export SECMGR_RELEASE_KEY
  return 0
}

function fx-prebuilts-config-read-if-present {
  if [[ ! -f "${PREBUILTS_CONFIG}" ]]; then
    return 1
  fi

  source ${PREBUILTS_CONFIG}
  fx-aarch64-linux-gcc-select

  # Paths are relative to FUCHSIA_DIR unless they're absolute paths.
  if [[ "${LINARO_AARCH64_TOOLCHAIN_HOME:0:1}" != "/" ]]; then
    LINARO_AARCH64_TOOLCHAIN_HOME="${FUCHSIA_DIR}/${LINARO_AARCH64_TOOLCHAIN_HOME}"
  fi
  if [[ "${FLASHTOOL_HOME:0:1}" != "/" ]]; then
    FLASHTOOL_HOME="${FUCHSIA_DIR}/${FLASHTOOL_HOME}"
  fi
  if [[ "${NODEJS_HOME:0:1}" != "/" ]]; then
    NODEJS_HOME="${FUCHSIA_DIR}/${NODEJS_HOME}"
  fi
  if [[ "${GOSDK_HOME:0:1}" != "/" ]]; then
    GOSDK_HOME="${FUCHSIA_DIR}/${GOSDK_HOME}"
  fi
  if [[ "${ANDROID_SDK_HOME:0:1}" != "/" ]]; then
    ANDROID_SDK_HOME="${FUCHSIA_DIR}/${ANDROID_SDK_HOME}"
  fi
  if [[ "${ANDROID_NDK_HOME:0:1}" != "/" ]]; then
    ANDROID_NDK_HOME="${FUCHSIA_DIR}/${ANDROID_NDK_HOME}"
  fi

  export LINARO_AARCH64_CROSS_COMPILE="${LINARO_AARCH64_TOOLCHAIN_HOME}/bin/${LINARO_AARCH64_TRIPLE}-"
  export GOSDK_HOME ANDROID_NDK_HOME

  return 0
}

function fx-config-read {
  if ! fx-config-read-if-present ; then
    echo >& 2 "error: Cannot read config from ${FUCHSIA_CONFIG}. Did you run \"fx set\"?"
    exit 1
  fi
  if ! fx-prebuilts-config-read-if-present ; then
    echo >& 2 "error: Cannot read config from ${PREBUILTS_CONFIG}. Run \"scripts/devshell/download-prebuilts\" manually."
    exit 1
  fi
}

function fx-config-write {
  local -r build_dir="$1"
  local -r keystore_path="$2"
  local -r bazel_config="$3"
  local -r atf_version="$4"
  local -r tee="$5"
  local -r with_syzkaller="$6"
  # Glean the architecture from the args.gn file written by `gn gen`.
  local arch=$(
    sed -n '/target_cpu/s/[^"]*"\([^"]*\).*$/\1/p' "${build_dir}/args.gn"
  ) || return $?
  if [[ -z "$arch" ]]; then
    # Hand-invoked gn might not have had target_cpu in args.gn.
    case "$(uname -m)" in
      x86_64)
        arch=x64
        ;;
      aarch64*|arm64*)
        arch=aarch64
        ;;
      *)
        echo >&2 "Cannot guess default target_cpu from ${build_dir}/args.gn"
        return 1
        ;;
    esac
  fi
  echo > "${FUCHSIA_CONFIG}" "\
# Generated by \`fx set\` or \`fx use\`.
FUCHSIA_BUILD_DIR='${build_dir}'
FUCHSIA_ARCH='${arch}'
FUCHSIA_VARIANT='${variant}'
ZIRCON_PROJECT='${zircon_project}'
SECMGR_RELEASE_KEY='${keystore_path}'
BAZEL_CONFIG='${bazel_config}'
ATF_VERSION='${atf_version}'
TEE_SPD='${tee}'
WITH_SYZKALLER='${with_syzkaller}'"
}

# if $1 is "-d" or "--device" return
#   - the netaddr if $2 looks like foo-bar-baz-flarg
#     OR
#   - $2 if it doesn't
# else return ""
function get-device-addr {
  device=""
  if [[ "$1" == "-d" || "$1" == "--device" ]]; then
    shift
    if [[ "$1" == *"-"* ]]; then
      device="$(fx-command-run netaddr $1 --fuchsia)"
    else
      device="$1"
    fi
    shift
  fi
  echo $device
}

function fx-command-run {
  local -r command_name="$1"
  local -r command_path="${FUCHSIA_DIR}/scripts/devshell/${command_name}"

  if [[ ! -f "${command_path}" ]]; then
    echo >& 2 "error: Unknown command ${command_name}"
    exit 1
  fi

  shift
  "${command_path}" "$@"
}

function fx-print-command-help {
  local -r command_path="$1"
  if grep '^## ' "$command_path" > /dev/null; then
    sed -n -e 's/^## //p' -e 's/^##$//p' < "$command_path"
  else
    local -r command_name=$(basename "$command_path")
    echo "No help found. Try \`fx $command_name -h\`"
  fi
}

function fx-command-help {
  fx-print-command-help "$0"
}

# This function massages arguments to an fx subcommand so that a single
# argument `--switch=value` becomes two arguments `--switch` `value`.
# This lets each subcommand's main function use simpler argument parsing
# while still supporting the preferred `--switch=value` syntax.  It also
# handles the `--help` argument by redirecting to what `fx help command`
# would do.  Because of the complexities of shell quoting and function
# semantics, the only way for this function to yield its results
# reasonably is via a global variable.  FX_ARGV is an array of the
# results.  The standard boilerplate for using this looks like:
#   function main {
#     fx-standard-switches "$@"
#     set -- "${FX_ARGV[@]}"
#     ...
#     }
function fx-standard-switches {
  # In bash 4, this can be `declare -a -g FX_ARGV=()` to be explicit
  # about setting a global array.  But bash 3 (shipped on macOS) does
  # not support the `-g` flag to `declare`.
  FX_ARGV=()
  while [[ $# -gt 0 ]]; do
    if [[ "$1" = "--help" ]]; then
      fx-print-command-help "$0"
      # Exit rather than return, so we bail out of the whole command early.
      exit 0
    elif [[ "$1" == --*=* ]]; then
      # Turn --switch=value into --switch value.
      FX_ARGV+=("${1%%=*}" "${1#*=}")
    else
      FX_ARGV+=("$1")
    fi
    shift
  done
}

function fx-show-elapsed-time {
  local duration=${SECONDS}
  local seconds=$(($duration % 60))
  local minutes=$(($duration / 60))
  printf "#### Elapsed time (%02d:%02d (mm:ss)) ####\n" $minutes $seconds
}
