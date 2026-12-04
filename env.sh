#!/bin/bash

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
nebula_root="$(cd "$(dirname "${script_dir}")" && pwd)"

# the aarch64 Linux GCC .prebuilts_config names (NORA-dev's: Arm's, as
# devshell/lib/vars.sh selects)
aarch64_gcc_home="$(source "${nebula_root}/.prebuilts_config" 2>/dev/null
  echo "${ARM_GNU_AARCH64_TOOLCHAIN_HOME:-${LINARO_AARCH64_TOOLCHAIN_HOME:-prebuilts/gcc-linaro-7.5.0-2019.12}}")"
[[ "${aarch64_gcc_home:0:1}" == "/" ]] || aarch64_gcc_home="${nebula_root}/${aarch64_gcc_home}"
export PATH=${aarch64_gcc_home}/bin:$PATH
unset aarch64_gcc_home
export PATH=${nebula_root}/.jiri_root/bin:$PATH

cp -a ${script_dir}/jiri/jiri ${nebula_root}/.jiri_root/bin/

if [[ -e "/usr/share/bash-completion/completions/git" ]]; then
  source /usr/share/bash-completion/completions/git
fi

