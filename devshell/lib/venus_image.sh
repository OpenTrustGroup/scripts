# SPDX-License-Identifier: BSD-3-Clause

# Copyright 2026 Open Trust Group. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Prints the directory whose HEE image run-venus boots for project $1.
#
# That is the project's own out/PROJECT/ARCH, or the configured build directory
# if `fx set-venus PROJECT OUTDIR` chose one and it holds an HEE image. Without
# an OUTDIR the configured directory is out/ARCH, which says nothing about the
# project: it is one symlink for the whole checkout, and every set-venus points
# it at the project it sets. With two configurations (`fx --config`), the one
# set first would boot the other's image through it.
function venus-hee-image-dir {
  local -r project="$1"
  local -r shared="${FUCHSIA_DIR}/out/${FUCHSIA_ARCH}"
  if [[ "${ZIRCON_PROJECT}" != "venus-tee" &&
        ! "${FUCHSIA_BUILD_DIR}" -ef "${shared}" &&
        -f "${FUCHSIA_BUILD_DIR}/bootdata-combo-qemu-virt.bin" ]]; then
    echo "${FUCHSIA_BUILD_DIR}"
  else
    echo "${FUCHSIA_DIR}/out/${project}/${FUCHSIA_ARCH}"
  fi
}
