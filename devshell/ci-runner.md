<!-- SPDX-License-Identifier: BSD-3-Clause -->

# nebula CI Runner

`fx ci-run` is the nebula CI entry point for local and Jenkins runs. It uses a
manifest and stable artifacts first, so a suite is reproducible from the
checkout without a Jenkins job definition.

```sh
fx ci-run --list
fx ci-run --dry-run --suite host_smoke
fx ci-run --suite host_smoke --out-dir out/ci
fx ci-run --suite venus_all --out-dir out/ci --junit
fx ci-run --suite venus_all --shard host --out-dir out/ci
fx ci-run --test target.serial.true --out-dir out/ci
```

The default manifest is `scripts/devshell/ci-manifest.json`. Each test entry
defines `id`, `command`, `backend`, `parser`, `timeout_seconds`, and `required`,
and may set `disabled` to skip the test, or `skip_backends` to skip it on some
backends only. Suites list exact test ids or
shell-style wildcard patterns. Suites may also define named `shards` that filter
their members by backend, environment, shard tag, or member pattern. The initial
suite inventory is:

* `host_smoke`: host-only runner self-tests, including `ci.selftest.discovery`
  which validates target-test discovery and `--check-discovered-tests`
  preflight, and the self-tests of the `host.abi` gates described below.
* `venus_all`: aggregate suite with `host`, `serial`, `userboot`, `hee` and
  `board` shards. The `host` shard includes the `host.abi.zx_ir` and
  `host.abi.zx_layout` gates and their self-tests; `board` is the `serial` and
  `userboot` tests, which the board stage runs on the MT8668.
* `asan_probe`: AddressSanitizer positive controls, deliberately outside
  `venus_all`. The runner has no expect-failure mode, so the stack and heap
  probes report `failed` when they succeed in catching their error; the suite
  is read from the serial log rather than from the verdict column. See
  `docs/otg/asan.md`.

## Backends

The `local` backend runs host commands from the checkout root.

The `venus_serial` backend drives a headless venus through the HEE serial
console. venus wires its three worlds to TCP serial ports rather than to this
process' stdio, and QEMU is the *client* on each port, so the backend binds all
three ports itself before launching `fx run-venus -H -z -9`, then accepts QEMU's
connections:

| world | port  | QEMU serial | role                                    |
|-------|-------|-------------|-----------------------------------------|
| hee   | 54320 | serial0     | the Zircon console; carries the shell   |
| tee   | 54321 | serial1     | drained to a log                        |
| ree   | 54322 | serial2     | drained to a log                        |

Only HEE is driven. TEE and REE are drained to their own log files because
nothing reads them and a full socket buffer would eventually stall QEMU's
emulation thread. Completion is detected by injecting a per-command marker,
which is re-sent if the console goes idle without it appearing.

The HEE shell runs each command in its foreground and the console takes no
interrupt, so a test that overruns its `timeout_seconds` keeps the console for
good. The backend then kills the guest, and the next test boots a fresh one,
which takes seconds; without that, every later test failed for want of a
prompt, which read as a wedged target. All boots write to the same log files.
After `"max_restarts"` replacements (default 3) the guest is kept, so a guest
that hangs on every command costs each later test a prompt timeout rather than
a boot and its whole timeout. `"restart_on_timeout": false` in a backend config
turns restarts off. The
`board_serial` backend never restarts, since CI, not the backend, boots the
board.

The backend's `run_args` are `["-H", "-z", "-9"]`, and both `-z` and `-9` are
required to reach a shell at all:

* without `-z` (`active_hyp=on`) the TEE panics during boot with
  `DEBUG ASSERT FAILED at trusty/lk/trusty/lib/hyp/vmexit.cpp:308:
  arm64_get_bootmode() == BOOTMODE_QEMU_AHYP` -- this build of the TEE only
  runs in A-HYP mode;
* without `-9` (`-cpu cortex-a710`) HEE stops at `ChooseDefaultGuest` a few
  seconds into boot and the console never becomes interactive.

With both, the HEE shell prompt arrives at about 6 s.

A `venus_serial` or `venus_userboot` backend boots the build the checkout's
`.config` names, venus-ci in CI, unless it sets `"fx_config"`: a path, under
the checkout, of an fx configuration of its own, which fx then reads instead
(as `fx --config`). `venus-hee-serial` and `venus-hee-userboot` boot
venus-hee, the build that ships without the user pager, that way, from
`out/venus-hee.config`, for `zircon.kernel.all.hee`, `target.zircon.core.hee`
and `zircon.core.userboot.hee`; the CI build writes and builds it with

```
fx --config out/venus-hee.config set-venus venus-hee out/venus-hee-gn
fx --config out/venus-hee.config full-build
```

before its venus-tee pass. The build directory must be its own: every
project's configuration otherwise names the same `out/arm64`, and run-venus
boots the HEE image it finds there, which would be venus-ci's. `set-venus`
still points `out/arm64` at `out/venus-hee/arm64` whatever the directory, so
finish with `fx set-venus venus-ci` (CI's venus-tee pass does), or the next
venus-ci build and boot use the wrong project's directory. The venus-hee build
shares the TF-A, REE and TEE outputs with venus-ci's, which it builds alike
(the same TEE and bazel configuration), so the later venus-tee pass leaves
them as venus-ci expects. When the file is missing, the backend fails with how
to build it.

`--backend-map` changes only where a test runs: the selected tests whose
backend it maps run on the board, and every other selected test runs as it
would without the map, on the CI host. So the board stage also passes
`--shard board`, which selects the `venus-serial` and `venus-userboot` tests,
the ones its maps send to the board (`venus-userboot` only where the board's
gate has its core step; otherwise `zircon.core.userboot` runs in QEMU there);
without it, the host and venus-hee tests (`venus-hee-serial`,
`venus-hee-userboot`) would run again on the CI host exactly as in the QEMU
stage. Never map `venus-hee-serial` or
`venus-hee-userboot` to the board, which runs venus-ci.

`zircon.core.userboot.hee` runs only where the zircon puts core-tests in
venus-hee's /boot, which NORA's does and GRT's does not: on GRT's venus-hee a
userboot that finds no command never powers the machine off, so a line built
on GRT's zircon leaves the test out.

These port numbers are also hard-coded in `run-venus`, so the manifest's `ports`
block must match it. An interactive `fx run-venus` leaves a `soc_term` server
listening on each of them; stop those before running CI or the backend fails to
bind. The legacy `expect` suite is unaffected: it picks its own ports derived
from the expect process' pid.

`run-venus -H` (headless) skips the serial terminals and the `nc -z` port probe,
and does not freeze the CPU at startup. The probe matters: with the backend's
listeners already bound it would succeed without spawning `soc_term`, but each
probe consumes one `accept()` that the backend cannot tell apart from QEMU's own
connection.

The `board_serial` backend runs the same commands on a lab board's nebula shell
instead of QEMU's. It does not boot anything: CI flashes the board with gz-ci
and boots it first, holding the board lock (it-service `infra/board`), and the
backend only attaches. Its `command` connects stdin and stdout to the console
-- for the MT8668 board, `mt8668-serial` uses `ssh -T board-host board console
--write`, which reads the lock token from the first line of stdin; the backend
writes it there from the environment variable `token_env` names
(`BOARD_LOCK_TOKEN`). Closing detaches and leaves the board running.

The board's console needs what QEMU's does not: linenoise asks for the cursor
position before every prompt and draws an 80-column line unless answered, so
every query is answered with column 250 and a command is typed only at a
prompt that got the width; the UART's 16-byte input buffer means typing a byte
at a time (`type_gap_seconds`), after a Ctrl-U; a command line wider than 248
columns fails rather than being typed; and the board holds output back while
its CPUs idle, so while a command runs a quiet console is poked with a carriage
return after `poke_after_seconds`.

`--backend-map FROM=TO` runs the selected tests that use backend FROM on
backend TO, so a suite runs unchanged on the board:

```
fx ci-run --suite venus_all --backend-map venus-serial=mt8668-serial \
  --out-dir out/ci-mt8668 --junit
```

### On a board's serial port

A machine that has the MT8668 board's UART on a serial port of its own, and
nothing else, runs the board's tests with `--serial`:

```
fx ci-run --suite venus_all --shard serial --serial /dev/ttyUSB0 \
  --out-dir out/ci-mt8668 --junit
```

It needs Linux, Python 3 and this repository checked out as `scripts/`; no
build, QEMU or network. Without the rest of the tree, run the runner itself
from the directory that holds `scripts/`:

```
python3 scripts/devshell/lib/ci_run.py --fuchsia-dir . \
  --suite venus_all --shard serial --serial /dev/ttyUSB0 --out-dir out/ci-mt8668
```

- First flash the board with gz-ci (`build/nebula/make-gz-ci.sh` makes it, and
  `nbl_data.img`, the guests' images, from a `nora/build.sh --ci-mt8668`
  build) and boot it to the shell's `$ ` prompt. ci-run flashes nothing.
  Build it from the same release as this repository: a test that an older
  image lacks fails, and one that an older kernel cannot run may hang.
  gz-ci goes in the partition `yocto_system_b` and `nbl_data.img` in
  `nbl_data`, and a production board does not boot gz-ci from there: that
  takes the CI builds of the board's LK (`preloader_a`) and ATF (`tee_a`),
  and a scatter file that lets `yocto_system_b` be written. Those are built
  from the board's BSP and are not in this repository; ask whoever gave you
  the BSP patches for the test image.
- The port runs at 921600 8N1. The user needs access to it (the group
  `dialout` on Debian and Ubuntu), and no terminal program may have it open:
  it would take part of the board's output.
- `--shard serial` selects every test the board runs from its shell. The rest
  of venus_all is for the build machine: the host tests, and those that boot
  QEMU. `--serial` refuses a test that needs QEMU.
- `--test ID` in place of `--suite` and `--shard` runs one test.
  `target.serial.true` takes a second and shows that the port works.
- Tests that find nothing to run in the image are skipped, with the reason in
  the report.
- The result is the exit status, 0 when no required test failed, and
  `report.json`, `junit.xml` and `logs/` in the output directory.
- A test that times out leaves the board's shell busy, and the tests after it
  fail too: reset the board before the next run.

The backend is `mt8668-tty`, the same `board_serial` backend as CI's with
`serial_console.py` as its command; `--backend-map` is not needed.

A `venus_userboot` test needs its own boot, with `userboot=<command>
userboot.shutdown` on the HEE's command line; the board has no `run-venus -K`.
CI packs a second gz-ci with those arguments added to the board's command line
(it-service `build-mt8668.sh`, `gz-ci-core.img`), boots it on the board under
the same lock (`board-gate core`) and keeps that boot's console in a file. The
`board_userboot_log` backend (`mt8668-userboot`) judges the test from the file
named by the environment variable `log_env` (`CI_MT8668_USERBOOT_LOG`). On this
board `userboot.shutdown` powers the board off and it powers straight back on
and runs the test again, so only the first run after the last
`[boardflash-boot]` mark is judged: from the first time userboot starts the
test's command (the image's command line is fixed when it is built) to the next
of the `boot_banners` -- LK's `welcome to lk/MP` and ATF's `BL31: Built`, which
the firmware of each boot writes straight to the UART -- or the next start,
whichever comes first, and the test's parser decides. userboot's lines go
through the kernel's debuglog, which loses lines: anything before that first
start that only an earlier run prints (a banner seen twice, the success string,
userboot's exit line) means the first run's start was lost, and the test fails.
A first run that neither succeeded, exited nor was followed by another boot had
not finished when the recording stopped, and times out; the MT8668 powers off
before the debuglog prints userboot's exit line, so there only a success or the
next boot's banners end a run. CI adds the map and the
console:

```
CI_MT8668_USERBOOT_LOG=<board-gate core's stdout> fx ci-run --suite venus_all \
  --backend-map venus-serial=mt8668-serial \
  --backend-map venus-userboot=mt8668-userboot --out-dir out/ci-mt8668 --junit
```

Without the map a `venus_userboot` test boots QEMU in the middle of a board
run.

The `qemu_ssh`, `qemu_serial`, and `qemu_userboot` backends are carried over from
the upstream runner unchanged. nebula's manifest does not use them, and their
default image-manifest paths are still garnet-x64 shaped.

The kernel is meant to be switchable off its user pager at build time, and to
behave without it as it did before the pager port. Here that kernel is the
venus-hee Zircon project, which ships, while the CI image builds venus-ci, which
has the pager. The CI build builds venus-hee as well, and venus_all boots it:
`zircon.kernel.all.hee` and `target.zircon.core.hee` run the kernel unit tests
and the core tests on it, and, where the zircon puts core-tests in venus-hee's
/boot (NORA's), `zircon.core.userboot.hee` runs core-tests under userboot with
the root resource; they take the pager-off paths a pager build never does.
The Build stage's venus-hee pass builds its debug and release kernels, so both
compile, and with them page.h's assertions of `vm_page`'s pre-pager
layout. Nothing checks that venus-hee stays without the pager: with it, those
tests would take the pager's paths and pass. That is by decision, as venus-hee
is not meant to take the pager soon.

Two host gates check that the Rust code this build links agrees with this 2018
kernel. Modern Rust, both the prebuilt std and vendored crates, spells some
syscalls, structs and constants differently from this kernel under the same
names. A call with too few arguments makes the kernel store through a stale
register: memory corruption that ASan cannot see and no compiler reports. Both
gates check `$FUCHSIA_BUILD_DIR`, else the build `.config` names, so run them
after the build. Neither has an allowlist: every finding fails.

`host.abi.zx_ir` runs `lib/zx_abi_ir_check.py`. It takes the kernel's
signatures from this tree's `syscalls.abigen` (abigen writes the C prototypes
and `clang-modern` lowers them to LLVM IR per target) and compares them, type by
type, with the `declare` of every `zx_*` symbol a Rust object actually imports.
That is read from the bitcode in the prebuilt sysroot and modern rlibs
(`.llvmbc`), in 2018-toolchain rlibs (`.bc.z`), in the codegen units the build
keeps in `<output>.abi` for every Rust binary and 2018 unit-test harness, and in
the `<output>.bc` of every `std_runtime` object. A call to a symbol every Rust link wraps is compared with its `__wrap_`
definition in `std_runtime.rs`, and the wrapper's `__real_` call with the
kernel. It fails on any difference, on a binary or object with no bitcode, and
on a prebuilt object without bitcode (compiler-rt's C) once a linked binary
imports one of its symbols. To fix a failure, compare the call with
`syscalls.abigen`: shim it with `-Wl,--wrap` and a `__wrap_` function, as
`zx_futex_wait` and `zx_cprng_draw` are, or fix the declaration. A caller that
already uses this kernel's signature binds to the vDSO's `_zx_*` alias when the
bare name is wrapped. A coverage build also wraps the profile runtime's
`_zx_vmo_create` and `_zx_vmar_map`; `std_runtime`'s `__real__zx_*` calls in
those shims are compared with the kernel's `_zx_*` too. Such a build still
fails the gate, because the profile runtime (`libprofiler_builtins`) is C
without bitcode, so its own calls cannot be checked.

`host.abi.zx_layout` runs `lib/zx_abi_layout_check.py`. It evaluates every
`ZX_*`/`FDIO_*` constant and struct layout in this tree's headers with
`clang-modern`, and compares them with what Rust uses: the zircon shim crates
(probed in statics against their rlibs), the prebuilt std's private Fuchsia
definitions, and `std_runtime`, which translates `ZX_INFO_PROCESS` and
implements the fdio spawn API for std and is checked on both sides. A different
value, a moved field or a different size fails. A modern-only shim item fails
too, whether or not anything uses it, unless a verified annotation at its
definition accounts for it: `// zx-abi: kernel name ZX_...` when the kernel has
the same value under another name that the shim does not also define, or
`// zx-abi: translated by crate::Type::fn` when that shim function, which must
exist, use the item and never pass it as a syscall argument, turns it into
something the kernel understands. A name both shim crates define fails if the
two definitions differ. Rust's `INT64_MAX`
`ZX_TIME_INFINITE` is accepted because the kernel's waiting syscalls map it, a
mapping the gate reads from `zircon/kernel/syscalls/priv.h`. `--verbose` also
lists anything it could not evaluate.
See `docs/otgos/hunting-corruption.md` for why these gates exist.

The supported parsers are:

* `exitcode`: exit status 0 is success.
* `zircon_kernel_ut`: parses `k ut` output into per-case results, and fails
  unless `k ut`'s `SUMMARY: Ran N test cases: 0 failed` line is there; the
  serial backends read on after the completion marker for it, as the kernel's
  log can bring the last results and the SUMMARY after the shell's marker.
* `success_string`: requires a configured `success_string` in combined output.

Two optional fields adjust what an exit status means, for the `exitcode`
parser only:

* `expect_exit_code`: the status that counts as success, instead of 0. For a
  positive control -- a test that succeeds by being killed by the thing it is
  testing -- the usual contract is inverted, and this says so.
* `skip_exit_code`: the status by which a test declines to run, reported as a
  skip rather than a failure. It is read before the parser, because a test that
  did not run produces no output to parse. A skip does not count toward
  `required_failed`, so a test that is conditional on a build option can still
  be a gated member of a suite.

Both default to unset, which leaves the contract as it was: 0 is success and
anything else is a failure.

## No retries

Retries are forbidden. Each test runs exactly once, and the runner rejects any
manifest that sets `retry_count` or `retry_on_timeout`. A flaky test must be
fixed, not masked by re-running it. A test that cannot be made reliable in this
environment may set `disabled: true` with a `disabled_reason`; it is then
skipped -- not run and not counted as a failure -- rather than gating CI, and
the reason is recorded in the report.

A test that is worth running on one backend but not on another sets
`skip_backends`, an object from a backend's name to the reason. The test is
skipped, with the reason in the report, when it would run on a backend named
there. `--backend-map` applies first: a test that names `venus-serial` there is
skipped in QEMU and still runs on the lab board, where the board stage maps
`venus-serial` to `mt8668-serial`. To run it in QEMU by hand, remove the entry.

## Shards

To run one shard from one suite, use:

```sh
fx ci-run --suite venus_all --shard host --out-dir out/ci
```

`--shard` requires exactly one `--suite` and cannot be combined with `--test`.
Shard ordering is deterministic because suite members and wildcard matches are
resolved in sorted order before shard filtering.

To add a new test, choose a stable dotted id tied to the subsystem, add a test
object under `tests`, and add that id to one or more suites. Use an exact id
when the suite is meant to remain small and use a wildcard only for deliberate
bulk selection. Mark a test `required: false` only when failure should not fail
the CI command, and include enough description for local reproduction.

## Artifacts

Each run writes `report.json` plus per-test logs below `logs/` in the selected
output directory. Report schema version 1 records run id, manifest path, timing,
selected suites/tests, total/pass/fail/skip/timeout/unsupported counts,
required-failed count, selected shard, and per-test command, status, duration,
timeout, exit code, failure reason, suite membership, shard tags, environment,
and log paths. A `venus_serial` test also records the HEE serial log, the TEE
and REE world logs, and the `run-venus` stdout log, for passing and failing runs
alike.

The command exits with status 0 only when every required test passes.

For Jenkins, run:

```sh
fx ci-run --suite <name> --out-dir out/ci --junit
```

Archive these paths from the workspace:

* `out/ci/report.json`
* `out/ci/junit.xml`
* `out/ci/logs/**`

`--junit` writes `out/ci/junit.xml`. Use `--junit-output <path>` to choose a
different XML path relative to `out/ci`, or pass an absolute path. JUnit
`failure` elements represent failed tests, `error` elements represent timeouts,
and `skipped` elements represent skipped or unsupported tests. Each testcase
contains properties for suite, test id, backend, parser, command, timeout,
duration, status, exit code, required status, and failure reason. The
`system-out` section repeats the same metadata and the relevant log paths so a
developer can reproduce a Jenkins failure with:

```sh
fx ci-run --test <test-id> --out-dir out/ci/repro --junit
```

## Relationship to the legacy expect suite

`fx run-venus -c all` and the scripts under `scripts/devshell/expects/` are
unchanged and remain the reference boot/regression suite. `fx ci-run` does not
replace them, does not call them, and does not share their ports. Both must
keep passing.

That suite needs the same flags: `fx run-venus -c all -z -9`. `HEE-BOOT.exp`
then passes in about 6 s. `REE-BOOT.exp` waits for Linux on serial2, which in
A-HYP mode is not where the SOS guest's console goes, so it times out; that is
independent of `fx ci-run`.

## Optional target-test discovery

Discovery reads built image manifests and reports tests present in the image but
missing from the manifest. It is a review aid and a preflight check, not a
replacement for the hand-written suites:

```sh
fx ci-run --list --discover-tests
fx ci-run --suite venus_all --check-discovered-tests
```

The manifest paths it reads are still the upstream garnet-x64 ones, so on nebula
discovery finds nothing until they are pointed at nebula's image manifests. No
suite depends on it.
