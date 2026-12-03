# Contributing to Antinomie

Thank you for helping. Original host/tooling contributions for 0.7.0 and later
use GPL-3.0-only. Shared kernel headers remain MIT; kernel-derived and imported
files keep their existing licenses. You must own or have permission to license
what you contribute under the destination file's license. See
[LICENSING.md](LICENSING.md); earlier releases retain their original terms.

## Ways to contribute

- **Report a bug** with the bug report form on GitHub Issues. Include the app
  version, the base name and revision, your host distribution, KVM or TCG, the
  steps, and the output of `antinomie --check-dependencies`.
- **Never attach live malware, real credentials or private recordings** to a
  public issue. Describe the sample by its hash, or share a harmless reproducer.
- **Report a security problem privately**, as described in
  [SECURITY.md](SECURITY.md), not in a public issue.
- **Improve the documentation**: the [README](README.md), the
  [user guide](docs/usage.md) and the [security model](docs/security.md).
- **Change the host application, tooling or guest kernel** with a pull request.

## Build and check the host application

The host application is Rust under `src/antinomie/monitor/`. The
[host build guide](src/antinomie/monitor/README.md#build-and-run) lists the
packages; `./run.sh` builds and starts it. Before opening a pull request, run
the checks CI runs (see `.github/workflows/ci.yml`):

```bash
scripts/check-privacy.sh
python3 -I scripts/check-module-size.py
python3 -I scripts/check-command-new.py
cd src/antinomie/monitor
cargo fmt --all -- --check
cargo clippy --release --locked --all-targets -- -D warnings
cargo test --release --locked --no-fail-fast
```

Build-script changes also need the matching `tests/monitor/test-*.py` and
`scripts/test-*.py` tests, and shell changes `shellcheck --severity=error`.
Guest and transport changes need a VM: see `scripts/vm-regress.py --help` and
the [conformance suite](tests/monitor/conformance/README.md).

## Pull requests

- Target the current `release-X.Y.Z` branch for new work; `main` carries the
  latest published release (see [Versioning](#12-versioning)).
- Keep one topic per pull request, with tests for changed behaviour and the
  documentation updated in the same change.
- Use project-focused commit messages that say what changed and why.
- Follow the code conventions in [AGENTS.md](AGENTS.md) and
  [host code layout](#101-host-code-layout).
- Describe the checks you ran and their results; never report an unrun check
  as passing.

## Kernel packaging guide

The rest of this document is the operational guide for adding and maintaining
the Antinomie guest kernel patches on top of Debian's kernel packaging.

---

## 1. What this repository is (and is not)

It **is** the durable home of:

- the pinned Debian source inputs (`src/debian/`),
- the distro-agnostic Antinomie delta (`src/antinomie/core/`),
- the generated Quilt views (`src/antinomie/patches/<adapter>/antinomie/`),
- the per-target adapters (`src/antinomie/packaging/<adapter>/`).

It **is not** a place to store kernel trees. Extracted trees, build outputs,
rootfs and images are disposable and live under the gitignored `work/`.

Two rules follow from that:

1. **Never commit a kernel tree.** `work/` is rebuilt from the tracked text.
2. **Never hand-edit a generated artifact.** `src/antinomie/patches/` is
   produced from `src/antinomie/core/` by `scripts/commit.sh`.

---

## 2. Mental model

There are three trees and two representations.

| Tree / location | Role | Disposable? |
|---|---|---|
| `src/` | durable text: inputs, core delta, Quilt views, adapters | no |
| `work/<adapter>/<SOURCE_DIRNAME>/` | Quilt **build** tree (upstream + Debian series) | yes |
| `work/<adapter>/core/` | Git **author** tree (history, rebase, bisect) | yes |

| Representation | Location | Purpose |
|---|---|---|
| Git commit series | `work/<adapter>/core` (exported to `src/antinomie/core/`) | review, rebase, conflict resolution |
| Quilt patch series | `src/antinomie/patches/<adapter>/antinomie/` | what `dpkg-source` / `debian/rules` apply |

The change flows one way:

```
author in work/<adapter>/core (Git)
        │  scripts/commit.sh
        ▼
src/antinomie/core/<line>/*.patch          (portable delta)
src/antinomie/patches/<adapter>/antinomie/  (generated Quilt view + series)
        │  copy into the build tree
        ▼
work/<adapter>/<SOURCE_DIRNAME>/debian/patches/antinomie/  → quilt push -a → build
```

**Context vs content:** the *content* of a patch is portable kernel code; its
*context* must match the tree it applies to — i.e. upstream **plus** the full
Debian main series. The Antinomie block is applied **last** in
`debian/patches/series`.

---

## 3. Prerequisites

- An ext4 workspace (never a case-insensitive / 9p mount).
- `git`, `dpkg-source`, `quilt`, `sha256sum`.
- Debian kernel build deps: `debhelper-compat`, `python3-dacite`, `python3-jinja2`,
  `bc`, `libssl-dev`, `libelf-dev`, `pahole`, `bison`, `flex`, `cpio`, `xz-utils`,
  `zstd`, `gcc-14`, `kmod`, `kernel-wedge`.

---

## 4. First-time setup

```bash
git clone https://github.com/MoreMorePwn/Antinomie.git
cd Antinomie
scripts/bootstrap.sh                 # default adapter: debian-6.12.94-1-trixie
```

`bootstrap.sh` fetches the large upstream source tarball on demand (see
`scripts/fetch-inputs.sh`; live Debian pool first, `snapshot.debian.org`
fallback), verifies all pinned inputs, extracts the baseline tree, and creates
the Git author repo on top of the Debian-patched baseline. It is safe to re-run.

To target a different adapter explicitly:

```bash
scripts/bootstrap.sh <adapter-name>
```

---

## 5. Adding a patch

All edits happen in the **author repo**, never in a `.patch` file.

```bash
cd work/debian-6.12.94-1-trixie/core
git switch -c release-X.Y.Z
```

Create the version branch once from the current patched author tree for the
authorized release. If it already exists, switch to it to continue that version's
work. Do not reset to the bare baseline or create a different topic branch for
each component. Use the same release version as the product checkout.

Edit the source. Put bulk code in **new files** under `kernel/antinomie/`;
keep hooks into existing files small and in regions no distro patch touches.
The series is one patch per topic
([src/antinomie/patches/README.md](src/antinomie/patches/README.md)): a change
to a topic that exists is a fixup of that topic's commit, re-exported as the
README describes; a new topic is a new commit, exported as below.

```bash
git add -p
git commit -m "antinomie: <what changed>"
```

Turn the commit into the durable artifacts and stage them:

```bash
cd ~/src/antinomie
scripts/commit.sh                    # exports the patch, regenerates the Quilt view
```

The mail-format series in `src/antinomie/core/6.12` is the canonical copy: the
build applies and hashes it. The Quilt view beside it is generated from it;
`python3 scripts/sync-quilt-view.py` rewrites the view (DEP-3 headers from the
commit messages, the same diffs, `series` in order with its section comments
kept) and `--check` only reports, so the view cannot fall out of step with a
patch added or changed another way.

Then verify it applies and builds in the disposable tree:

```bash
cd work/debian-6.12.94-1-trixie/linux-6.12.94
export QUILT_PATCHES=debian/patches
mkdir -p debian/patches/antinomie
cp ../../src/antinomie/patches/debian-6.12.94-1-trixie/antinomie/*.patch debian/patches/antinomie/

# ensure the fenced Antinomie block is present at the END of debian/patches/series
# (it lists the entries from src/antinomie/patches/debian-6.12.94-1-trixie/antinomie/series)

quilt pop -a && quilt push -a        # must apply with zero fuzz
debian/bin/check-patches.sh
debian/bin/test-patches -f amd64 -s none -j "$(nproc)" \
  ../../src/antinomie/patches/debian-6.12.94-1-trixie/antinomie/<new>.patch
```

Finally, commit the tracked text:

```bash
cd ~/src/antinomie
git add src/antinomie/
git commit -m "antinomie: <what changed>"
git push
```

The only differences for the *first* patch are that `git am` in
`bootstrap.sh` replays nothing, and the series/fence are created rather than
appended.

---

## 6. Patch conventions

- **Topics:** one patch per part of the design, in dependency order; each
  patch builds on the ones before it. Its commit message says what it adds,
  why, which existing kernel files it hooks and why there, and the contract
  revision, in plain English without ticket ids.
- **Naming:** `NNNN-antinomie-<slug>.patch`, numbered in application order
  (`git format-patch` truncates the canonical copy's names; the Quilt view
  keeps the whole subject). `scripts/commit.sh` assigns the number.
- **Ordering:** entries appear in `src/antinomie/patches/<adapter>/antinomie/series`
  in the same order, under section comments, and the fenced block in
  `debian/patches/series` is last.
- **DEP-3 headers:** every Quilt patch carries `Description`, `Author`, `Origin`,
  `Forwarded`, `Last-Update`, and `Bug`/CVE where applicable, generated from
  the commit: the subject is `Description`, the body its long description, and
  a last paragraph of `Origin:`, `Forwarded:` or `Bug:` lines sets those fields
  (otherwise `Origin: project`, `Forwarded: no`).
- **Minimality:** bulk code in new files under `kernel/antinomie/`; hooks into
  existing files (`arch/x86/entry/…`, `kernel/Makefile`, `kernel/Kconfig`,
  `mm/`) as small as possible.
- **Provenance:** anything upstreamable should land upstream first and be
  carried as a backport with its upstream commit id in `Origin`.
- **ABI:** a patch that changes exported module ABI symbols needs a deliberate
  ABI bump; self-contained code that no module links against does not. Record
  the decision per patch.

---

## 7. Verifying and building

Run in increasing cost order:

1. **Inputs:** `scripts/verify-inputs.sh`.
2. **Patch integrity:** `quilt pop -a && quilt push -a`,
   `debian/bin/check-patches.sh`; zero fuzz.
3. **Control/config generation:** regenerate and review `control`/`rules.gen`.
4. **Build deps:** `dpkg-checkbuilddeps` with the intended profiles.
5. **Focused build:** image + headers for the `amd64`/`none`/`amd64` tuple.
6. **Out-of-tree module:** `debian/tests/headers-kbuild`.
7. **Boot test:** boot the exact `.deb` in a disposable QEMU image.
8. **Image test:** golden qcow2 cold boot, settle, snapshot, disposable overlay.

Do **not** use `pkg.linux.quick` or disable BTF when validating anything
BPF/BTF-derived.

---

## 8. Maintenance

### 8.1 Debian stable / security update (same release)

1. Obtain the next source package; verify its hashes.
2. Add the new inputs to `src/debian/` and add a new adapter (or update the
   existing one) with the new `SOURCE_VERSION`/hashes.
3. Re-extract the new baseline and rebase the core series onto it:
   `git rebase baseline/<new-adapter>` inside the author repo.
4. Resolve conflicts as real source edits. Never use `--fuzz`.
5. Regenerate the Quilt view (`scripts/commit.sh`, or `git format-patch`).
6. Refresh config fragments and review the ABI.
7. Run the ladder in section 7.

### 8.2 New Debian release (`trixie` → `forky`)

New adapter folder. The ABI suffix changes (`+deb13` → `+deb14`), config
fragments are refreshed, package names/relations reviewed. The core series is
unchanged.

### 8.3 New distro

New adapter folder. Ubuntu kernels are downstream of upstream with their own
sauce and a different packaging layout; the core patch text is reused
verbatim, and the adapter handles the different insertion point and flavour
mapping.

### 8.4 New upstream kernel line (6.12 → 6.13, or a second LTS)

New `src/antinomie/core/<line>/` folder. This is the only case where kernel
logic itself is duplicated, and only because the code genuinely differs.
Forward-port each hunk and review it; never blind-copy.

---

## 9. Adding a new adapter

1. Create `src/antinomie/packaging/<distro>-<version>-<release>/`.
2. Add `adapter.conf` declaring `DISTRO`, `RELEASE`, `UPSTREAM_LINE`,
   `SOURCE_VERSION`, `SOURCE_DIRNAME`, `ABI_SUFFIX`, the input paths and
   hashes, the patch insertion point, and the build/test commands.
3. Add `config/` fragments and a `series.fence` for the insertion block.
4. Add the pinned inputs under `src/debian/` (or a distro-specific input dir).
5. `scripts/bootstrap.sh <adapter>` and confirm the core series applies.
6. Create `src/antinomie/patches/<adapter>/antinomie/` and let `commit.sh`
   populate its `series`.

Adding an adapter must not modify `src/antinomie/core/`.

---

## 10. Rules

- Edit in Git (`core/`), ship from Quilt (`patches/`). Never the reverse.
- Never hand-edit a `.patch` as the durable fix.
- Never commit `work/`, build outputs, `.pc/`, generated keys, rootfs trees or
  qcow2 images.
- Never maintain two copies of the same patch.
- Never fix a rebase with `--fuzz`.
- Keep upstream, Debian, and Antinomie commits distinguishable.
- Every commit covers one change, described in its message.

### 10.1 Host code layout

The monitor crates follow the Rust book's layout: a module is a file named
for it, and its children live in a directory of the same name (`app.rs` with
`app/vm.rs`). New code does not use `mod.rs` files or `#[path]` attributes.

- **Crates (0.9.0).** `antinomie-monitor-core` is the engine, `antinomie-monitor-ui`
  the window, `antinomie-triage` the Triage model (scan, activity rules, filter
  language, eBPF decoder, run digest, report builder, detection requests), `antinomie-service` the job and query layer and
  `antinomie-cli` the command line (0.9.0 builds and tests the last two in CI but does not ship them; 0.9.1 does). The window may depend on the others, never the
  reverse: `triage`, `service` and `cli` must not link egui, eframe, winit or the UI
  crate, and `crates/cli/tests/dependency_tree.rs` fails if they do. Triage rows
  carry a colour role (`antinomie_triage::Tone`), never a colour; the window's
  theme maps it. New front-end-neutral logic belongs in core, triage or service so
  the window and the command line share it.
- **One responsibility per file.** Name a file for what it does (`saving.rs`,
  `pcap_scan.rs`), not for a kind of item (`types.rs`, `helpers.rs`).
- **Large types stay one type.** The parent file keeps the struct, its
  constructor and the code that ties the areas together; each area of
  behaviour adds its own `impl` block in a child file. Children can read the
  parent's private fields, so splitting does not widen the type's API.
- **Narrowest visibility.** Private first, then `pub(super)` for the parent
  and its other children, then `pub(crate)`. Re-export with `pub use` only to
  keep an existing path working.
- **Tests sit with their module** in `<module>/tests.rs`; group a large test
  module by the same areas under `<module>/tests/`.
- **VM regression.** Run `scripts/vm-regress.py quick BASE` for every change;
  a change under the guest patches, transport or protocol folders, or to
  `ANTC_REVISION`, needs the `full` tier (`auto` decides). See "VM regression
  tiers" in `docs/implementation/guest-and-kernel.md`.
- **Auto mode VM tiers (0.9.0).** A change to Auto mode, the service or the
  lane is checked on a VM with `tests/monitor/test-auto-smoke.py` (T5), and
  for a release with `test-auto-isolation.py` (T6), `test-auto-faults.py` (T7)
  and `test-auto-soak.py` (T8). Auto mode ships from 0.9.1; its guide returns with it.
- **Size.** A file holds at most 1,200 lines of non-test code.
  `scripts/check-module-size.py` enforces this in CI. Files that were already
  larger are listed in `scripts/module-size-allowlist.txt` and may shrink but
  not grow; run the script with `--update` after splitting one. A single
  function that runs to hundreds of lines is a sign the same split is due at
  function level.
- **Moves are separate commits.** A split moves code without changing it, in
  a commit of its own, and is checked by unchanged test results, so review
  can tell a relocation from a behaviour change.

---

## 11. Release record

For every candidate baseline retain: Antinomie Git commit(s); upstream tag and
commit; Debian source version and input SHA-256s; main + Antinomie series
digests and ordered patch list; final config digest; compiler and build-profile
values; output `.deb` names/versions/SHA-256s; image spec, rootfs package lock,
qcow2 digest, QEMU version and command-policy revision; test results, known
limitations, snapshot id.

---

## 12. Versioning

Start every new version on a fresh `release-X.Y.Z` branch before implementation:

```bash
scripts/new-release.sh X.Y.Z
```

Run the helper from the current release branch after committing existing work.
It rejects invalid/non-increasing versions, dirty checkouts and existing local
or fetched remote branches. It branches from the current reviewed source, not
an assumed up-to-date `main`. Host, UI, guest and packaging changes for that
release stay on its branch; do not reuse an older version's branch. Kernel author
repositories likewise use `release-X.Y.Z` for the new release's guest work.
The helper does not bump versions, push, open a PR or publish a release.
Use project-focused branch names and commit messages without tool/model names.

Antinomie uses semantic versioning. The one version number is
`[workspace.package] version` in `src/antinomie/monitor/Cargo.toml`; the app
shows it in its title bar, **Help > About Antinomie** and
`antinomie-monitor --version`.

| Change | Bump | Example |
|---|---|---|
| Bug fix, no new behaviour | patch | 0.1.0 → 0.1.1 |
| New feature (anything a user can see or use) | minor | 0.1.1 → 0.2.0 |
| First release; later, incompatible changes | major | 0.x → 1.0.0 |

The guest kernel has its own **contract revision** (`ANTC_REVISION` in the
shared control header, documented in `native-schema-slices.md`). It changes
only when guest-visible kernel behaviour changes, and only together with a
minor or major release:

1. Raise `ANTC_REVISION` in the kernel's `control_wire.h` (mirrored to
   `src/antinomie/monitor/protocol/control.h`).
2. Add `{"revision": N, "first_app_version": "X.Y.0"}` to
   `src/antinomie/monitor/protocol/revisions.json`.
3. Raise the workspace version to `X.Y.0`.

`cargo test` fails if the table does not end with the current revision, if an
entry is not an `x.y.0` version, or if it names a version newer than the app.
Builders refuse a kernel whose revision is not in the table. Every base
records `built_with` (the app version that built it) and `min_app_version`
(the first version of its kernel's revision); the app refuses bases that need
a newer version and labels older ones as outdated. A patch release therefore
never makes existing bases outdated.

Several guest contract candidates prepared for the same unreleased feature
version may share its minimum app version. Keep their revision entries so earlier
local candidate bases remain recognizable; revisions increase strictly and
minimum versions never decrease. After a feature version is released, a new
guest revision belongs to the next minor or major version.

For a release: update `CHANGELOG.md`, raise the version, commit, and tag the
commit `vX.Y.Z`. Pushing the tag runs `.github/workflows/release.yml`: with
read-only access it checks that the tag matches the version, runs CI's checks
(privacy, module size, fmt, Clippy, tests, `cargo audit`) and builds the
archive with `scripts/build-release.sh`; a separate publish job then attests
the archive's build provenance and publishes the GitHub release. Its notes are
the opening paragraph of the version's changelog section, a link to the full
section and the checksum. Before tagging, also update the README's version
note and "What's in" section, the version line of `docs/usage.md` and any
screenshot whose UI changed.

The README screenshots are captures of an X display.
`assets/screenshots/getting-started.png` is the release build on an empty data
directory (`antinomie --data-dir` pointing at a new folder) while the base
catalog loads, at 1280×820. `assets/screenshots/prometei-walkthrough.gif` walks a
real recorded run (an x86-64 Prometei sample of the malware evaluation, run from
the app's sample library on the Debian 13 Minimal base with the INetSim route) on a
1920×1080 X display: Run History, then Triage: the Summary zoomed on the family line
and the severity chips, a finding's details, the whole Summary scrolled with the
bottom panel collapsed, the Detection YARA and Sigma matches, the suspicious
activity table and the INetSim network record. The run is made first, in the same
app and data folder, with the default YARA, Sigma and IDS packs installed; the VM is
stopped before the recording, which only opens views of the run. (The run needs KVM
and libguestfs, so that session binds the host root and replaces only `/home` with
the throwaway home and the data folder, at the same paths.) The app runs in real
time in a bubblewrap sandbox with a throwaway home, `TZ=UTC` and the time zone
setting on UTC. The pointer is a scripted, eased path (about 60 Hz) and the
recording is made without the cursor: ffmpeg's `x11grab` with `-draw_mouse 0`,
lossless. The cursor, the click ripple and the automatic zoom are added in post,
from the logged pointer path. The GIF is 15 fps and 1280 px wide with one
128-colour palette per scene, no dithering, and gifsicle's lossy pass (about
8.5 MB, at most 9 MB). The zoom is kept to a few moves because every zoom frame
changes all pixels and costs about 150 KB, and the camera is snapped to half
pixels so a zoom that has settled holds still and costs almost nothing.

Run the app with `HOME` and the XDG directories pointing at an empty throwaway
home, so no path of your own appears in the frame.

The UI polish fixture opens the whole app with synthetic runs, for frames that
need no recording:

```bash
cd src/antinomie/monitor
ANTINOMIE_QA_SCENE=history ANTINOMIE_QA_THEME=dark ANTINOMIE_QA_SIZE=1500x1050 \
  cargo test --release --locked -p antinomie-monitor-ui --bin antinomie-monitor \
  native_ui_polish_fixture -- --ignored
```

Other `native_*_fixture` tests (Stealth, Static Analysis, Run History, the
debugger and more) take the `ANTINOMIE_QA_*` variables listed at the top of
their files. Label fixture screenshots as synthetic data where they are shown. Bases are built and uploaded
separately (see the base distribution notes).

Releases never carry the **full pack** (every managed tool, pre-downloaded):
publishing it would redistribute every tool. `scripts/build-full-pack.py`
(docs/full-pack.md) is for users to build their own; `scripts/test-full-pack.py`
(offline) runs in CI.

Upload only `antinomie-X.Y.Z-linux-x86_64.tar.gz` and `SHA256SUMS` to an
application release. Required notices remain inside the application archive.
The corresponding guest kernel source of the published bases is this
repository's `src/debian/` inputs and `src/antinomie/` patch series at the
release tag; link it from the release notes, together with any separate guest
notices and supporting provenance. The HF bucket remains image/catalog only. Preserve
supporting downloads before removing old release attachments; retain their
original hashes and never replace application archives or immutable tags as
part of release housekeeping.

See [project layout](docs/project-layout.md) before retaining or cleaning build
artifacts. Published tags remain immutable; housekeeping after publication does
not replace the tag or imply that an existing release archive was rebuilt.

Every push runs `.github/workflows/ci.yml` (`scripts/check-privacy.sh`,
`scripts/check-module-size.py`, `cargo fmt --check`, strict Clippy, the release-mode tests, the build-script
tests and shellcheck); `.github/workflows/nightly.yml` boots the current
x86-64 BusyBox base under KVM every night and runs one Auto job on it
(`tests/ci/nightly-vm.py`; `NIGHTLY_BASE_ARCH=arm64` runs the arm64 BusyBox instead).
