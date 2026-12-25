<a href="#install">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/hero-dark.svg">
  <img src="docs/brand/hero-light.svg" width="100%" alt="The Agent Crystal tap: install crystal-alpha in seconds. A gold-capped bottle holds a gem, and three command names appear beside it: crystal-alpha, agent-crystal, acrystal. Install with brew install crimson-knight/agent-crystal/agent-crystal.">
</picture>
</a>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/badges-dark.svg">
    <img src="docs/brand/badges-light.svg" width="860" alt="macOS arm64 · Linux arm64 · Linux x86_64 · bottles pinned by SHA-256 · Apache-2.0">
  </picture>
</p>

<p align="center">
  <b>The Homebrew tap for <a href="https://github.com/crimson-knight/crystal">crystal-alpha</a>, the Crystal compiler built for incremental builds and WebAssembly.</b><br>
  One formula, <code>agent-crystal</code>, installs three command names for one compiler.
</p>

<br>

## Install

```bash
brew tap crimson-knight/agent-crystal
brew trust --formula crimson-knight/agent-crystal/agent-crystal
brew install crimson-knight/agent-crystal/agent-crystal
crystal-alpha --version
```

Homebrew 6 and later load a formula from a tap outside Homebrew only after you
trust it. `brew trust --formula` trusts just this formula, not the rest of the
tap. (A `brew install` of the full formula name also trusts that one formula on
its own, so `brew install crimson-knight/agent-crystal/agent-crystal` alone
works too.)

Homebrew has had `brew trust --formula` since 5.1.15, and 6.0.0 made trusting a
formula from another tap a requirement. If your Homebrew does not know
`brew trust`, run `brew update` first.

A formula from another tap that depends on `agent-crystal`, such as Amber's
`amberframework/amber_cli/amber_cli`, needs this tap tapped and this formula
trusted first: Homebrew neither taps nor trusts a dependency's tap for you.
Amber's install guide lists the full sequence.

The formula installs three commands:

- `acrystal`
- `agent-crystal`
- `crystal-alpha`

`acrystal` is the short everyday command. `agent-crystal` is the explicit long form.
`crystal-alpha` is the entry point used by Amber V2 and the memory-budget tools.
All three commands use the same compiler backend and standard library.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/tap-terminal-dark.svg">
  <img src="docs/brand/tap-terminal-light.svg" width="100%" alt="A terminal: acrystal --version, agent-crystal --version and crystal-alpha --version each print Crystal 1.22.3 with LLVM 21.1.8 and the default target.">
</picture>

`crystal-alpha --version` reports the compiler version. `brew list --versions agent-crystal` reports the installed package version, including the incremental release suffix.

## Checksum-verified installer

```bash
(
set -euo pipefail
curl --fail --location --silent --show-error --proto '=https' --tlsv1.2 \
  --connect-timeout 15 --max-time 120 --max-filesize 1048576 \
  https://raw.githubusercontent.com/crimson-knight/homebrew-agent-crystal/9eb6ab38645617ab5a5de6e82dea8fdf4118abda/install.sh \
  --output install-agent-crystal.sh
printf '%s  %s\n' \
  58ab38225259b122e59159cb71179d436b30fe111af21953674b0412880db692 \
  install-agent-crystal.sh | shasum -a 256 --check
AGENT_CRYSTAL_FORMULA=crimson-knight/agent-crystal/agent-crystal bash install-agent-crystal.sh
)
```

This pins the downloaded installer to a specific commit and verifies its bytes
before execution. The installer uses existing Homebrew when available. When
Homebrew is needed, it downloads the official bootstrap at commit
`be041513824fd2666a0e93cf5c3b0ca3bb0eb4b6` and requires SHA-256
`5f333bbe53bc490e51e7ccb1df8779b3dd6ee73a1a7379efda216edb08ccb148`
before running that file. Installing from a local checkout
(`AGENT_CRYSTAL_FORMULA_PATH`) needs Homebrew 6.0.2 or later, the first release
that trusts a formula in a custom-remote tap; the installer refuses an older
Homebrew and tells you to run `brew update`. The installer adds the tap, trusts the formula by its
full name (`AGENT_CRYSTAL_FORMULA`, or the tap plus `agent-crystal`), then
installs it.

Installation verifies all three commands and compiles and runs an expression
through `crystal-alpha`. CI exercises the formula and repository installer on
macOS 26 and Ubuntu 24.04. Memory budget tooling records the installed compiler
backend, standard-library tree and native dependencies in its own reviewed
toolchain profile.

## Prebuilt bottles

`brew install` pours a prebuilt bottle on macOS arm64, Linux arm64 and Linux
x86_64, so installing takes seconds. Each bottle is an asset of the tap release
`agent-crystal-<version>`, and the formula pins each one by SHA-256 in its
`bottle do` block. Other platforms, and `--build-from-source`, build the compiler
from the hash-pinned release tarball.

Every version ships with bottles. Run the workflow twice, once to publish
the files and once to verify the reviewed formula. Both runs use the commit
on `main` at dispatch.

1. Start with the merged version or revision change and its old bottle block
   removed. If autobump has already started this run, follow that run.

   ```bash
   gh workflow run bottles.yml -R crimson-knight/homebrew-agent-crystal --ref main
   ```

2. Wait for all three builds and publication to pass. The workflow checks
   the files against the SHA-256 values from `brew bottle` and saves the
   formula change in the `bottle-pins` artifact. Download that run's artifact
   in a clean checkout on a new branch from the same commit. Set `RUN_ID` to
   the publishing run's numeric ID.

   ```bash
   pins=$(mktemp -d)
   gh run download "$RUN_ID" -n bottle-pins -D "$pins"
   git apply --check "$pins/bottles.patch" && git apply "$pins/bottles.patch"
   git diff -- Formula/agent-crystal.rb
   ```

3. Compare the three pins with the downloaded release assets. Commit only
   the reviewed bottle block. Keep this subject so downstream sync can find
   the release. Push the branch and open a pull request.

   ```bash
   git add Formula/agent-crystal.rb
   git commit -m "$(cat "$pins/bottles/release_tag.txt"): bottles for $(cat "$pins/bottles/bottle_tags.txt")"
   git push --set-upstream origin HEAD
   ```

4. After review, green checks and merge, dispatch the same workflow again
   on `main`. With the bottle pins present it runs `verify-bottles.yml` on
   that commit. Each platform must pour its published bottle and pass the
   formula and CPU checks before downstream work starts. If verification
   fails, compare the exact asset and pin, correct the cause through review,
   and repeat verification. A new build of a published package needs a new
   revision so the published files stay unchanged.

The SDK checks pin the formula without its `bottle do` block, so publishing
bottles keeps every reviewed pin. After any other edit to the formula or to a
pinned test script, run `ruby scripts/repin_formula.rb` and review the diff.

## Releasing a compiler version

```mermaid
flowchart LR
    tag["1. Tag and release<br/>on crimson-knight/crystal"] --> formula["2. Move the formula,<br/>repin, merge on green CI"]
    formula --> bottles["3. Publish bottles,<br/>CPU floor, Amber vision gate"]
    bottles --> sync["4. Sync downstream pins<br/>(one pull request each)"]
    sync --> rebuilt["5. Publish rebuilt bottles"]
    rebuilt --> hand["6. Do the by_hand repositories"]
    hand --> check(["7. sync_downstreams.rb check<br/>exits 0"])
    classDef step fill:#FBF8F2,stroke:#8A6A1F,color:#23293A
    classDef gold fill:#DAB56E,stroke:#8A6A1F,color:#23293A
    class tag,formula,bottles,sync,rebuilt,hand step
    class check gold
```

<details>
<summary><b>The steps, in order</b></summary>
<br>

A release is done when every tool built with the compiler is rebuilt on it, not
when this formula moves. In order:

1. Tag `v<version>` on crimson-knight/crystal and publish the release with the
   tag's commit and the source archive's sha256.
2. Move `Formula/agent-crystal.rb` and `test/sdk_source_lock.json` to it, run
   `ruby scripts/repin_formula.rb`, and merge the pull request once Formula CI is
   green on both platforms.
3. Follow [Prebuilt bottles](#prebuilt-bottles) to publish, review and merge
   the bottle pins. Run the workflow again and wait for all three pours to pass.
   Both workflows run `scripts/check_keg_cpu_floor.rb` on each keg: every binary,
   the post-install ECR seed included, must hold only instructions the oldest CPU
   of its platform runs (core2 on x86_64, Armv8.0-A on arm64 Linux, the M1 core on
   macOS), outside code that picks its instructions at run time, and on Linux the
   compiler, the seed and a program it builds must run under qemu with that CPU.
   A formula change that is not a version change and needs new bottles raises
   `revision`.
   `.github/workflows/cpu-floor-gate.yml` tests the gate itself on every pull
   request. `scripts/check_bottle_cpu_baseline.rb` is the same gate for a downstream
   formula built with the compiler, as homebrew-amber_cli runs it on its bottles; the
   gate scripts here match that tap's, plus the core2 floor.
   Then run the Amber vision gate against those bottles:
   `gh workflow run vision-gate.yml -R amberframework/amber_cli -f compiler_version=<package version> -f tap_commit=<40-hex commit of this tap that carries the bottle block>`.
   `<package version>` is the formula's version plus `_<revision>` when it has a
   revision (for example `1.22.3-incremental-8_2`); the gate compares it with
   `brew list --versions` exactly. On macOS arm64, ARM64 Linux and x86-64 Linux
   the gate installs this formula from that commit and builds every app the Amber
   CLI generates (sqlite, pg and mysql, each with and without `--tls`, with a
   scaffold and a mailer) with `--release --no-debug` only. Each app must link
   only the OS layer and carry nothing from PCRE2, libyaml, zlib, libiconv, GMP,
   OpenSSL or libsqlite3, and must complete a Post round trip; `--tls` apps must
   serve HTTPS over TLS 1.3 and refuse TLS 1.2, pg and mysql apps must hold every
   database connection over TLS 1.3, and sqlite apps must pass `integrity_check`.
   It also checks crystal-alpha, and the amber, amber-lsp and minecart binaries
   from the workflow's default CLI release and Homebrew bottles (still built on
   the previous compiler until steps 4 and 5). Move no downstream until all three
   `Vision gate <target>` jobs are green. Once they are, commit the new
   `compiler_version` and `tap_commit` as the defaults in amber_cli's
   `.github/workflows/vision-gate.yml`, so release-triggered runs test this
   compiler.
4. In a full clone of this tap with main pulled (the script refuses a shallow or
   stale one), move every downstream to the release. `gh` must be signed in with
   the `workflow` scope, because the pull requests edit workflows.

   ```bash
   ruby scripts/sync_downstreams.rb plan                    # what still names an earlier release
   ruby scripts/sync_downstreams.rb sync --work-dir "$TMPDIR/downstream-sync"
   ```

   `sync` opens one pull request in each repository marked `automatic` in
   `downstreams.json`. It moves each pin to the new tap bottles commit, compiler
   commit and sha256s. It also raises the revision of each formula that builds
   with the compiler (amber_cli, minecart, engram), so Homebrew rebuilds it and
   its users upgrade to it. A new `revision` of the same compiler version counts
   as a new release here: a formula is current only when its comment names the
   package version (`1.22.3-incremental-8_2`) and the bottles commit. Its
   description marks each place that CI proves `pending`: set each to its result, then
   review and merge the pull request like any other.
5. Once those pull requests merge, publish the rebuilt bottles in each tap with
   `ruby scripts/sync_downstreams.rb bottles`, and wait for each tap's
   verify-bottles.yml to pass. The workflow pushes the bottle blocks to the
   tap's `automation/bottles` branch; merge that branch by pull request. Until it
   merges, `bottles` starts nothing: it prints `MERGE` for the tap, or `CHECK`
   when the last run did not succeed.
6. Do the `by_hand` repositories, each as its `how_to_sync` says, in this order:
   amber, amber_cli (its compiler pins; its AMBER_CLI_TAP_COMMIT after step 5),
   deck_designer, the premium template and Drafting Room first; agentc-mdm
   after step 5, because it pins the rebuilt amber_cli, minecart and engram
   bottles; cluster_health last, once agentc-mdm's rollout has reached every Mac.
7. `ruby scripts/sync_downstreams.rb check` exits 0 only when no pin file names
   an earlier release (by version, compiler commit, tap commit or sha256, or the
   pre-rebuild commits and bottles of a downstream tap) and every rebuilt formula
   has its bottles. The release stays open until it passes. A pin file line that
   records history rather than a pin carries `sync-downstreams: keep`.

A repository that starts pinning the compiler gets its entry in `downstreams.json`
in the same pull request.

</details>

## Lean by default

Programs link no C library for Regex, YAML, text encodings or compression: Mica
runs them in Crystal. `require "big"` (BigInt, BigFloat, BigRational, BigDecimal)
is pure Crystal too and needs nothing installed on 64-bit targets (32-bit
targets, wasm32 among them, use GMP). The formula therefore installs only what
the compiler needs (llvm@21, pkgconf). Digest, OAuth, OAuth2 and HTTP TLS run on
Beryl and link no OpenSSL. Each C library is one flag away; install it before
building with that flag:

| Build with | Install |
|---|---|
| `-Duse_pcre2` | `brew install pcre2` |
| `-Duse_libyaml` | `brew install libyaml` |
| `-Devloop=libevent` | `brew install libevent` |
| `-Duse_gmp` (GMP for big numbers; kept for this release only) | `brew install gmp` |

When one is missing, the compiler's link error names the flag and the command.

On Linux, programs carry no run path (RPATH or RUNPATH): they load libc, libm and
libgcc_s from the system's folders, through the system's loader. A program that
links a Homebrew C library (one of the flags above, `require "openssl"`, or a shard
that links one) gives itself Homebrew's library folder as its run path, for
`build`, `run` and `spec` alike, so it finds that library when it runs:

```bash
LD_RUN_PATH="$(brew --prefix)/lib" crystal-alpha build -Duse_pcre2 app.cr
```

A program that requires `"openssl"` itself links the OpenSSL that pkg-config
finds as `libssl`, from the first folder on the compiler's library path that
holds it. On macOS that is the OpenSSL Homebrew links into its prefix (openssl@4
when libpq or another formula installed it; openssl@3 is keg-only). On Linux the
program records libssl's soname (`libssl.so.3`), and the loader looks for it in
the program's run path, then in the system's folders; openssl@3 is keg-only
there too, so without a run path a program finds the system's OpenSSL 3. To build
against openssl@3, put it first for pkg-config, the linker and (on Linux) the run
path:

```bash
brew install openssl@3
PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig" \
CRYSTAL_LIBRARY_PATH="$(brew --prefix openssl@3)/lib:$(crystal-alpha env CRYSTAL_LIBRARY_PATH)" \
LD_RUN_PATH="$(brew --prefix openssl@3)/lib" \
  crystal-alpha build app.cr
```

Setting `PKG_CONFIG_PATH` alone selects openssl@3's bindings
(`LibSSL::OPENSSL_VERSION` is the version pkg-config reports) but links the
libssl in Homebrew's prefix, because that folder comes first on the library
path. The bindings and the library then disagree, which can fail to link or
misbehave at run time.

## Garbage collector

The formula builds its own Boehm collector (bdw-gc 8.2.12, pinned by SHA-256) and
links it statically into the compiler and into every program the compiler builds.
The collector's heap blocks are sized for the machine's memory pages, because a free
block goes back to the operating system only when it covers whole pages. On arm64
macOS (16 KB pages) the programs the compiler builds get 8 KB blocks, two of which
fill a page, and the compiler itself gets 16 KB blocks. On arm64 Linux both use the
kernel's page size up to 16 KB (4 KB on most kernels), and on x86_64 Linux and every
other target the collector's 4 KB default. On Apple Silicon an Amber app under load
peaked at 21.5 MiB with 8 KB blocks, against 21.9 MiB with 4 KB and 25.2 MiB with
16 KB. The compiler spent 81 to 84 s collecting to the end of IR generation of a
300-model Grant app with 16 KB blocks, against 93 s with 8 KB and 120 s with 4 KB.

## Verify

```bash
acrystal --version
agent-crystal --version
crystal-alpha --version
```

## Contributing

Discuss your plan on the issue, then link it from your pull request for a fresh review. The steps are in [.github/CONTRIBUTING.md](.github/CONTRIBUTING.md). Something off? [Open an issue](../../issues/new/choose). Help is in [.github/SUPPORT.md](.github/SUPPORT.md), and security problems go privately to [SECURITY.md](SECURITY.md).

## License

crystal-alpha, which this tap installs, is Apache-2.0 (the formula's `license`). This repository has no LICENSE file of its own yet.

<br>

<p align="center"><sub>Built and maintained by</sub></p>
<p align="center"><a href="https://agentc.consulting"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/wordmark-dark.png">
  <img src="docs/brand/wordmark-light.png" alt="AgentC Consulting" width="220">
</picture></a></p>
