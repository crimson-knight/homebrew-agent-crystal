class AgentCrystal < Formula
  desc "AgentC-enhanced Crystal compiler with incremental compilation and WASM support"
  homepage "https://github.com/crimson-knight/crystal/tree/incremental-compilation"
  url "https://github.com/crimson-knight/crystal/archive/refs/tags/v1.22.3-incremental-11.tar.gz"
  version "1.22.3-incremental-11"
  sha256 "a049746f1a07d3fb70cdb43607953ac64f2803dfb3a6b65d86054b338dc8a4f1"
  license "Apache-2.0"

  # Install `stable`: it is the tagged release tarball verified by the sha256 above.
  # `head` follows the moving tip of the incremental-compilation branch with no hash,
  # so it is reserved for compiler development on that branch.
  head "https://github.com/crimson-knight/crystal.git", branch: "incremental-compilation"

  livecheck do
    url "https://github.com/crimson-knight/crystal/releases"
    regex(/^v?(\d+(?:\.\d+)+(?:-[A-Za-z0-9.-]+)?)$/i)
  end

  bottle do
    root_url "https://github.com/crimson-knight/homebrew-agent-crystal/releases/download/agent-crystal-1.22.3-incremental-11"
    rebuild 1
    sha256 cellar: :any, arm64_tahoe:  "30c244bcc204af3e43068be3c6cfc595cc72a64733de3045362ba5c145b36ad7"
    sha256 cellar: :any, arm64_linux:  "94ee2293ac352f0857c91df56074933941ba36dc10e4ddda4dd0451c6e049534"
    sha256 cellar: :any, x86_64_linux: "9dd9c049ff5fc2016bf9c6d7c37a3ac673117fba5a0753e931402856232bc6bf"
  end

  depends_on "cmake" => :build
  # The test builds programs with -Duse_pcre2 -Duse_libyaml and -Duse_gmp to prove
  # each C library is one flag away, and one program that requires "openssl".
  # Programs need these only when they pass those flags or require "openssl".
  depends_on "gmp" => :test
  depends_on "libyaml" => :test
  # A default build links no OpenSSL: Digest, OAuth, OAuth2 and HTTP TLS run on Beryl.
  # A program that requires "openssl" links the OpenSSL that pkg-config finds as
  # libssl, from the first folder on the library path that holds it, so the
  # formula installs none. The test pins openssl@3 the way the caveats show.
  depends_on "openssl@3" => :test
  depends_on "pcre2" => :test
  depends_on "llvm@21"
  depends_on "pkgconf"

  PGO_SPLIT_PARTS = 8
  PGO_WORKLOAD_SHA256 = "285ff6206ebcd81873ada1d71faa4755860aebf22a683d94fe5392eb8db7a4f0".freeze

  resource "boot" do
    boot_version = Version.new("1.20.0-1")
    version boot_version

    on_macos do
      url "https://github.com/crystal-lang/crystal/releases/download/#{boot_version.major_minor_patch}/crystal-#{boot_version}-darwin-universal.tar.gz"
      sha256 "d852706dc1c58bd9abc68756f6eceb88f5ac10b01f2bd0d9a3b93e1f26b5036c"
    end

    on_linux do
      on_intel do
        url "https://github.com/crystal-lang/crystal/releases/download/#{boot_version.major_minor_patch}/crystal-#{boot_version}-linux-x86_64.tar.gz"
        sha256 "e7138481c02a38966e642d9c17550da62a2a18685d94e7841f763055990d91ee"
      end

      on_arm do
        url "https://github.com/crystal-lang/crystal/releases/download/#{boot_version.major_minor_patch}/crystal-#{boot_version}-linux-aarch64.tar.gz"
        sha256 "4d4bb93c15ad0b2b766c2d244c1f0d2de2758e6382939e7a8d9fdf250fbf9afe"
      end
    end
  end

  # The Boehm collector the compiler and every program it builds link statically.
  # Its heap blocks are sized for the target's memory pages, so free blocks fill
  # whole pages and go back to the operating system (see `gc_heap_block_size`).
  resource "bdw-gc" do
    url "https://github.com/bdwgc/bdwgc/releases/download/v8.2.12/gc-8.2.12.tar.gz"
    sha256 "42e5194ad06ab6ffb806c83eb99c03462b495d979cda782f3c72c08af833cd4e"
  end

  def install
    llvm = deps.find { |dep| dep.name.match?(/^llvm(@\d+)?$/) }
               .to_formula
    non_keg_only_runtime_deps = deps.filter_map { |dep| dep.to_formula unless dep.build? }
                                    .reject(&:keg_only?)

    resource("boot").stage "boot"
    ENV.prepend_path "PATH", buildpath/"boot/bin"
    ENV.prepend_path "PATH", buildpath/"boot/embedded/bin" if (buildpath/"boot/embedded/bin").directory?
    ENV["CRYSTAL_LIBRARY_PATH"] = ENV["HOMEBREW_LIBRARY_PATHS"]
    if OS.mac? && (sdk_path = MacOS.sdk_path)
      ENV.append_path "CRYSTAL_LIBRARY_PATH", sdk_path/"usr/lib"
    end
    non_keg_only_runtime_deps.each do |dep|
      ENV.prepend_path "CRYSTAL_LIBRARY_PATH", dep.opt_lib
    end

    crystal_install_dir = libexec
    stdlib_install_dir = pkgshare

    # Build bdw-gc with Homebrew's `bdw-gc` formula options as static libraries, and
    # run the collector's own tests against each block size: libexec/gc keeps the
    # baseline collector optimization so user executables stay byte-identical, while
    # the compiler's own collector is compiled at -O3 (and with PGO on macOS, without ThinLTO).
    build_collector(gc_heap_block_size, libexec/"gc")
    ENV.O3 do
      build_collector(compiler_gc_heap_block_size, buildpath/"gc-compiler")
    end
    compiler_gc_lib = buildpath/"gc-compiler/lib"

    # The compiler's collector comes first at build time; the programs' collector
    # comes first in the installed compiler's default library path. The linker takes
    # the first folder that holds a libgc.
    ENV.prepend_path "CRYSTAL_LIBRARY_PATH", compiler_gc_lib

    runtime_config_library_path = [
      "$ORIGIN/#{gc_lib.relative_path_from(crystal_install_dir)}",
      "$ORIGIN/#{HOMEBREW_PREFIX.relative_path_from(crystal_install_dir)}/lib",
    ].join(":")
    runtime_config_path = "$ORIGIN/#{stdlib_install_dir.relative_path_from(crystal_install_dir)}/src"
    config_library_path = runtime_config_library_path.gsub("$ORIGIN", "\\$$ORIGIN")
    config_path = runtime_config_path.gsub("$ORIGIN", "\\$$ORIGIN")

    # Bottles pour on any CPU of their platform, so the compiler is built for the
    # oldest one (see #baseline_cpu) instead of the CPU of the build machine.
    compiler_flags = ["--no-debug"]
    compiler_flags += ["--mcpu", baseline_cpu] if build.bottle?
    stage1_build_opts = [
      "FLAGS=--no-debug",
      "CRYSTAL_CONFIG_LIBRARY_PATH=#{config_library_path}",
      "CRYSTAL_CONFIG_PATH=#{config_path}",
    ]
    build_commit = build.head? ? Utils.git_short_head : ""
    stage1_build_opts << "CRYSTAL_CONFIG_BUILD_COMMIT=#{build_commit}" if build.head?

    # `crystal --version` prints the date in SOURCE_DATE_EPOCH. Homebrew sets it from
    # the time of the build, so pass the release tarball's own date: the version string
    # is then the same on every day the compiler is built.
    source_date_epoch = (buildpath/"src/SOURCE_DATE_EPOCH").read.strip
    odie "src/SOURCE_DATE_EPOCH is not Unix seconds: #{source_date_epoch}" unless source_date_epoch.match?(/\A\d+\z/)
    ENV["SOURCE_DATE_EPOCH"] = source_date_epoch

    # Resolve these once. Make's $(shell ...) otherwise discards llvm-config failures.
    llvm_config = llvm.opt_bin/"llvm-config"
    llvm_version = read_llvm_config(llvm_config, "--version")
    odie "#{llvm_config} --version returned #{llvm_version}, expected 21.1.8" if llvm_version != "21.1.8"

    llvm_cxxflags = read_llvm_config(llvm_config, "--cxxflags").split
    shared_mode = read_llvm_config(llvm_config, "--shared-mode")
    odie "#{llvm_config} --shared-mode returned #{shared_mode}" unless %w[shared static].include?(shared_mode)

    llvm_linkflags = read_llvm_config(
      llvm_config, "--ldflags", "--libs", "--system-libs", "--link-#{shared_mode}"
    ).split
    ENV["LLVM_CONFIG"] = ""
    ENV["LLVM_VERSION"] = llvm_version
    ENV["LLVM_TARGETS"] = read_llvm_config(llvm_config, "--targets-built")
    ENV["LLVM_LDFLAGS"] = llvm_linkflags.join(" ")

    (buildpath/".build").mkpath
    ENV.O3 do
      with_env("CXXFLAGS" => [ENV["CXXFLAGS"], *llvm_cxxflags].compact.join(" ")) do
        system "make", "deps"
        system "make", "llvm_ext"
      end
      system "make", "crystal", *stage1_build_opts
    end

    stage1_crystal = buildpath/"stage1/crystal"
    stage1_crystal.dirname.mkpath
    mv buildpath/".build/crystal", stage1_crystal

    if OS.linux?
      # On Linux, Stage 2 runs a single-module --release self-bootstrap with Stage 1
      # (crystal-alpha + LLVM 21) against the -O3 compiler bdw-gc and llvm_ext.o, keeping
      # Beryl's CPUID flag stores provable for check_cpu_floor.rb and CI within budget.
      (buildpath/".build").mkpath
      with_env(
        "CRYSTAL_HAS_WRAPPER"         => "true",
        "CRYSTAL_CONFIG_BUILD_COMMIT" => build_commit,
        "CRYSTAL_CONFIG_PATH"         => runtime_config_path,
        "CRYSTAL_CONFIG_LIBRARY_PATH" => runtime_config_library_path,
        "CRYSTAL_PATH"                => "lib:src",
        "CRYSTAL_CACHE_DIR"           => (buildpath/".stage2-cache").to_s,
      ) do
        ENV.O3 do
          system stage1_crystal, "build", "--release", "--single-module",
                 *compiler_flags,
                 "-Dstrict_multi_assign", "-Dpreview_overload_order",
                 "-Dwithout_libxml2", "-Dwithout_openssl", "-Dwithout_zlib",
                 "--link-flags=-O3",
                 "-o", (buildpath/".build/crystal").to_s,
                 "src/compiler/crystal.cr"
        end
      end
    else
      pgo_dir = buildpath/".pgo"
      profraw_workload = pgo_dir/"profraw-workload"
      profraw_self = pgo_dir/"profraw-self"
      lto_cache = pgo_dir/"lto-cache"
      [pgo_dir, profraw_workload, profraw_self, lto_cache].each(&:mkpath)

      workload_cr = pgo_dir/"workload.cr"
      write_and_verify_pgo_workload(workload_cr)

      llvm_cc = (llvm.opt_bin/"clang").to_s
      llvm_cxx = (llvm.opt_bin/"clang++").to_s
      target_flags = llvm_target_flags
      sysroot_flags = if (sdk = MacOS.sdk_path)
        ["-isysroot", sdk.to_s]
      else
        []
      end
      llvm_linkflags += ["-lc++", "-lm"]

      # Emit single-module unoptimized LLVM 21 bitcode via Stage 1 (with DispatchPrune and OwnerShapeSharing).
      with_env(
        "CRYSTAL_HAS_WRAPPER"         => "true",
        "CRYSTAL_CONFIG_BUILD_COMMIT" => build_commit,
        "CRYSTAL_CONFIG_PATH"         => runtime_config_path,
        "CRYSTAL_CONFIG_LIBRARY_PATH" => runtime_config_library_path,
        "CRYSTAL_PATH"                => "lib:src",
        "CRYSTAL_CACHE_DIR"           => (pgo_dir/"stage2-bc-cache").to_s,
      ) do
        system stage1_crystal, "build",
               "--single-module", "--cross-compile", *compiler_flags,
               "-Dstrict_multi_assign", "-Dpreview_overload_order",
               "-Drelease", "-Dwithout_libxml2", "-Dwithout_openssl", "-Dwithout_zlib",
               "--emit", "llvm-bc",
               "-o", (pgo_dir/"crystal").to_s,
               "src/compiler/crystal.cr"
      end

      system llvm.opt_bin/"llvm-split", "-j", PGO_SPLIT_PARTS.to_s,
             "-o", (pgo_dir/"part").to_s, (pgo_dir/"crystal.bc").to_s
      ir_parts = Array.new(PGO_SPLIT_PARTS) { |index| (pgo_dir/"part#{index}").to_s }

      # PGO Pass 1: instrument compiler bdw-gc, llvm_ext.cc, and split Crystal IR.
      gen_flags = ["-O3", *target_flags, "-fprofile-generate=#{profraw_workload}"]
      build_collector_with_llvm(
        llvm, compiler_gc_heap_block_size, pgo_dir/"gc-pgo-gen",
        cflags_release: gen_flags + ["-w", "-DNDEBUG"]
      )

      gen_commands = [
        [llvm_cxx, "-c", *gen_flags, *sysroot_flags, "-w", *llvm_cxxflags,
         "-o", (pgo_dir/"llvm_ext_gen.o").to_s, "src/llvm/ext/llvm_ext.cc"],
      ]
      ir_parts.each_with_index do |ir_path, index|
        gen_commands << [llvm_cc, "-c", *gen_flags, *sysroot_flags, "-Wno-override-module",
                         "-x", "ir", ir_path,
                         "-o", (pgo_dir/"gen-#{index}.o").to_s]
      end
      run_parallel_commands(gen_commands)

      gen_objs = Array.new(ir_parts.length) { |index| (pgo_dir/"gen-#{index}.o").to_s }
      crystal_gen = pgo_dir/"crystal-gen"
      system llvm_cc, *gen_flags, *sysroot_flags, "-rdynamic",
             *gen_objs, (pgo_dir/"llvm_ext_gen.o").to_s, (pgo_dir/"gc-pgo-gen/lib/libgc.a").to_s,
             *llvm_linkflags, "-o", crystal_gen.to_s

      # Balanced 4:1 PGO training: pinned 80-model workload (--release --release-units 8, weight 4) +
      # compiler Semantic + Codegen pass on src/compiler/crystal.cr (weight 1).
      train_lib_path = [gc_lib.to_s, ENV["HOMEBREW_LIBRARY_PATHS"]].compact.join(":")
      train_lib_path = "#{train_lib_path}:#{MacOS.sdk_path}/usr/lib" if MacOS.sdk_path
      with_env(
        "CRYSTAL_PATH"         => "src",
        "CRYSTAL_LIBRARY_PATH" => train_lib_path,
        "CRYSTAL_CACHE_DIR"    => (pgo_dir/"train-cache-1").to_s,
        "LLVM_PROFILE_FILE"    => "#{profraw_workload}/pgo-workload-%p-%m.profraw",
      ) do
        system crystal_gen, "build", workload_cr.to_s,
               "--release", "--release-units", "8", *compiler_flags,
               "-o", (pgo_dir/"workload-bin").to_s
        system pgo_dir/"workload-bin"
      end

      with_env(
        "CRYSTAL_HAS_WRAPPER" => "true",
        "CRYSTAL_PATH"        => "lib:src",
        "CRYSTAL_CACHE_DIR"   => (pgo_dir/"train-cache-2").to_s,
        "LLVM_PROFILE_FILE"   => "#{profraw_self}/pgo-self-%p-%m.profraw",
      ) do
        system crystal_gen, "build", "src/compiler/crystal.cr",
               "--single-module", "--cross-compile", *compiler_flags,
               "-Drelease", "-Dstrict_multi_assign", "-Dpreview_overload_order",
               "-Dwithout_libxml2", "-Dwithout_openssl", "-Dwithout_zlib",
               "--emit", "llvm-bc", "-o", (pgo_dir/"train-self").to_s
      end

      workload_profdata = pgo_dir/"workload.profdata"
      self_profdata = pgo_dir/"self.profdata"
      merged_profdata = pgo_dir/"crystal.profdata"
      workload_raw = Dir.glob("#{profraw_workload}/*.profraw")
      self_raw = Dir.glob("#{profraw_self}/*.profraw")
      odie "PGO workload training wrote no .profraw files" if workload_raw.empty?
      odie "PGO self-compile training wrote no .profraw files" if self_raw.empty?
      system llvm.opt_bin/"llvm-profdata", "merge", "-output=#{workload_profdata}", *workload_raw
      system llvm.opt_bin/"llvm-profdata", "merge", "-output=#{self_profdata}", *self_raw
      system llvm.opt_bin/"llvm-profdata", "merge",
             "-weighted-input=4,#{workload_profdata}",
             "-weighted-input=1,#{self_profdata}",
             "-output=#{merged_profdata}"

      # PGO Pass 2 + ThinLTO: compile compiler bdw-gc with PGO at -O3 (without LTO, which
      # breaks bdw-gc conservative stack/static-root scanning on macOS arm64), and compile
      # llvm_ext.cc + all split Crystal IR parts with PGO + ThinLTO.
      gc_use_flags = [
        "-O3", *target_flags,
        "-fprofile-use=#{merged_profdata}",
        "-Wno-profile-instr-unprofiled", "-Wno-profile-instr-out-of-date"
      ]
      use_flags = gc_use_flags + ["-flto=thin"]
      # llvm-split promotes private Crystal string-constant globals ('...') to non-global
      # Mach-O symbols whose names can contain raw non-UTF-8 bytes; strip them at link time
      # while keeping all function symbols intact for check_cpu_floor.rb and backtraces.
      strip_list = pgo_dir/"strip-string-symbols.list"
      strip_list.write("_'*\n")
      thinlto_link_flags = [
        "-Wl,-lto_library,#{llvm.opt_lib}/libLTO.dylib",
        "-Wl,-cache_path_lto,#{lto_cache}",
        "-Wl,-non_global_symbols_strip_list,#{strip_list}",
        "-Wl,-headerpad_max_install_names",
      ]
      build_collector_with_llvm(
        llvm, compiler_gc_heap_block_size, pgo_dir/"gc-pgo-opt",
        cflags_release: gc_use_flags + ["-w", "-DNDEBUG"],
        run_tests:      true
      )

      opt_commands = [
        [llvm_cxx, "-c", *use_flags, *sysroot_flags, "-w", *llvm_cxxflags,
         "-o", (pgo_dir/"llvm_ext_opt.o").to_s, "src/llvm/ext/llvm_ext.cc"],
      ]
      ir_parts.each_with_index do |ir_path, index|
        opt_commands << [llvm_cc, "-c", *use_flags, *sysroot_flags, "-Wno-override-module",
                         "-x", "ir", ir_path,
                         "-o", (pgo_dir/"opt-#{index}.o").to_s]
      end
      run_parallel_commands(opt_commands)

      opt_objs = Array.new(ir_parts.length) { |index| (pgo_dir/"opt-#{index}.o").to_s }
      (buildpath/".build").mkpath
      system llvm_cc, "-O3", *target_flags, *sysroot_flags,
             "-flto=thin", "-rdynamic", *thinlto_link_flags,
             *opt_objs, (pgo_dir/"llvm_ext_opt.o").to_s, (pgo_dir/"gc-pgo-opt/lib/libgc.a").to_s,
             *llvm_linkflags, "-o", (buildpath/".build/crystal").to_s
    end

    crystal_install_dir.install ".build/crystal" => "agent-crystal-bin"
    stdlib_install_dir.install "src"
    # Match the upstream install target: this object belongs to the compiler build.
    rm stdlib_install_dir/"src/llvm/ext/llvm_ext.o"
    (lib/"crystal").mkpath

    # The library folders of this keg's runtime dependencies on Linux, recorded for the
    # SDK readiness check. The wrapper exports none of them.
    if OS.linux?
      list_of_library_paths = runtime_library_paths
      (pkgshare/"runtime_library_paths.txt").write(list_of_library_paths.join("\n") + "\n")
    end

    install_wrapper("acrystal")
    install_wrapper("agent-crystal")
    install_wrapper("crystal-alpha")
    libexec.install "scripts/seed_macro_run.cr"

    install_completion("bash", "etc/completion.bash", "acrystal")
    install_completion("bash", "etc/completion.bash", "agent-crystal")
    install_completion("bash", "etc/completion.bash", "crystal-alpha")
    install_completion("zsh", "etc/completion.zsh", "acrystal")
    install_completion("zsh", "etc/completion.zsh", "agent-crystal")
    install_completion("zsh", "etc/completion.zsh", "crystal-alpha")
    install_completion("fish", "etc/completion.fish", "acrystal")
    install_completion("fish", "etc/completion.fish", "agent-crystal")
    install_completion("fish", "etc/completion.fish", "crystal-alpha")
  end

  # Compiles the standard library's ECR helper once for this keg, into
  # pkgshare/macro_run_seed: clean builds of apps that render ECR templates run it
  # instead of compiling it. It runs after install because the compiler only uses a
  # seed built by its final executable, which Homebrew relinks at the end of install.
  # The compiler cache for that one run lives in Homebrew's temporary folder and is
  # removed afterward. crystal-alpha tunes what it builds to the CPU it runs on unless
  # --mcpu names one, and that CPU name can claim features a virtual machine hides,
  # so CRYSTAL_OPTS builds the seed, and the script that writes it, for LLVM's generic
  # CPU of the architecture: the x86-64 baseline, or Armv8.0-A on arm64.
  post_install_steps do
    remove "agent-crystal-seed-cache", base: :temp, recursive: true
    run "crystal-alpha", base:           :bin,
                         args:           ["run", "{{libexec}}/seed_macro_run.cr", "--",
                                          "{{bin}}/crystal-alpha", "{{pkgshare}}/src"],
                         env:            { "CRYSTAL_CACHE_DIR" => "{{temp}}/agent-crystal-seed-cache",
                                           "CRYSTAL_OPTS"      => "--mcpu generic" },
                         writable_paths: ["{{pkgshare}}", "{{temp}}/agent-crystal-seed-cache"]
    remove "agent-crystal-seed-cache", base: :temp, recursive: true
  end

  def caveats
    <<~EOS
      Install the hash-verified stable release:
        brew install crimson-knight/agent-crystal/agent-crystal

      A keg built with --HEAD reports a version such as HEAD-<commit>. Replace it with
      the verified release:
        brew uninstall agent-crystal && brew install crimson-knight/agent-crystal/agent-crystal

      Programs start lean: Regex, YAML, text encodings and compression run on Mica,
      and BigInt, BigFloat, BigRational and BigDecimal on Crystal::BigNum (64-bit
      targets; 32-bit targets such as wasm32 use GMP), all written in Crystal, and
      link no C library. Each C library is one flag away; install it before
      building with that flag:
        -Duse_pcre2          brew install pcre2
        -Duse_libyaml        brew install libyaml
        -Devloop=libevent    brew install libevent
        -Duse_gmp            brew install gmp   (kept for this release only)
      When one is missing, the compiler's link error names the flag and the command.
      On Linux, programs carry no run path. A program that links a Homebrew C library
      (one of these flags, require "openssl", or a shard that links one) finds it at
      run time through the run path you give it, for build, run and spec alike:
        LD_RUN_PATH="#{HOMEBREW_PREFIX}/lib" crystal-alpha build -Duse_pcre2 app.cr

      TLS (HTTP::Client, HTTP::Server#bind_tls, WebSockets), Digest, OAuth and
      OAuth2 run on Beryl, written in Crystal, and link no OpenSSL. A program that
      requires "openssl" itself links the OpenSSL that pkg-config finds as libssl:
      on macOS that is the one Homebrew links into #{HOMEBREW_PREFIX}/lib (openssl@4
      when libpq or another formula installed it; openssl@3 is keg-only). On Linux
      the program records libssl's soname, and the loader looks for it in the
      program's run path, then in the system's folders. To build against openssl@3,
      put it first for pkg-config, the linker and (on Linux) the run path:
        brew install openssl@3
        PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig" \\
        CRYSTAL_LIBRARY_PATH="$(brew --prefix openssl@3)/lib:$(crystal-alpha env CRYSTAL_LIBRARY_PATH)" \\
        LD_RUN_PATH="$(brew --prefix openssl@3)/lib" \\
          crystal-alpha build app.cr
    EOS
  end

  def gc_lib
    libexec/"gc/lib"
  end

  # Builds bdw-gc with `block_size`-byte heap blocks into `prefix`, after its own tests pass.
  def build_collector(block_size, prefix)
    resource("bdw-gc").stage do
      gc_args = %w[
        -Denable_cplusplus=ON
        -Denable_large_config=ON
        -Dwithout_libatomic_ops=OFF
        -Dwith_libatomic_ops=OFF
        -DBUILD_SHARED_LIBS=OFF
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON
        -Dbuild_tests=ON
      ]
      if block_size != 4_096
        gc_args << "-DCMAKE_C_FLAGS=-DHBLKSIZE=#{block_size}"
        gc_args << "-DCMAKE_CXX_FLAGS=-DHBLKSIZE=#{block_size}"
      end

      system "cmake", "-S", ".", "-B", "build",
             *gc_args, *std_cmake_args(install_prefix: prefix),
             "-DBUILD_TESTING=ON" # Pass this *after* `std_cmake_args`
      system "cmake", "--build", "build"
      system "ctest", "--test-dir", "build",
             "--parallel", ENV.make_jobs,
             "--output-on-failure",
             "--repeat", "until-pass:3"
      system "cmake", "--install", "build"
    end
  end

  # Heap block size of the collector in the programs the compiler builds, in bytes.
  # A free block goes back to the operating system only when it covers whole memory
  # pages, and the collector's incremental mode requires the page size to be a
  # multiple of the block size. arm64 macOS has 16 KB pages and gets 8 KB blocks: a
  # pair of free neighbors fills a page, and a small server keeps the 4 KB peak (an
  # Amber app under load peaked at 21.5 MiB with 8 KB blocks, 21.9 MiB with 4 KB
  # and 25.2 MiB with 16 KB). arm64 Linux kernels have 4 KB, 16 KB or 64 KB pages,
  # so it gets the page size of the machine running the build, up to 16 KB. Every
  # other target keeps the collector's 4 KB default, which matches x86_64 pages.
  def gc_heap_block_size
    return 4_096 if Hardware::CPU.arch != :arm64
    return 8_192 if OS.mac?

    Etc.sysconf(Etc::SC_PAGESIZE).clamp(4_096, 16_384)
  end

  # Heap block size of the collector linked into the compiler itself, in bytes. The
  # compiler frees gigabytes between stages, so on arm64 macOS it keeps 16 KB
  # blocks, which return every free block: to the end of IR generation of a
  # 300-model Grant app, 81 to 84 s of collection against 93 s with 8 KB blocks and
  # 120 s with 4 KB. Every other target uses the programs' block size.
  def compiler_gc_heap_block_size
    return 16_384 if Hardware::CPU.arch == :arm64 && OS.mac?

    gc_heap_block_size
  end

  def runtime_library_paths
    list_of_library_paths = runtime_dependencies(read_from_tab: false, undeclared: false)
                            .map { |dependency| dependency.to_formula.opt_lib }
                            .select(&:directory?)
                            .map(&:to_s)
    (list_of_library_paths + [(HOMEBREW_PREFIX/"lib").to_s]).uniq.sort
  end

  # The oldest CPU each bottle serves, as an LLVM CPU name: the M1 core on Apple
  # silicon, Armv8.0-A on arm64 Linux, and the x86-64 baseline on x86_64, below
  # Homebrew's own core2 floor for x86_64 bottles.
  def baseline_cpu
    return "apple-m1" if OS.mac? && Hardware::CPU.arm?

    Hardware::CPU.arm? ? "generic" : "x86-64"
  end

  def read_llvm_config(executable, *arguments)
    output = Utils.safe_popen_read(executable, args: arguments, err: :err)
    odie "#{executable} #{arguments.join(" ")} returned empty stdout: #{output.inspect}" if output.strip.empty?

    output.strip
  end

  def llvm_target_flags
    return [] unless build.bottle?

    Hardware::CPU.arm? ? ["-mcpu=#{baseline_cpu}"] : ["-march=#{baseline_cpu}"]
  end

  def build_collector_with_llvm(llvm, block_size, prefix, cflags_release:, run_tests: false)
    tests_flag = run_tests ? "ON" : "OFF"
    # CMake pastes a flags variable into each compile command, so a flag holding a
    # space, quote or backslash (a profile path under a temporary folder with a space
    # in it) is quoted to stay one argument.
    cflags_release = cflags_release.map do |flag|
      next flag unless flag.match?(/[\s"\\]/)

      escaped = flag.gsub("\\") { "\\\\" }.gsub('"') { '\\"' }
      "\"#{escaped}\""
    end.join(" ")
    resource("bdw-gc").stage do
      gc_args = %W[
        -Denable_cplusplus=ON
        -Denable_large_config=ON
        -Dwithout_libatomic_ops=OFF
        -Dwith_libatomic_ops=OFF
        -DBUILD_SHARED_LIBS=OFF
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON
        -Dbuild_tests=#{tests_flag}
        -DCMAKE_AR=#{llvm.opt_bin}/llvm-ar
        -DCMAKE_RANLIB=#{llvm.opt_bin}/llvm-ranlib
        -DCMAKE_BUILD_TYPE=Release
        -DCMAKE_INSTALL_PREFIX=#{prefix}
        -DCMAKE_INSTALL_LIBDIR=lib
        -DCMAKE_C_FLAGS_RELEASE=#{cflags_release}
        -DCMAKE_CXX_FLAGS_RELEASE=#{cflags_release}
        -DBUILD_TESTING=#{tests_flag}
      ]
      if block_size != 4_096
        gc_args << "-DCMAKE_C_FLAGS=-DHBLKSIZE=#{block_size}"
        gc_args << "-DCMAKE_CXX_FLAGS=-DHBLKSIZE=#{block_size}"
      end
      if OS.mac? && (sdk = MacOS.sdk_path)
        gc_args << "-DCMAKE_FIND_FRAMEWORK=LAST"
        gc_args << "-DCMAKE_OSX_SYSROOT=#{sdk}"
      end

      with_env(CC: (llvm.opt_bin/"clang").to_s, CXX: (llvm.opt_bin/"clang++").to_s) do
        system "cmake", "-S", ".", "-B", "build", *gc_args
        system "cmake", "--build", "build", "-j", ENV.make_jobs.to_s
        if run_tests
          system "ctest", "--test-dir", "build",
                 "--parallel", ENV.make_jobs.to_s,
                 "--output-on-failure",
                 "--no-tests=error"
        end
        system "cmake", "--install", "build"
      end
    end
  end

  def run_parallel_commands(commands)
    max_workers = [ENV.make_jobs.to_i, 1].max
    queue = Queue.new
    commands.each { |command| queue << command }
    failures = []
    failure_lock = Mutex.new

    worker_count = [max_workers, commands.length].min
    workers = Array.new(worker_count) do
      Thread.new do
        loop do
          command = begin
            queue.pop(true)
          rescue ThreadError
            break
          end
          begin
            system(*command)
          rescue => e
            # Record any failure (a failed command or a missing tool) so the other
            # workers drain the queue and every failure is reported together.
            failure_lock.synchronize { failures << "#{command.join(" ")}: #{e.message}" }
          end
        end
      end
    end
    workers.each(&:join)
    odie "parallel compile failed:\n#{failures.join("\n")}" unless failures.empty?
  end

  def write_and_verify_pgo_workload(path)
    source = <<~'CRYSTAL'
      # Pinned PGO training workload for agent-crystal-bin (crystal-alpha).
      # Uses only zero-C-library standard library modules (Mica Regex/YAML, Beryl TLS/Digest,
      # Crystal::BigNum, JSON, HTTP, CSV, URI, HTML, Log, OptionParser) so it compiles cleanly
      # inside Homebrew's build sandbox on macOS arm64, Linux arm64, and Linux x86_64.
      # Exercises macro expansion, generic instantiation, large class/union hierarchies
      # (DispatchPrune and OwnerShapeSharing), serialization, routing, exceptions, fibers,
      # Codegen (crystal), and 8-partition release optimization + name-set/record writes.

      require "big"
      require "base64"
      require "csv"
      require "digest/sha256"
      require "html"
      require "http/client"
      require "http/server"
      require "json"
      require "log"
      require "option_parser"
      require "uri"
      require "uuid"
      require "yaml"

      # Training models, storage, routing and pipeline for the pinned PGO workload.
      module PgoWorkload
        # Access level stored on every generated model.
        enum Role : UInt8
          Admin
          Editor
          Viewer
          Guest
        end

        # Publication state stored on every generated model.
        enum Status : UInt8
          Draft
          Published
          Archived
        end

        # A point in time as seconds from the Unix epoch plus a sub-second part.
        struct Timestamp
          include JSON::Serializable
          include YAML::Serializable

          # The largest sub-second part, one nanosecond short of a whole second.
          MAX_NANOS = 999_999_999_u32

          getter seconds : Int64
          getter nanos : UInt32

          # Raises `ArgumentError` when *nanos* exceeds `MAX_NANOS`.
          def initialize(@seconds : Int64, @nanos : UInt32 = 0_u32)
            after_initialize
          end

          # Applies the same `MAX_NANOS` check to JSON and YAML input.
          protected def after_initialize : Nil
            raise ArgumentError.new("Nanoseconds exceed #{MAX_NANOS}") if @nanos > MAX_NANOS
          end
        end

        # The shared interface of every generated model.
        abstract class Entity
          abstract def entity_id : UInt64
          abstract def summary : String
          abstract def to_row : Array(String)
          abstract def fingerprint : String
        end

        # Generate a realistic fleet of serializable models and polymorphic entities to
        # exercise top-level semantic analysis, macro expansion, union dispatch,
        # DispatchPrune, OwnerShapeSharing, CodeGenVisitor, and 8-partition release emit.
        macro define_models(*names)
          # The last generated ID adds one offset per model. Keep the limit and the
          # factory on the same roster so adding a model updates the bound too.
          MAX_SEED = UInt64::MAX - {{ names.size }}

          # Builds one model per name with IDs from `seed + 1`. Raises `ArgumentError` above `MAX_SEED`.
          def self.build_entities_from_seed(seed : UInt64) : Array(Entity)
            raise ArgumentError.new("Seed exceeds #{MAX_SEED}") if seed > MAX_SEED

            list_of_entities = [] of Entity
            {% for name, idx in names %}
              list_of_entities << {{ name.id }}.new(seed + {{ idx + 1 }}, "{{ name.id.downcase }}-#{seed}")
            {% end %}
            list_of_entities
          end

          {% for name, idx in names %}
            class {{ name.id }} < Entity
              include JSON::Serializable
              include YAML::Serializable

              property id : UInt64
              property title : String
              property status : Status = Status::Draft
              property role : Role = Role::Viewer
              property list_of_tags : Array(String) = [] of String
              property collection_of_metadata : Hash(String, String) = {} of String => String
              property created_at : Timestamp = Timestamp.new({{ idx + 1_i64 }})
              property weight : Float64 = {{ idx + 1 }}.5
              property score : UInt16 = {{ idx * 7 }}_u16

              def initialize(@id : UInt64, @title : String)
              end

              def entity_id : UInt64
                @id
              end

              def summary : String
                "{{ name.id }}(#{@id}:#{@title}:#{@status}:#{@role}:#{@score})"
              end

              def to_row : Array(String)
                ["{{ name.id }}", @id.to_s, @title, @status.to_s, @list_of_tags.join("|")]
              end

              def fingerprint : String
                Digest::SHA256.hexdigest("#{summary}:#{@weight}:#{@created_at.seconds}")
              end

              def format_detail(prefix : String) : String
                "#{prefix}/{{ name.id }}/#{@id}/#{HTML.escape(@title)}/#{@collection_of_metadata.size}"
              end
            end
          {% end %}
        end

        define_models(
          Account, Activity, Address, AlertRule, Announcement, ApiKey, Application,
          Article, Attachment, AuditEntry, Badge, BillingCycle, Bookmark, Campaign,
          Category, ChannelItem, Comment, Contact, Coupon, Customer, Dashboard,
          Deployment, Device, Document, DomainRecord, DraftItem, Endpoint, EventLog,
          ExportJob, FeatureFlag, Feedback, Folder, GroupItem, ImportJob, Incident,
          Integration, Invitation, Invoice, JobRun, LabelItem, LicenseKey, MediaAsset,
          Membership, Message, MetricPoint, Milestone, Notification, Order,
          Organization, Payment, Permission, PlanTier, Policy, Product, Profile,
          Project, Quota, ReleaseNote, Report, Review, RoleBinding, Schedule,
          SearchIndex, SecretRef, SessionToken, Setting, Shipment, Snippet,
          Subscription, TagItem, TaskItem, Team, TemplateItem, Ticket, TokenGrant,
          Topic, UsageRecord, UserRecord, Variant, Webhook
        )

        # Keeps the latest record for each entity ID.
        class Repository(T)
          @collection_of_items = Hash(UInt64, T).new

          def store_entity(entity_record : T) : T
            @collection_of_items[entity_record.entity_id] = entity_record
          end

          def find_entity_by_id(id : UInt64) : T?
            @collection_of_items[id]?
          end

          def select_matching_entities(pattern : Regex) : Array(T)
            list_of_matches = [] of T
            @collection_of_items.each_value do |entity_record|
              list_of_matches << entity_record if pattern.matches?(entity_record.summary)
            end
            list_of_matches
          end

          # The number of distinct entity IDs stored.
          def count : UInt32
            @collection_of_items.size.to_u32
          end

          def list_of_summaries : Array(String)
            @collection_of_items.values.map(&.summary).sort!
          end
        end

        # Runs the first route, in registration order, whose method and pattern match a request.
        # The training router holds a fixed set of 54 routes, so a linear scan is enough.
        class Router
          alias Handler = Proc(HTTP::Server::Context, Hash(String, String), Nil)

          @list_of_routes = [] of Tuple(String, Regex, Handler)

          def register_route(method : String, pattern : Regex, &block : HTTP::Server::Context, Hash(String, String) -> Nil) : Nil
            @list_of_routes << {method, pattern, block}
          end

          def dispatch_request?(context : HTTP::Server::Context) : Bool
            path = context.request.path
            method = context.request.method
            @list_of_routes.each do |route_method, regex, handler|
              next unless route_method == method
              if match = regex.match(path)
                params = {} of String => String
                match.named_captures.each do |key, value|
                  params[key] = value if value
                end
                handler.call(context, params)
                return true
              end
            end
            false
          end
        end

        macro register_crud_routes(router, *names)
          {% for name, idx in names %}
            {{ router }}.register_route("GET", /\A\/v1\/{{ name.id.downcase }}\/(?<id>\d+)\z/) do |context, params|
              if id = params["id"].to_u64?
                entity_record = {{ name.id }}.new(id, "{{ name.id.downcase }}-#{params["id"]}")
                context.response.content_type = "application/json"
                context.response.print(entity_record.to_json)
              else
                context.response.respond_with_status(HTTP::Status::BAD_REQUEST)
              end
            end
            {{ router }}.register_route("POST", /\A\/v1\/{{ name.id.downcase }}\/(?<slug>[a-z0-9-]+)\z/) do |context, params|
              entity_record = {{ name.id }}.new({{ idx + 100 }}_u64, params["slug"])
              context.response.content_type = "application/x-yaml"
              context.response.print(entity_record.to_yaml)
            end
          {% end %}
        end

        private def self.spawn_training_worker(job : String, results : Channel(String | Exception), &compute : -> String) : Nil
          spawn(name: job) do
            outcome = begin
              compute.call
            rescue error : Exception
              error
            end
            results.send(outcome)
          end
        end

        # Runs one training pass and returns its summary line.
        def self.run_pipeline(seed : UInt64) : String
          list_of_entities = build_entities_from_seed(seed)

          account_repo = Repository(Account).new
          order_repo = Repository(Order).new
          product_repo = Repository(Product).new
          invoice_repo = Repository(Invoice).new
          ticket_repo = Repository(Ticket).new

          csv_text = CSV.build do |csv|
            list_of_entities.each do |entity|
              case entity
              when Account
                entity.list_of_tags << "v1" << "release"
                entity.collection_of_metadata["escaped"] = HTML.escape(entity.title)
                account_repo.store_entity(Account.from_json(entity.to_json))
              when Order
                order_repo.store_entity(Order.from_yaml(entity.to_yaml))
              when Product
                product_repo.store_entity(Product.from_json(entity.to_json))
              when Invoice
                invoice_repo.store_entity(Invoice.from_yaml(entity.to_yaml))
              when Ticket
                ticket_repo.store_entity(Ticket.from_json(entity.to_json))
              end
              csv.row(entity.to_row)
            end
          end

          big_value = (BigInt.new(seed + 3) ** 32) + BigInt.new(list_of_entities.size)
          big_dec = BigDecimal.new("12345.6789") * BigDecimal.new(list_of_entities.size)
          uri = URI.parse("https://example.invalid/api/v1/items?q=#{URI.encode_www_form(list_of_entities.first.summary)}")
          tls_context = HTTP::Client::TLSClientContext.new

          router = Router.new
          register_crud_routes(
            router,
            Account, Article, BillingCycle, Campaign, Customer, Deployment, Document,
            EventLog, FeatureFlag, Invoice, JobRun, MediaAsset, Membership, Notification,
            Order, Organization, Payment, Product, Project, Report, SessionToken,
            Subscription, TaskItem, Team, Ticket, UserRecord, Webhook
          )

          # Each worker can finish even if its peer failed and the caller already raised.
          results = Channel(String | Exception).new(2)
          spawn_training_worker("Hash training CSV", results) { Digest::SHA256.hexdigest(csv_text) }
          spawn_training_worker("Encode training URI", results) { Base64.strict_encode(uri.to_s) }
          list_of_parts = Array(String).new(2) do
            result = results.receive
            raise result if result.is_a?(Exception)
            result
          end
          list_of_parts.sort!
          token = UUID.random.to_s
          digests = list_of_entities.map(&.fingerprint).first(4).join(",")
          "#{list_of_parts.join(":")}:#{big_value}:#{big_dec}:#{account_repo.count}:#{order_repo.count}:#{product_repo.count}:#{invoice_repo.count}:#{ticket_repo.count}:#{tls_context.class}:#{token.size}:#{digests.size}"
        end
      end

      {% unless flag?(:workload_spec) %}
        verbose = false
        seed = 42_u64
        seed_error = "Seed must be an integer from 0 through #{PgoWorkload::MAX_SEED}."
        OptionParser.parse do |parser|
          parser.on("-v", "--verbose", "Print verbose summary") { verbose = true }
          parser.missing_option { abort(seed_error, 2) }
          parser.on("-s SEED", "--seed=SEED", "Seed value") do |value|
            parsed_seed = value.to_u64?
            abort(seed_error, 2) unless parsed_seed && parsed_seed <= PgoWorkload::MAX_SEED
            seed = parsed_seed
          end
        end

        output = PgoWorkload.run_pipeline(seed)
        puts output if verbose || ARGV.empty?
      {% end %}
    CRYSTAL
    path.write(source)
    actual = Digest::SHA256.file(path).hexdigest
    return if actual == PGO_WORKLOAD_SHA256

    odie "PGO workload sha256 is #{actual}, expected #{PGO_WORKLOAD_SHA256}"
  end

  # Every platform gets the same wrapper. On Linux it exports no LD_RUN_PATH, so the
  # linker writes no RUNPATH into the programs it builds: a deployed program never
  # searches Homebrew's folders before the system's.
  def install_wrapper(command_name)
    (bin/command_name).write_env_script(libexec/"agent-crystal-bin", { "CRYSTAL_PATH" => "lib:#{pkgshare}/src" })
  end

  def install_completion(shell, source, command_name)
    content = (buildpath/source).read

    case shell
    when "bash"
      completion_dir = bash_completion
      file_name = command_name
      content = content.gsub(/^(complete(?: -o default)? -F _crystal) crystal$/,
                             "\\1 #{command_name}")
    when "zsh"
      completion_dir = zsh_completion
      file_name = "_#{command_name}"
      content = content.sub("#compdef crystal", "#compdef #{command_name}")
                       .sub("compdef _crystal crystal", "compdef _crystal #{command_name}")
    when "fish"
      completion_dir = fish_completion
      file_name = "#{command_name}.fish"
      content = content.gsub("complete -c crystal", "complete -c #{command_name}")
    else
      odie "Unsupported shell completion target: #{shell}"
    end

    (completion_dir/file_name).write content
  end

  test do
    # `brew test` exports LD_RUN_PATH with Homebrew's library folders on Linux. Clear it,
    # so each program below carries only the run path the wrapper and the test give it.
    ENV.delete("LD_RUN_PATH")

    assert_match "Crystal", shell_output("#{bin}/acrystal --version")
    assert_match "Crystal", shell_output("#{bin}/agent-crystal --version")
    assert_match "Crystal", shell_output("#{bin}/crystal-alpha --version")
    assert_equal "42\n", shell_output("#{bin}/acrystal eval 'puts 40 + 2'")
    assert_equal "42\n", shell_output("#{bin}/crystal-alpha eval 'puts 40 + 2'")
    assert_path_exists pkgshare/"macro_run_seed/ecr-process.cr/macro_run"

    # A program built by the installed compiler carries this formula's collector:
    # it loads no shared libgc, and the collector reports the block size chosen
    # for this target. The largest small-object size class is half a block.
    (testpath/"gc_block_size.cr").write <<~CRYSTAL
      list_of_block_sizes = {65_536, 32_768, 16_384, 8_192, 4_096}
      block_size = list_of_block_sizes.find do |candidate|
        LibGC.size(GC.malloc((candidate // 2 - 24).to_u64)) == candidate // 2
      end
      puts "heap block size: \#{block_size}"
    CRYSTAL
    system bin/"crystal-alpha", "build", "gc_block_size.cr", "-o", "gc_block_size"
    list_of_shared_libraries = shell_output(OS.mac? ? "otool -L gc_block_size" : "ldd gc_block_size")
    refute_match(/libgc\b/, list_of_shared_libraries)
    assert_equal "heap block size: #{gc_heap_block_size}\n", shell_output("./gc_block_size")

    # On Linux a default program carries no run path and uses the system's loader, so
    # it loads its libraries from the system's folders only, never from Homebrew's.
    assert_system_loader_only = lambda do |program|
      next unless OS.linux?

      dynamic_section_and_headers = shell_output("readelf -W -d -l #{program}")
      refute_match(/\((?:RPATH|RUNPATH)\)/, dynamic_section_and_headers)
      assert_match %r{\[Requesting program interpreter: /lib(?:64)?/ld-linux-[\w-]+\.so\.\d+\]},
                   dynamic_section_and_headers
    end
    assert_system_loader_only.call("gc_block_size")

    # The compiler's own collector starts its heap with 64 blocks.
    compiler_first_heap_kib = compiler_gc_heap_block_size * 64 / 1024
    assert_match "Grow heap to #{compiler_first_heap_kib} KiB",
                 shell_output("GC_PRINT_STATS=1 #{bin}/crystal-alpha --version 2>&1")

    # Each program below that links a Homebrew C library gives itself Homebrew's
    # library folder as its run path on Linux, the way the caveats show.
    opt_in_run_path = (HOMEBREW_PREFIX/"lib").to_s if OS.linux?

    # Regex and YAML run on the Mica engines by default, so a program links
    # neither PCRE2 nor libyaml. Each C library is one flag away.
    (testpath/"engines.cr").write <<~CRYSTAL
      require "yaml"
      list_of_numbers = "a1b22".scan(/[0-9]+/).map(&.[0])
      puts "\#{Regex::Engine} \#{list_of_numbers.join(",")} \#{YAML.parse("port: 3000")["port"]}"
    CRYSTAL
    library_listing = OS.mac? ? "otool -L" : "ldd"
    system bin/"crystal-alpha", "build", "engines.cr", "-o", "engines_default"
    assert_equal "Regex::MicaEngine 1,22 3000\n", shell_output("./engines_default")
    refute_match(/libpcre|libyaml/, shell_output("#{library_listing} engines_default"))
    assert_system_loader_only.call("engines_default")
    with_env(LD_RUN_PATH: opt_in_run_path) do
      system bin/"crystal-alpha", "build", "-Duse_pcre2", "-Duse_libyaml", "engines.cr", "-o", "engines_c"
    end
    assert_equal "Regex::PCRE2 1,22 3000\n", shell_output("./engines_c")
    list_of_c_libraries = shell_output("#{library_listing} engines_c")
    assert_match(/libpcre2-8/, list_of_c_libraries)
    assert_match(/libyaml/, list_of_c_libraries)

    # The big numbers run on Crystal::BigNum by default and link no GMP;
    # -Duse_gmp links libgmp and gives the same results.
    (testpath/"big_numbers.cr").write <<~CRYSTAL
      require "big"
      puts "\#{BigInt.new(2)**100} \#{BigRational.new(1, 3) + BigRational.new(1, 6)} \#{BigDecimal.new("1.25") * 2} \#{BigFloat.new("1.5") * 2}"
    CRYSTAL
    expected_big_numbers = "1267650600228229401496703205376 1/2 2.5 3.0\n"
    system bin/"crystal-alpha", "build", "big_numbers.cr", "-o", "big_numbers_default"
    assert_equal expected_big_numbers, shell_output("./big_numbers_default")
    refute_match(/libgmp/, shell_output("#{library_listing} big_numbers_default"))
    assert_system_loader_only.call("big_numbers_default")
    with_env(LD_RUN_PATH: opt_in_run_path) do
      system bin/"crystal-alpha", "build", "-Duse_gmp", "big_numbers.cr", "-o", "big_numbers_gmp"
    end
    assert_equal expected_big_numbers, shell_output("./big_numbers_gmp")
    assert_match(/libgmp/, shell_output("#{library_listing} big_numbers_gmp"))

    # Digest, OAuth2 and HTTP TLS run on Beryl, so a default build links no OpenSSL.
    (testpath/"no_openssl.cr").write <<~CRYSTAL
      require "http/server"
      require "http/client"
      require "digest/sha256"
      require "oauth2"
      puts "\#{Digest::SHA256.hexdigest("abc")[0, 16]} \#{HTTP::Client::TLSClientContext}"
    CRYSTAL
    system bin/"crystal-alpha", "build", "no_openssl.cr", "-o", "no_openssl"
    assert_equal "ba7816bf8f01cfea Crystal::Beryl::TLS::Context::Client\n", shell_output("./no_openssl")
    refute_match(/libssl|libcrypto/, shell_output("#{library_listing} no_openssl"))
    assert_system_loader_only.call("no_openssl")

    # A program that requires "openssl" links the OpenSSL the caveats point it at:
    # openssl@3's bindings (LibSSL::OPENSSL_VERSION, the version pkg-config reports)
    # and openssl@3's libssl, at run time too. It makes a TLS context, so the linker
    # keeps libssl as well as libcrypto.
    (testpath/"with_openssl.cr").write <<~CRYSTAL
      require "openssl"
      context = OpenSSL::SSL::Context::Client.new
      puts "\#{LibSSL::OPENSSL_VERSION.split('.').first} \#{OpenSSL::Digest.new("SHA256").update("abc").final.hexstring[0, 16]} \#{context.class}"
    CRYSTAL
    openssl = Formula["openssl@3"]
    default_library_path = shell_output("#{bin}/crystal-alpha env CRYSTAL_LIBRARY_PATH").strip
    with_env(PKG_CONFIG_PATH:      (openssl.opt_lib/"pkgconfig").to_s,
             CRYSTAL_LIBRARY_PATH: "#{openssl.opt_lib}:#{default_library_path}",
             LD_RUN_PATH:          openssl.opt_lib.to_s) do
      system bin/"crystal-alpha", "build", "with_openssl.cr", "-o", "with_openssl"
    end
    assert_equal "3 ba7816bf8f01cfea OpenSSL::SSL::Context::Client\n", shell_output("./with_openssl")
    # macOS records the library's full path. Linux records the soname, and ldd shows
    # where the loader finds it: under openssl@3, through the run path.
    linked_libraries = shell_output("#{library_listing} with_openssl")
    if OS.mac?
      assert_match %r{/opt/openssl@3/lib/libssl\.3\.dylib}, linked_libraries
    else
      assert_match %r{libssl\.so\.3 => \S*openssl@3/\S*libssl\.so\.3}, linked_libraries
    end
  end
end
