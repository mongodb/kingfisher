SHELL := /usr/bin/env bash
.SHELLFLAGS := -eu -o pipefail -c

PROJECT_NAME := kingfisher
ZIG_VERSION ?= 0.15.1
RUST_FUZZ_TOOLCHAIN ?= nightly-2026-10-02
SKIP_TESTS ?= 0
RELEASE_REMOTE ?= origin
export KINGFISHER_RELEASE_VERSION = $(VERSION)
export KINGFISHER_RELEASE_REMOTE = $(RELEASE_REMOTE)

# GNU Make treats the package name as a second goal. Route it through release
# once (including under -j), and reject ambiguous invocations before any action.
RELEASE_PACKAGE := $(filter crates kingfisher-secret-scanner npm,$(MAKECMDGOALS))
ifneq ($(strip $(RELEASE_PACKAGE)),)
  ifeq ($(filter release,$(MAKECMDGOALS)),)
    $(error Use make release crates, make release kingfisher-secret-scanner, or make release npm)
  endif
  ifneq ($(words $(MAKECMDGOALS)),2)
    $(error Select exactly one release package, with no other Make goals)
  endif
  ifneq ($(strip $(VERSION)),)
    $(error Package releases infer committed versions; VERSION is only for a CLI release)
  endif
else
  ifneq ($(filter release,$(MAKECMDGOALS)),)
    ifneq ($(words $(MAKECMDGOALS)),1)
      $(error Use make release VERSION=X.Y.Z or select one supported release package)
    endif
  endif
endif

# Normalize uname once for platform checks (uname reports Darwin on macOS).
OS := $(shell uname -s | tr '[:upper:]' '[:lower:]')
TAR_CMD := tar
ifeq ($(OS),darwin)
  ifneq ($(shell command -v gtar 2>/dev/null),)
    TAR_CMD := gtar
  endif
endif
TAR_OPTS := $(shell if $(TAR_CMD) --help 2>/dev/null | grep -q -- '--no-xattrs'; then echo '--no-xattrs -czf'; else echo '-czf'; fi)

# uname reports MSYS_NT*/MINGW*/CLANG*/UCRT64_NT*/CYGWIN* under Windows POSIX
# shells, including the CLANGARM64 environment required for windows-arm64.
IS_WINDOWS_HOST := 0
ifneq (,$(filter windows_nt msys_nt% mingw% clang% ucrt64_nt% cygwin_nt%,$(OS)))
  IS_WINDOWS_HOST := 1
endif

ifeq ($(OS),darwin)
  export HOMEBREW_NO_INSTALL_CLEANUP=1
  export HOMEBREW_NO_ENV_HINTS=1
  export HOMEBREW_NO_AUTO_UPDATE=1
endif

# Detect host architecture and map to our target suffixes.
UNAME_M := $(shell uname -m)
ifeq ($(UNAME_M),x86_64)
  ARCH := x64
else ifeq ($(UNAME_M),amd64)
  ARCH := x64
else ifeq ($(UNAME_M),arm64)
  ARCH := arm64
else ifeq ($(UNAME_M),aarch64)
  ARCH := arm64
else
  $(error Unsupported architecture: $(UNAME_M))
endif

ARCHIVE_CMD = $(TAR_CMD) $(TAR_OPTS)
SUDO_CMD := $(shell command -v sudo 2>/dev/null)

.PHONY: \
        default help release crates kingfisher-secret-scanner npm create-dockerignore setup-zig \
        ubuntu-x64 ubuntu-arm64 linux-x64 linux-arm64 linux linux-all \
        setup-darwin darwin-arm64 darwin-x64 darwin-dev darwin darwin-all \
        require-windows-host windows-x64 windows-arm64 windows-test-x64 windows-test-arm64 windows-test windows \
        all list-archives prepare-release-notices check-docker check-rust clean tests audit-deps fuzz \
        dockerfile docs-build docs-serve docs-clean notices check-notices yaml-fmt

default: help

help:
	@echo "Available targets:"
	@echo "  release            CLI release: make release VERSION=X.Y.Z (RELEASE_REMOTE=origin)"
	@echo "  release crates     Publish pending crates.io versions from committed manifests"
	@echo "  release kingfisher-secret-scanner  Publish the prepared Python SDK version"
	@echo "  release npm        Tag the prepared Node SDK version for CI publication (npm approval required)"
	@echo "  linux              Build Linux archive for current host arch via Docker"
	@echo "  linux-x64          Build Linux x64 archive via Docker (SKIP_TESTS=1 to skip tests)"
	@echo "  linux-arm64        Build Linux arm64 archive via Docker (SKIP_TESTS=1 to skip tests)"
	@echo "  linux-all          Build Linux x64 and arm64 archives via Docker"
	@echo "  ubuntu-x64         Build Linux x64 archive with Zig on Ubuntu"
	@echo "  ubuntu-arm64       Build Linux arm64 archive with Zig on Ubuntu"
	@echo "  darwin             Build macOS archive for current host arch"
	@echo "  darwin-x64         Build macOS x64 archive"
	@echo "  darwin-arm64       Build macOS arm64 archive"
	@echo "  darwin-all         Build macOS x64 and arm64 archives"
	@echo "  darwin-dev         Build a macOS arm64 dev binary"
	@echo "  windows-x64        Build Windows x64 archive from MSYS2"
	@echo "  windows-arm64      Build Windows arm64 archive from MSYS2"
	@echo "  windows            Build Windows x64 and arm64 archives"
	@echo "  windows-test       Test Windows x64 and arm64 targets from MSYS2"
	@echo "  all                Build Linux and macOS multi-arch archives"
	@echo "  list-archives      Print built tgz/zip archives"
	@echo "  create-dockerignore"
	@echo "  dockerfile         Build Docker images"
	@echo "  tests              Run cargo-nextest when available, otherwise cargo test"
	@echo "  audit-deps         Run cargo-audit to report vulnerable dependencies"
	@echo "  fuzz               Run fuzz targets (FUZZ_SECONDS=N to control duration, default 60s)"
	@echo "  docs-build         Build the documentation site"
	@echo "  docs-serve         Serve the documentation site locally"
	@echo "  notices            Regenerate exact workspace/all-feature third-party notices"
	@echo "  check-notices      Verify dependency coverage, license text, and provenance"
	@echo "  yaml-fmt           Format all built-in YAML rule files with prettier"
	@echo "  clean              Remove build artifacts"

release:
ifeq ($(strip $(RELEASE_PACKAGE)),)
	@python3 scripts/release.py --version "$$KINGFISHER_RELEASE_VERSION" --remote "$$KINGFISHER_RELEASE_REMOTE"
else
	@python3 scripts/release-packages.py $(RELEASE_PACKAGE) --remote "$$KINGFISHER_RELEASE_REMOTE"
endif

crates kingfisher-secret-scanner npm: release
	@:

create-dockerignore:
	@printf '%s\n' target/ .git/ .vscode/ bin/ > .dockerignore

DARWIN_FEATURES := system-alloc
DARWIN_RELEASE_PGO ?= 0
DARWIN_RELEASE_LINKER_ICF := $(if $(filter undefined,$(origin DARWIN_RELEASE_LINKER_ICF)),$(if $(filter undefined,$(origin RELEASE_LINKER_ICF)),1,$(RELEASE_LINKER_ICF)),$(DARWIN_RELEASE_LINKER_ICF))
LINUX_RELEASE_OPT_LEVEL ?=
LINUX_RELEASE_LINKER_ICF := $(if $(filter undefined,$(origin LINUX_RELEASE_LINKER_ICF)),$(if $(filter undefined,$(origin RELEASE_LINKER_ICF)),1,$(RELEASE_LINKER_ICF)),$(LINUX_RELEASE_LINKER_ICF))
LINUX_STRIP_RUST_EH ?= 1
WINDOWS_RELEASE_LINKER_ICF := $(if $(filter undefined,$(origin WINDOWS_RELEASE_LINKER_ICF)),$(if $(filter undefined,$(origin RELEASE_LINKER_ICF)),1,$(RELEASE_LINKER_ICF)),$(WINDOWS_RELEASE_LINKER_ICF))
RELEASE_LINKER_ICF ?= 0
RELEASE_ICF_FLAGS := -C link-arg=-fuse-ld=lld -C link-arg=-Wl,--icf=safe

prepare-release-notices:
	@mkdir -p target/release/notices
	@cp LICENSE target/release/notices/LICENSE
	@cp NOTICE target/release/notices/NOTICE
	@cp third-party/cli/THIRD_PARTY_NOTICES target/release/notices/THIRD_PARTY_NOTICES
	@cp third-party/kingfisher-vectorscan/NOTICE target/release/notices/kingfisher-vectorscan-NOTICE


setup-zig:
	@install_manual_zig() { \
	  arch=$$(uname -m); \
	  case "$$arch" in \
	    x86_64)   arch_tag=x86_64 ;; \
	    aarch64|arm64) arch_tag=aarch64 ;; \
	    *) echo "Unsupported architecture: $$arch"; exit 1 ;; \
	  esac; \
	  url_new="https://ziglang.org/download/$(ZIG_VERSION)/zig-$${arch_tag}-linux-$(ZIG_VERSION).tar.xz"; \
	  url_old="https://ziglang.org/download/$(ZIG_VERSION)/zig-linux-$${arch_tag}-$(ZIG_VERSION).tar.xz"; \
	  if ! curl -fL --retry 3 --retry-delay 2 -o /tmp/zig.tar.xz "$$url_new"; then \
	    echo "↩️  New Zig filename pattern failed, trying legacy pattern"; \
	    curl -fL --retry 3 --retry-delay 2 -o /tmp/zig.tar.xz "$$url_old"; \
	  fi; \
	  xz -t /tmp/zig.tar.xz >/dev/null 2>&1 || { \
	    echo "Downloaded Zig archive is invalid (not a tar.xz)."; \
	    ls -lh /tmp/zig.tar.xz || true; \
	    exit 1; \
	  }; \
	  tar -C /tmp -xf /tmp/zig.tar.xz; \
	  tar -tf /tmp/zig.tar.xz > /tmp/zig-contents.txt; \
	  IFS=/ read -r zig_dir _ < /tmp/zig-contents.txt; \
	  [ -n "$$zig_dir" ] || { echo "Could not determine Zig extract directory"; exit 1; }; \
	  $(SUDO_CMD) rm -rf /opt/zig; \
	  $(SUDO_CMD) mv "/tmp/$${zig_dir}" /opt/zig; \
	  $(SUDO_CMD) ln -sf /opt/zig/zig /usr/local/bin/zig; \
	  echo "✓ Zig $(ZIG_VERSION) installed to /usr/local/bin/zig"; \
	}; \
	installed_zig=$$(zig version 2>/dev/null || true); \
	if [ "$$installed_zig" = "$(ZIG_VERSION)" ]; then \
	  echo "✓ Zig $(ZIG_VERSION) already installed"; \
	else \
	  echo "⬇️  Installing Zig $(ZIG_VERSION) …"; \
	  if $(SUDO_CMD) apt-get update -qq && \
	     $(SUDO_CMD) apt-get install -y --no-install-recommends zig 2>/dev/null ; then \
	    apt_zig=$$(zig version 2>/dev/null || true); \
	    if [ "$$apt_zig" = "$(ZIG_VERSION)" ]; then \
	      echo "✓ Zig $(ZIG_VERSION) installed via apt"; \
	    else \
	      echo "⚠️  apt installed Zig '$$apt_zig' (need $(ZIG_VERSION)) – falling back to manual install"; \
	      install_manual_zig; \
	    fi; \
	  else \
	    echo "⚠️  Package 'zig' not in apt repos – falling back to manual install"; \
	    install_manual_zig; \
	  fi; \
	fi

	@if [ -f "$$HOME/.cargo/env" ]; then . $$HOME/.cargo/env; fi && \
	(cargo zigbuild --help >/dev/null 2>&1 || { \
		echo "⬇️  Installing cargo-zigbuild …"; \
		cargo install --locked cargo-zigbuild; \
	})


# =============  BAREMETAL BUILDS (Check Rust first, install if missing)  =============
#

# Target-specific values let both architectures share the same build recipes.
ubuntu-x64 darwin-x64 linux-x64: BUILD_ARCH := x64
ubuntu-arm64 darwin-arm64 linux-arm64: BUILD_ARCH := arm64
ubuntu-x64 linux-x64: BUILD_TARGET := x86_64-unknown-linux-musl
ubuntu-arm64 linux-arm64: BUILD_TARGET := aarch64-unknown-linux-musl
darwin-x64: BUILD_TARGET := x86_64-apple-darwin
darwin-arm64: BUILD_TARGET := aarch64-apple-darwin
linux-x64: DOCKER_PLATFORM := linux/amd64
linux-arm64: DOCKER_PLATFORM := linux/arm64

# Zig uses libc++; the prebuilt musl Vectorscan archives use GCC libstdc++.
# Keep source builds for Zig so the C++ ABI matches its toolchain.
# Native static Linux builds via Zig (Ubuntu).
ubuntu-x64 ubuntu-arm64: setup-zig prepare-release-notices   # ensures Zig & cargo-zigbuild exist
	@echo "Checking Rust toolchain…"
	@$(MAKE) check-rust || { \
            echo "🦀  Installing Rust 1.99.0 …"; \
	    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y; \
	    . $$HOME/.cargo/env; \
            rustup toolchain install 1.99.0; \
            rustup default 1.99.0; \
	}

	@echo "📦  Installing build dependencies (musl, cmake, etc.)…"
	@$(SUDO_CMD) DEBIAN_FRONTEND=noninteractive apt-get update -qq
	@$(SUDO_CMD) DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
	    build-essential musl-tools musl-dev cmake pkg-config \
	    zlib1g-dev libbz2-dev liblzma-dev libboost-all-dev \
	    patch perl ragel

	@echo "🔨  Building $(PROJECT_NAME) for $(BUILD_TARGET) …"
	@. $$HOME/.cargo/env && \
	    rustup target add $(BUILD_TARGET) && \
	    cargo fetch --locked --target $(BUILD_TARGET) && \
	    export PKG_CONFIG_ALLOW_CROSS=1 VECTORSCAN_BUILD_FROM_SOURCE=1 && \
	    export CFLAGS="-fno-asynchronous-unwind-tables -fno-unwind-tables $${CFLAGS:-}" && \
	    cargo_home="$${CARGO_HOME:-$$HOME/.cargo}" && \
	    rust_sysroot="$$(rustc --print sysroot)" && \
	    us="$$(printf '\037')" && \
	    if [ -n "$${CARGO_ENCODED_RUSTFLAGS:-}" ]; then \
	        encoded_rustflags="$$CARGO_ENCODED_RUSTFLAGS"; \
	    else \
	        encoded_rustflags=""; \
	        for flag in $${RUSTFLAGS:-}; do \
	            encoded_rustflags="$${encoded_rustflags:+$${encoded_rustflags}$${us}}$${flag}"; \
	        done; \
	    fi && \
	    append_rustflag() { encoded_rustflags="$${encoded_rustflags:+$${encoded_rustflags}$${us}}$$1"; } && \
	    append_rustflag "-Cforce-unwind-tables=no" && \
	    append_rustflag "-Clink-arg=-Wl,-z,noseparate-code" && \
	    append_rustflag "--remap-path-prefix=$$(pwd)=." && \
	    append_rustflag "--remap-path-prefix=$$cargo_home=/cargo" && \
	    for registry in "$$cargo_home"/registry/src/index.crates.io-*; do \
	        if [ -d "$$registry" ]; then \
	            append_rustflag "--remap-path-prefix=$$registry=/cargo"; \
	        fi; \
	    done && \
	    append_rustflag "--remap-path-prefix=$$rust_sysroot/lib/rustlib/src/rust=/rust" && \
	    export CARGO_ENCODED_RUSTFLAGS="$$encoded_rustflags" && \
	    unset RUSTFLAGS && \
	    cargo zigbuild --release --target $(BUILD_TARGET)

	@echo "🗜️   Packaging archive …"
	@cd target/$(BUILD_TARGET)/release && \
	    find ./$(PROJECT_NAME) -type f -executable -exec sha256sum {} \; > CHECKSUM.txt
	@mkdir -p target/release
	@cp target/$(BUILD_TARGET)/release/$(PROJECT_NAME) target/release/
	@cp target/$(BUILD_TARGET)/release/CHECKSUM.txt target/release/CHECKSUM-linux-$(BUILD_ARCH).txt
	@cd target/release && \
	    rm -rf $(PROJECT_NAME)-linux-$(BUILD_ARCH).tgz && \
	    $(ARCHIVE_CMD) $(PROJECT_NAME)-linux-$(BUILD_ARCH).tgz $(PROJECT_NAME) CHECKSUM-linux-$(BUILD_ARCH).txt notices && \
	    sha256sum $(PROJECT_NAME)-linux-$(BUILD_ARCH).tgz >> CHECKSUM-linux-$(BUILD_ARCH).txt

	$(MAKE) list-archives

# Installing a missing prerequisite can otherwise upgrade installed dependents such as Rust.
setup-darwin:
	@echo "Checking Rust for macOS builds..."
	@$(MAKE) check-rust || ( \
		echo "Rust not found or out-of-date. Installing via Homebrew..." && \
		brew install rust && $(MAKE) check-rust \
	)
	@set -- cmake pkg-config; \
	if [ "$${VECTORSCAN_BUILD_FROM_SOURCE:-0}" = "1" ]; then set -- "$$@" boost ragel; fi; \
	for formula do \
		if ! brew list --formula --versions "$$formula" >/dev/null 2>&1; then \
			HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK=1 brew install "$$formula" || exit $$?; \
		fi; \
	done

darwin-arm64 darwin-x64: setup-darwin prepare-release-notices
	@rustup target add $(BUILD_TARGET)
	@if [ "$(DARWIN_RELEASE_PGO)" = "1" ]; then \
	    rustup component add llvm-tools; \
	    python3 scripts/build-macos-release.py $(if $(filter 0,$(DARWIN_RELEASE_LINKER_ICF)),--no-icf) --target $(BUILD_TARGET) --features $(DARWIN_FEATURES) --target-dir target; \
	else \
	    python3 scripts/build-macos-release.py --no-pgo $(if $(filter 0,$(DARWIN_RELEASE_LINKER_ICF)),--no-icf) --target $(BUILD_TARGET) --features $(DARWIN_FEATURES) --target-dir target; \
	fi
	@cd target/$(BUILD_TARGET)/release && \
		find ./$(PROJECT_NAME) -type f -not -name "*.d" -not -name "*.rlib" -exec shasum -a 256 {} \; > CHECKSUM.txt
	@mkdir -p target/release
	@cp target/$(BUILD_TARGET)/release/$(PROJECT_NAME) target/release/
	@cp target/$(BUILD_TARGET)/release/CHECKSUM.txt target/release/CHECKSUM-darwin-$(BUILD_ARCH).txt
	@cd target/release && \
	    rm -rf $(PROJECT_NAME)-darwin-$(BUILD_ARCH).tgz && \
		$(ARCHIVE_CMD) $(PROJECT_NAME)-darwin-$(BUILD_ARCH).tgz $(PROJECT_NAME) CHECKSUM-darwin-$(BUILD_ARCH).txt notices && \
		if [ -f $(PROJECT_NAME)-darwin-$(BUILD_ARCH).tgz ]; then \
		  shasum -a 256 $(PROJECT_NAME)-darwin-$(BUILD_ARCH).tgz >> CHECKSUM-darwin-$(BUILD_ARCH).txt; \
		fi
	$(MAKE) list-archives

darwin-dev:
	cargo build --profile=dev --target aarch64-apple-darwin --no-default-features --features $(DARWIN_FEATURES)

require-windows-host:
ifeq ($(IS_WINDOWS_HOST),1)
	@echo "Detected Windows host."
else
	$(error "This target can only run on Windows.")
endif

# Keep CMake/Python for other native dependencies (including AWS-LC).
# AWS-LC consumers without prebuilt-nasm also need NASM on Windows x64.
# Install Vectorscan source dependencies only when explicitly requested.
# Scope MinGW compilers to the target; host build dependencies can use MSVC.
# Native Cargo needs Windows library paths. Prevent MSYS2 from interpreting the
# unit-separated flags or rewriting the virtual /cargo and /rust remap targets.
# Windows x64 build path for MSYS2/MinGW (GNU toolchain + published Vectorscan archive)
windows-x64: require-windows-host prepare-release-notices
	@bash -eu -o pipefail -c '\
	  command -v pacman >/dev/null 2>&1 || { \
	    echo "MSYS2 pacman not found. Run this target from an MSYS2 MinGW64 shell."; \
	    exit 1; \
	  }; \
	  case "$${MSYSTEM:-}" in \
	    MINGW64) ;; \
	    MSYS) \
	      echo "MSYSTEM=MSYS detected; continuing with /mingw64 toolchain for testing."; \
	      export PATH=/mingw64/bin:$$PATH; \
	      ;; \
	    *) \
	      echo "MSYSTEM=$${MSYSTEM:-unset}. Continuing by forcing /mingw64 toolchain path."; \
	      export PATH=/mingw64/bin:$$PATH; \
	      ;; \
	  esac; \
	  echo "Ensuring MinGW build dependencies are installed..."; \
	  pacman --noconfirm --needed -S \
	    mingw-w64-x86_64-toolchain \
	    mingw-w64-x86_64-cmake \
	    mingw-w64-x86_64-lld \
	    mingw-w64-x86_64-nasm \
	    mingw-w64-x86_64-pkgconf \
	    mingw-w64-x86_64-zlib \
	    mingw-w64-x86_64-python \
	    git make zip curl; \
	  if [ "$${VECTORSCAN_BUILD_FROM_SOURCE:-0}" = "1" ]; then \
	    pacman --noconfirm --needed -S \
	      mingw-w64-x86_64-boost mingw-w64-x86_64-ragel mingw-w64-x86_64-pcre2; \
	  fi; \
	  repo_root="$$(pwd)"; \
	  if ! command -v rustup >/dev/null 2>&1 && ! command -v rustup.exe >/dev/null 2>&1; then \
	    cargo_home_candidate=""; \
	    if [ -n "$${USERPROFILE:-}" ]; then \
	      cargo_home_candidate="$$(cygpath -u "$${USERPROFILE}")/.cargo/bin"; \
	    elif [ -n "$${HOMEDRIVE:-}" ] && [ -n "$${HOMEPATH:-}" ]; then \
	      cargo_home_candidate="$$(cygpath -u "$${HOMEDRIVE}$${HOMEPATH}")/.cargo/bin"; \
	    fi; \
	    if [ -n "$$cargo_home_candidate" ] && [ -d "$$cargo_home_candidate" ]; then \
	      echo "Adding Rust toolchain path: $$cargo_home_candidate"; \
	      export PATH="$$cargo_home_candidate:$$PATH"; \
	    fi; \
	  fi; \
	  if command -v rustup >/dev/null 2>&1; then \
	    RUSTUP_BIN=rustup; \
	  elif command -v rustup.exe >/dev/null 2>&1; then \
	    RUSTUP_BIN=rustup.exe; \
	  else \
	    echo "rustup not found. Install Rust via rustup and ensure ~/.cargo/bin is on PATH."; \
	    exit 1; \
	  fi; \
	  if command -v cargo >/dev/null 2>&1; then \
	    CARGO_BIN=cargo; \
	  elif command -v cargo.exe >/dev/null 2>&1; then \
	    CARGO_BIN=cargo.exe; \
	  else \
	    echo "cargo not found. Install Rust via rustup and ensure ~/.cargo/bin is on PATH."; \
	    exit 1; \
	  fi; \
	  cd "$$repo_root"; \
	  export CC_x86_64_pc_windows_gnu=gcc CXX_x86_64_pc_windows_gnu=g++; \
	  export CMAKE_GENERATOR="MinGW Makefiles"; \
	  export LIBRARY_PATH="/mingw64/lib:$${LIBRARY_PATH:-}"; \
	  export CPATH="/mingw64/include:$${CPATH:-}"; \
	  libgcc_dir=""; \
	  if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then \
	    libgcc_a_path="$$(x86_64-w64-mingw32-gcc -print-libgcc-file-name 2>/dev/null | tr -d "\r" || true)"; \
	    if [ -n "$$libgcc_a_path" ] && [ -f "$$libgcc_a_path" ]; then \
	      libgcc_dir="$$(dirname "$$libgcc_a_path")"; \
	      echo "Using libgcc from $$libgcc_dir"; \
	    fi; \
	  fi; \
	  echo "Using the published Vectorscan archive unless source build is requested."; \
	  "$$RUSTUP_BIN" target add x86_64-pc-windows-gnu; \
	  if [ "$${WINDOWS_ONLY_DEPS:-0}" = "1" ]; then \
	    echo "WINDOWS_ONLY_DEPS=1 set; skipping cargo build and packaging."; \
	    exit 0; \
	  fi; \
	  if [ "$${MSYS2_ENV_CONV_EXCL:-}" != "*" ]; then \
	    export MSYS2_ENV_CONV_EXCL="$${MSYS2_ENV_CONV_EXCL:+$${MSYS2_ENV_CONV_EXCL};}CARGO_ENCODED_RUSTFLAGS"; \
	  fi; \
	  "$$CARGO_BIN" fetch --locked --target x86_64-pc-windows-gnu; \
	  us="$$(printf "\037")"; \
	  if [ -n "$${CARGO_ENCODED_RUSTFLAGS:-}" ]; then \
	    encoded_rustflags="$$CARGO_ENCODED_RUSTFLAGS"; \
	  else \
	    encoded_rustflags=""; \
	    for flag in $${RUSTFLAGS:-}; do \
	      encoded_rustflags="$${encoded_rustflags:+$${encoded_rustflags}$${us}}$${flag}"; \
	    done; \
	  fi; \
	  append_rustflag() { encoded_rustflags="$${encoded_rustflags:+$${encoded_rustflags}$${us}}$$1"; }; \
	  append_rustflag "-Lnative=$$(cygpath -m /mingw64/lib)"; \
	  if [ -n "$$libgcc_dir" ]; then \
	    append_rustflag "-Lnative=$$(cygpath -m "$$libgcc_dir")"; \
	  fi; \
	  append_rustflag "-Ctarget-feature=+crt-static"; \
	  append_rustflag "-Clink-arg=-static"; \
	  cargo_home_unix="$${CARGO_HOME:-}"; \
	  if [ -z "$$cargo_home_unix" ] && [ -n "$${USERPROFILE:-}" ]; then \
	    cargo_home_unix="$$(cygpath -u "$${USERPROFILE}")/.cargo"; \
	  elif [ -n "$$cargo_home_unix" ]; then \
	    cargo_home_unix="$$(cygpath -u "$$cargo_home_unix")"; \
	  fi; \
	  win_repo_root="$$(cygpath -w "$$repo_root")"; \
	  append_rustflag "--remap-path-prefix=$$win_repo_root=."; \
	  if [ -n "$$cargo_home_unix" ]; then \
	    append_rustflag "--remap-path-prefix=$$(cygpath -w "$$cargo_home_unix")=/cargo"; \
	    for registry in "$$cargo_home_unix"/registry/src/index.crates.io-*; do \
	      if [ -d "$$registry" ]; then \
	        append_rustflag "--remap-path-prefix=$$(cygpath -w "$$registry")=/cargo"; \
	      fi; \
	    done; \
	  fi; \
	  if rust_sysroot="$$(rustc --print sysroot 2>/dev/null || rustc.exe --print sysroot 2>/dev/null || true)"; [ -n "$$rust_sysroot" ]; then \
	    rust_sysroot="$$(printf "%s" "$$rust_sysroot" | tr -d "\r")"; \
	    append_rustflag "--remap-path-prefix=$$rust_sysroot\\lib\\rustlib\\src\\rust=/rust"; \
	  fi; \
	  export CARGO_ENCODED_RUSTFLAGS="$$encoded_rustflags"; \
	  unset RUSTFLAGS; \
	  if [ "$(WINDOWS_RELEASE_LINKER_ICF)" = "1" ]; then \
	    "$$CARGO_BIN" rustc --locked --release --target x86_64-pc-windows-gnu --bin $(PROJECT_NAME) -- $(RELEASE_ICF_FLAGS); \
	  else \
	    "$$CARGO_BIN" build --release --target x86_64-pc-windows-gnu --locked; \
	  fi; \
	  mkdir -p target/release; \
	  cp target/x86_64-pc-windows-gnu/release/$(PROJECT_NAME).exe target/release/$(PROJECT_NAME).exe; \
	  cd target/release; \
	  sha256sum $(PROJECT_NAME).exe > CHECKSUM-windows-x64.txt; \
	  rm -f $(PROJECT_NAME)-windows-x64.zip; \
	  zip -q -r $(PROJECT_NAME)-windows-x64.zip $(PROJECT_NAME).exe CHECKSUM-windows-x64.txt notices; \
	  sha256sum $(PROJECT_NAME)-windows-x64.zip >> CHECKSUM-windows-x64.txt; \
	  echo "Built binary: target/release/$(PROJECT_NAME).exe"; \
	  echo "Built archive: target/release/$(PROJECT_NAME)-windows-x64.zip"; \
	'

# Windows ARM64 build path for MSYS2/clangarm64 (GNU/LLVM MinGW)
windows-arm64: require-windows-host prepare-release-notices
	@bash -eu -o pipefail -c '\
	  command -v pacman >/dev/null 2>&1 || { \
	    echo "MSYS2 pacman not found. Run this target from an MSYS2 shell."; \
	    exit 1; \
	  }; \
	  case "$${MSYSTEM:-}" in \
	    CLANGARM64) ;; \
	    MINGW64|MSYS) \
	      echo "MSYSTEM=$${MSYSTEM:-unset} detected; using /clangarm64 cross toolchain for ARM64."; \
	      export PATH=/clangarm64/bin:$$PATH; \
	      ;; \
	    *) \
	      echo "MSYSTEM=$${MSYSTEM:-unset}. Continuing by forcing /clangarm64 toolchain path."; \
	      export PATH=/clangarm64/bin:$$PATH; \
	      ;; \
	  esac; \
	  echo "Ensuring ARM64 MinGW/clang dependencies are installed..."; \
	  pacman --noconfirm --needed -S \
	    mingw-w64-clang-aarch64-toolchain \
	    mingw-w64-clang-aarch64-cmake \
	    mingw-w64-clang-aarch64-pkgconf \
	    mingw-w64-clang-aarch64-zlib \
	    mingw-w64-clang-aarch64-python \
	    git make zip curl; \
	  if [ "$${VECTORSCAN_BUILD_FROM_SOURCE:-0}" = "1" ]; then \
	    pacman --noconfirm --needed -S \
	      mingw-w64-clang-aarch64-boost mingw-w64-clang-aarch64-ragel mingw-w64-clang-aarch64-pcre2; \
	  fi; \
	  repo_root="$$(pwd)"; \
	  if ! command -v rustup >/dev/null 2>&1 && ! command -v rustup.exe >/dev/null 2>&1; then \
	    cargo_home_candidate=""; \
	    if [ -n "$${USERPROFILE:-}" ]; then \
	      cargo_home_candidate="$$(cygpath -u "$${USERPROFILE}")/.cargo/bin"; \
	    elif [ -n "$${HOMEDRIVE:-}" ] && [ -n "$${HOMEPATH:-}" ]; then \
	      cargo_home_candidate="$$(cygpath -u "$${HOMEDRIVE}$${HOMEPATH}")/.cargo/bin"; \
	    fi; \
	    if [ -n "$$cargo_home_candidate" ] && [ -d "$$cargo_home_candidate" ]; then \
	      echo "Adding Rust toolchain path: $$cargo_home_candidate"; \
	      export PATH="$$cargo_home_candidate:$$PATH"; \
	    fi; \
	  fi; \
	  if command -v rustup >/dev/null 2>&1; then \
	    RUSTUP_BIN=rustup; \
	  elif command -v rustup.exe >/dev/null 2>&1; then \
	    RUSTUP_BIN=rustup.exe; \
	  else \
	    echo "rustup not found. Install Rust via rustup and ensure ~/.cargo/bin is on PATH."; \
	    exit 1; \
	  fi; \
	  if command -v cargo >/dev/null 2>&1; then \
	    CARGO_BIN=cargo; \
	  elif command -v cargo.exe >/dev/null 2>&1; then \
	    CARGO_BIN=cargo.exe; \
	  else \
	    echo "cargo not found. Install Rust via rustup and ensure ~/.cargo/bin is on PATH."; \
	    exit 1; \
	  fi; \
	  cd "$$repo_root"; \
	  export CC_aarch64_pc_windows_gnullvm=clang CXX_aarch64_pc_windows_gnullvm=clang++; \
	  export CMAKE_GENERATOR="MinGW Makefiles"; \
	  export LIBRARY_PATH="/clangarm64/lib:$${LIBRARY_PATH:-}"; \
	  export CPATH="/clangarm64/include:$${CPATH:-}"; \
	  echo "Using the published Vectorscan archive unless source build is requested."; \
	  "$$RUSTUP_BIN" target add aarch64-pc-windows-gnullvm; \
	  if [ "$${WINDOWS_ONLY_DEPS:-0}" = "1" ]; then \
	    echo "WINDOWS_ONLY_DEPS=1 set; skipping cargo build and packaging."; \
	    exit 0; \
	  fi; \
	  if [ "$${MSYS2_ENV_CONV_EXCL:-}" != "*" ]; then \
	    export MSYS2_ENV_CONV_EXCL="$${MSYS2_ENV_CONV_EXCL:+$${MSYS2_ENV_CONV_EXCL};}CARGO_ENCODED_RUSTFLAGS"; \
	  fi; \
	  "$$CARGO_BIN" fetch --locked --target aarch64-pc-windows-gnullvm; \
	  us="$$(printf "\037")"; \
	  if [ -n "$${CARGO_ENCODED_RUSTFLAGS:-}" ]; then \
	    encoded_rustflags="$$CARGO_ENCODED_RUSTFLAGS"; \
	  else \
	    encoded_rustflags=""; \
	    for flag in $${RUSTFLAGS:-}; do \
	      encoded_rustflags="$${encoded_rustflags:+$${encoded_rustflags}$${us}}$${flag}"; \
	    done; \
	  fi; \
	  append_rustflag() { encoded_rustflags="$${encoded_rustflags:+$${encoded_rustflags}$${us}}$$1"; }; \
	  append_rustflag "-Lnative=$$(cygpath -m /clangarm64/lib)"; \
	  append_rustflag "-Ctarget-feature=+crt-static"; \
	  append_rustflag "-Clink-arg=-static"; \
	  cargo_home_unix="$${CARGO_HOME:-}"; \
	  if [ -z "$$cargo_home_unix" ] && [ -n "$${USERPROFILE:-}" ]; then \
	    cargo_home_unix="$$(cygpath -u "$${USERPROFILE}")/.cargo"; \
	  elif [ -n "$$cargo_home_unix" ]; then \
	    cargo_home_unix="$$(cygpath -u "$$cargo_home_unix")"; \
	  fi; \
	  win_repo_root="$$(cygpath -w "$$repo_root")"; \
	  append_rustflag "--remap-path-prefix=$$win_repo_root=."; \
	  if [ -n "$$cargo_home_unix" ]; then \
	    append_rustflag "--remap-path-prefix=$$(cygpath -w "$$cargo_home_unix")=/cargo"; \
	    for registry in "$$cargo_home_unix"/registry/src/index.crates.io-*; do \
	      if [ -d "$$registry" ]; then \
	        append_rustflag "--remap-path-prefix=$$(cygpath -w "$$registry")=/cargo"; \
	      fi; \
	    done; \
	  fi; \
	  if rust_sysroot="$$(rustc --print sysroot 2>/dev/null || rustc.exe --print sysroot 2>/dev/null || true)"; [ -n "$$rust_sysroot" ]; then \
	    rust_sysroot="$$(printf "%s" "$$rust_sysroot" | tr -d "\r")"; \
	    append_rustflag "--remap-path-prefix=$$rust_sysroot\\lib\\rustlib\\src\\rust=/rust"; \
	  fi; \
	  export CARGO_ENCODED_RUSTFLAGS="$$encoded_rustflags"; \
	  unset RUSTFLAGS; \
	  if [ "$(WINDOWS_RELEASE_LINKER_ICF)" = "1" ]; then \
	    "$$CARGO_BIN" rustc --locked --release --target aarch64-pc-windows-gnullvm --bin $(PROJECT_NAME) -- $(RELEASE_ICF_FLAGS); \
	  else \
	    "$$CARGO_BIN" build --release --target aarch64-pc-windows-gnullvm --locked; \
	  fi; \
	  mkdir -p target/release; \
	  cp target/aarch64-pc-windows-gnullvm/release/$(PROJECT_NAME).exe target/release/$(PROJECT_NAME).exe; \
	  cd target/release; \
	  sha256sum $(PROJECT_NAME).exe > CHECKSUM-windows-arm64.txt; \
	  rm -f $(PROJECT_NAME)-windows-arm64.zip; \
	  zip -q -r $(PROJECT_NAME)-windows-arm64.zip $(PROJECT_NAME).exe CHECKSUM-windows-arm64.txt notices; \
	  sha256sum $(PROJECT_NAME)-windows-arm64.zip >> CHECKSUM-windows-arm64.txt; \
	  echo "Built binary: target/release/$(PROJECT_NAME).exe"; \
	  echo "Built archive: target/release/$(PROJECT_NAME)-windows-arm64.zip"; \
	'

# MSYS2's shared /tmp permits other users to replace cache fixtures. Native tests
# use the protected user temporary directory so cache trust checks remain meaningful.
# napi-build requires libnode.dll on GNU Windows. The Node addon's native unit
# and runtime tests run on supported MSVC x64/arm64 targets in node-sdk.yml;
# exclude only that addon here, retaining all other workspace test suites.
windows-test-x64: require-windows-host
	@bash -eu -o pipefail -c '\
	  case "$${MSYSTEM:-}" in \
	    MINGW64) toolchain_root=/mingw64; target_triple=x86_64-pc-windows-gnu ;; \
	    MSYS) export PATH=/mingw64/bin:$$PATH; toolchain_root=/mingw64; target_triple=x86_64-pc-windows-gnu ;; \
	    *) echo "Run this target from an MSYS2 MinGW64 shell."; exit 1 ;; \
	  esac; \
	  if [ "$$target_triple" = "x86_64-pc-windows-gnu" ]; then \
	    export CC_x86_64_pc_windows_gnu=gcc CXX_x86_64_pc_windows_gnu=g++; \
	  fi; \
	  if ! command -v cargo >/dev/null 2>&1 && [ -n "$${USERPROFILE:-}" ]; then \
	    cargo_home_candidate="$$(cygpath -u "$${USERPROFILE}")/.cargo/bin"; \
	    if [ -d "$$cargo_home_candidate" ]; then \
	      export PATH="$$cargo_home_candidate:$$PATH"; \
	    fi; \
	  fi; \
	  extra_native_lib_dirs="-L native=$$toolchain_root/lib"; \
	  if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then \
	    libgcc_a_path="$$(x86_64-w64-mingw32-gcc -print-libgcc-file-name 2>/dev/null || true)"; \
	    if [ -n "$$libgcc_a_path" ] && [ -f "$$libgcc_a_path" ]; then \
	      libgcc_dir="$$(dirname "$$libgcc_a_path")"; \
	      extra_native_lib_dirs="$$extra_native_lib_dirs -L native=$$libgcc_dir"; \
	      echo "Using libgcc from $$libgcc_dir"; \
	    fi; \
	  fi; \
	  command -v ld.lld >/dev/null 2>&1 || { echo "LLD is required for Windows x64 tests; run WINDOWS_ONLY_DEPS=1 make windows-x64 first."; exit 1; }; \
	  export RUSTFLAGS="$${RUSTFLAGS:-} $$extra_native_lib_dirs -C target-feature=+crt-static -C link-arg=-static -C link-arg=-fuse-ld=lld"; \
	  if [ -z "$${LOCALAPPDATA:-}" ]; then echo "LOCALAPPDATA is required for Windows tests."; exit 1; fi; \
	  test_tmp_dir="$$(cygpath -u "$$LOCALAPPDATA")/Temp"; \
	  mkdir -p "$$test_tmp_dir"; \
	  native_test_tmp="$$(cygpath -w "$$test_tmp_dir")"; \
	  export TMP="$$native_test_tmp" TEMP="$$native_test_tmp"; unset TMPDIR; \
	  echo "▶ cargo test --locked --profile ci-test --workspace --all-targets --exclude kingfisher-node --target $$target_triple (published Vectorscan archive, LLD)"; \
	  cargo test --locked --profile ci-test --workspace --all-targets --exclude kingfisher-node --target "$$target_triple"; \
	'

windows-test-arm64: require-windows-host
	@bash -eu -o pipefail -c '\
	  case "$${MSYSTEM:-}" in \
	    CLANGARM64) toolchain_root=/clangarm64; target_triple=aarch64-pc-windows-gnullvm ;; \
	    MINGW64|MSYS) export PATH=/clangarm64/bin:$$PATH; toolchain_root=/clangarm64; target_triple=aarch64-pc-windows-gnullvm ;; \
	    *) echo "Run this target from an MSYS2 CLANGARM64 shell."; exit 1 ;; \
	  esac; \
	  export CC_aarch64_pc_windows_gnullvm=clang CXX_aarch64_pc_windows_gnullvm=clang++; \
	  if ! command -v cargo >/dev/null 2>&1 && [ -n "$${USERPROFILE:-}" ]; then \
	    cargo_home_candidate="$$(cygpath -u "$${USERPROFILE}")/.cargo/bin"; \
	    if [ -d "$$cargo_home_candidate" ]; then \
	      export PATH="$$cargo_home_candidate:$$PATH"; \
	    fi; \
	  fi; \
	  export RUSTFLAGS="$${RUSTFLAGS:-} -L native=$$toolchain_root/lib -C target-feature=+crt-static -C link-arg=-static"; \
	  if [ -z "$${LOCALAPPDATA:-}" ]; then echo "LOCALAPPDATA is required for Windows tests."; exit 1; fi; \
	  test_tmp_dir="$$(cygpath -u "$$LOCALAPPDATA")/Temp"; \
	  mkdir -p "$$test_tmp_dir"; \
	  native_test_tmp="$$(cygpath -w "$$test_tmp_dir")"; \
	  export TMP="$$native_test_tmp" TEMP="$$native_test_tmp"; unset TMPDIR; \
	  echo "▶ cargo test --locked --profile ci-test --workspace --all-targets --exclude kingfisher-node --target $$target_triple (published Vectorscan archive)"; \
	  cargo test --locked --profile ci-test --workspace --all-targets --exclude kingfisher-node --target "$$target_triple"; \
	'

windows-test: windows-test-x64 windows-test-arm64
#
# =============  DOCKER-BASED BUILDS =============
# #

# Match the Alpine baseline used by the Vectorscan musl release archives.
# A caller can still set VECTORSCAN_BUILD_FROM_SOURCE=1 for a source build.
# Stage archive inputs together: BusyBox tar applies -C to every input path.
# Resolve crates.io before remapping its directory. Release diagnostics keep
# the crate name, version and source location without repeating the registry path.
RUST_ALPINE_IMAGE := rust:1.99.0-alpine3.23@sha256:42c2519fdf75d9e34cc61a1aaf34b1a684da9bfd65fe5daefef98d92a801b001

linux-x64 linux-arm64: check-docker create-dockerignore prepare-release-notices
	@mkdir -p target/release
	@set --; \
	  if [ -n "$${VECTORSCAN_PREBUILT_DIR:-}" ]; then \
	    set -- -v "$${VECTORSCAN_PREBUILT_DIR}:/vectorscan-prebuilt:ro" \
	      -e VECTORSCAN_PREBUILT_DIR=/vectorscan-prebuilt; \
	  fi; \
	  if [ -n "$(LINUX_RELEASE_OPT_LEVEL)" ]; then \
	    set -- "$$@" -e "CARGO_PROFILE_RELEASE_OPT_LEVEL=$(LINUX_RELEASE_OPT_LEVEL)"; \
	  fi; \
	  docker run --pull=missing --platform $(DOCKER_PLATFORM) --rm \
          "$$@" -v "$$(pwd):/src" -w /src \
          -e VECTORSCAN_BUILD_FROM_SOURCE -e CARGO_BUILD_JOBS \
          -e CARGO_INCREMENTAL -e CARGO_PROFILE_DEV_DEBUG -e CARGO_PROFILE_TEST_DEBUG \
          -e RELEASE_LINKER_ICF=$(LINUX_RELEASE_LINKER_ICF) \
          -e LINUX_STRIP_RUST_EH=$(LINUX_STRIP_RUST_EH) \
          $(RUST_ALPINE_IMAGE) sh -eu -c '\
		apk add --no-cache \
		    bash \
		    musl-dev \
		    gcc g++ make cmake pkgconfig \
		    zlib-dev  zlib-static \
		    bzip2-dev bzip2-static \
		    xz-dev    xz-static \
		    boost-dev linux-headers \
		    patch perl ragel \
	        git openssl-dev curl tzdata && \
		\
		export CARGO_TARGET_DIR=/src/target && \
		export RUSTUP_TOOLCHAIN=$$RUST_VERSION && \
		rustup target add $(BUILD_TARGET) && \
		\
		if [ "$(SKIP_TESTS)" != "1" ]; then \
		    cargo test --locked --workspace --all-targets --exclude kingfisher-python --exclude kingfisher-node --jobs 1 --target $(BUILD_TARGET); \
		else \
		    cargo fetch --locked --target $(BUILD_TARGET); \
		fi && \
		\
		export PKG_CONFIG_ALLOW_CROSS=1 && \
		export CFLAGS="-fno-asynchronous-unwind-tables -fno-unwind-tables $${CFLAGS:-}" && \
		rust_sysroot="$$(rustc --print sysroot)" && \
		us="$$(printf "\037")" && \
		encoded_rustflags="-Ctarget-feature=+crt-static$${us}-Cforce-unwind-tables=no$${us}--remap-path-prefix=/src=.$${us}--remap-path-prefix=$$CARGO_HOME=/cargo" && \
		for registry in "$$CARGO_HOME"/registry/src/index.crates.io-*; do \
		    if [ -d "$$registry" ]; then \
		        encoded_rustflags="$${encoded_rustflags}$${us}--remap-path-prefix=$$registry=/cargo"; \
		    fi; \
		done && \
		encoded_rustflags="$${encoded_rustflags}$${us}--remap-path-prefix=$$rust_sysroot/lib/rustlib/src/rust=/rust" && \
		export CARGO_ENCODED_RUSTFLAGS="$$encoded_rustflags" && \
		unset RUSTFLAGS && \
		LINKER_FLAGS="-C link-arg=-Wl,-z,noseparate-code" && \
		if [ "$$LINUX_STRIP_RUST_EH" = "1" ]; then \
		    LINKER_FLAGS="-C linker=/src/scripts/strip-rust-eh-linker.sh $$LINKER_FLAGS"; \
		fi && \
		if [ "$$RELEASE_LINKER_ICF" = "1" ]; then \
		    apk add --no-cache lld && \
		    cargo rustc --locked --release --target $(BUILD_TARGET) --bin $(PROJECT_NAME) -- $(RELEASE_ICF_FLAGS) $$LINKER_FLAGS; \
		else \
		    cargo rustc --locked --release --target $(BUILD_TARGET) --bin $(PROJECT_NAME) -- $$LINKER_FLAGS; \
		fi && \
		\
		cd target/$(BUILD_TARGET)/release && \
	    sha256sum kingfisher > CHECKSUM.txt && \
	    cp -R /src/target/release/notices . && \
	    tar -czf /src/target/release/kingfisher-linux-$(BUILD_ARCH).tgz \
	        kingfisher CHECKSUM.txt notices \
	'
	$(MAKE) list-archives

# =============  AGGREGATE TARGETS  =============
#

windows: windows-x64 windows-arm64
	@echo "# Windows builds:" > target/release/CHECKSUMS-windows.txt
	@echo -e "\n# x86_64-windows build:" >> target/release/CHECKSUMS-windows.txt
	@cat target/release/CHECKSUM-windows-x64.txt >> target/release/CHECKSUMS-windows.txt
	@echo -e "\n# arm64-windows build:" >> target/release/CHECKSUMS-windows.txt
	@cat target/release/CHECKSUM-windows-arm64.txt >> target/release/CHECKSUMS-windows.txt
	@echo -e "\nBuilt Windows archives:"
	@ls -lh target/release/*.zip
	@echo -e "\nWindows Checksums:"
	@cat target/release/CHECKSUMS-windows.txt

linux:
	$(MAKE) linux-$(ARCH)

linux-all: linux-x64 linux-arm64
	@echo "# Linux builds:" > target/release/CHECKSUMS-linux.txt
	@echo -e "\n# x86_64-linux build:" >> target/release/CHECKSUMS-linux.txt
	@cat target/release/CHECKSUM-linux-x64.txt >> target/release/CHECKSUMS-linux.txt
	@echo -e "\n# arm64-linux build:" >> target/release/CHECKSUMS-linux.txt
	@cat target/release/CHECKSUM-linux-arm64.txt >> target/release/CHECKSUMS-linux.txt
	@echo -e "\nBuilt Linux archives:"
	@ls -lh target/release/*.tgz
	@echo -e "\nLinux Checksums:"
	@cat target/release/CHECKSUMS-linux.txt

darwin:
	$(MAKE) darwin-$(ARCH)

darwin-all: darwin-arm64 darwin-x64
	@echo "# darwin builds:" > target/release/CHECKSUMS-darwin.txt
	@echo -e "\n# arm64-darwin build:" >> target/release/CHECKSUMS-darwin.txt
	@cat target/release/CHECKSUM-darwin-arm64.txt >> target/release/CHECKSUMS-darwin.txt
	@echo -e "\n# x86_64-darwin build:" >> target/release/CHECKSUMS-darwin.txt
	@cat target/release/CHECKSUM-darwin-x64.txt >> target/release/CHECKSUMS-darwin.txt
	@echo -e "\nBuilt darwin archives:"
	@ls -lh target/release/*.tgz
	@echo -e "\ndarwin Checksums:"
	@cat target/release/CHECKSUMS-darwin.txt

all: linux-all darwin-all
	@echo "# All builds:" > target/release/CHECKSUMS.txt
	@echo -e "\n# Linux builds:" >> target/release/CHECKSUMS.txt
	@cat target/release/CHECKSUMS-linux.txt >> target/release/CHECKSUMS.txt
	@echo -e "\n# darwin builds:" >> target/release/CHECKSUMS.txt
	@cat target/release/CHECKSUMS-darwin.txt >> target/release/CHECKSUMS.txt
	@echo -e "\nBuilt archives:"
	@ls -lh target/release/*.tgz
	@echo -e "\nCombined Checksums:"
	@cat target/release/CHECKSUMS.txt

dockerfile:
# Build for the host architecture (default)
	docker build -f docker/Dockerfile.source -t kingfisher:latest .

# Cross‑build for arm64 from an x64 machine
	docker buildx build -f docker/Dockerfile.source --platform linux/arm64 -t kingfisher:arm64 .

list-archives:
	@echo -e "\n=== Built archives ==="
	@found=0; \
	for f in target/release/*.tgz target/release/*.zip; do \
	  if [ -e "$$f" ]; then \
	    found=1; \
	    realpath "$$f"; \
	  fi; \
	done; \
	if [ $$found -eq 0 ]; then \
	  echo "No archives found."; \
	fi

check-docker:
	@command -v docker >/dev/null 2>&1 || { \
	  echo "Docker is not installed. Please install Docker."; \
	  exit 1; \
	}

check-rust:
	@version=$$(rustc --version 2>/dev/null | awk '{print $$2}'); \
	if [ -z "$$version" ]; then \
	  echo "Rust not found."; \
	  exit 1; \
	fi; \
        required=1.99.0; \
	if [ $$(printf '%s\n' "$$required" "$$version" | sort -V | head -n1) != "$$required" ]; then \
	  echo "Rust version $$version is older than required $$required."; \
	  exit 1; \
	else \
	  echo "Rust version $$version is acceptable."; \
	fi

.PHONY: viewer-tests
viewer-tests:
	node tests/viewer_import_grouping.cjs
	node tests/viewer_hardening.cjs
	node tests/viewer_investigation.cjs
	node tests/viewer_filters.cjs

tests: viewer-tests
	@echo "🔍 checking for cargo-nextest …"
	@if command -v cargo-nextest >/dev/null 2>&1; then \
	    echo "✅ cargo-nextest already present"; \
	else \
	    echo "📦 installing cargo-nextest …"; \
	    cargo install --locked cargo-nextest || true; \
	fi
	@echo "▶ running tests …"; \
	if command -v cargo-nextest >/dev/null 2>&1; then \
	    cargo nextest run --workspace --all-targets; \
	else \
	    echo "⚠️  cargo-nextest unavailable – falling back to cargo test"; \
	    cargo test --workspace --all-targets; \
	fi

audit-deps:
	@echo "🔍 checking for cargo-audit …"
	@if command -v cargo-audit >/dev/null 2>&1; then \
	    echo "✅ cargo-audit already present"; \
	else \
	    echo "📦 installing cargo-audit …"; \
	    cargo install --locked cargo-audit; \
	fi
	@echo "▶ auditing dependency vulnerabilities …"
	@cargo audit

fuzz:
	@echo "🐛 Running fuzz targets (cargo-fuzz required, nightly Rust required)…"
	@command -v cargo-fuzz >/dev/null 2>&1 || { \
		echo "📦 installing cargo-fuzz …"; \
		cargo install cargo-fuzz; \
	}
	@rustup toolchain install "$(RUST_FUZZ_TOOLCHAIN)" --profile minimal
	@fuzz_seconds=$${FUZZ_SECONDS:-60}; \
	export RUSTUP_TOOLCHAIN="$(RUST_FUZZ_TOOLCHAIN)"; \
	echo "Using rustc: $$(which rustc) ($$(rustc --version))"; \
	for target in fuzz_entropy fuzz_location fuzz_base64 fuzz_span; do \
		echo "▶ fuzzing $$target for $${fuzz_seconds}s …"; \
		cargo fuzz run $$target -- \
			-max_total_time=$${fuzz_seconds} \
			-max_len=4096 || { echo "❌ $$target found a crash"; exit 1; }; \
		echo "✅ $$target passed"; \
	done
	@echo "🎉 All fuzz targets passed"

# =============  DOCUMENTATION  =============

docs-build:
	@echo "📝 Preparing documentation…"
	@uv run docs-site/scripts/prepare-docs.py
	@echo "🔨 Building site…"
	@uv run docs-site/scripts/mkdocs.py build
	@echo "✅ Site built at docs-site/site/"

docs-serve:
	@echo "📝 Preparing documentation…"
	@uv run docs-site/scripts/prepare-docs.py
	@echo "🌐 Starting dev server at http://127.0.0.1:8000/"
	@uv run docs-site/scripts/mkdocs.py serve

docs-clean:
	@rm -rf docs-site/site
	@echo "🧹 Cleaned docs-site/site/"

clean:
	@echo "Cleaning build artifacts..."
	cargo clean
	rm -f .dockerignore
	rm -rf target-docker
	rm -rf docs-site/site

notices:
	@echo "Regenerating workspace/all-feature normal/build notices (cargo-bundle-licenses 4.2.0)..."
	@node scripts/third-party-notices.cjs --generate

check-notices:
	@node --test scripts/tests/third-party-notices.test.cjs
	@node scripts/third-party-notices.cjs --check

yaml-fmt:
	@echo "📝 Formatting legacy custom-rule fixtures…"
	@if command -v prettier >/dev/null 2>&1; then \
	    prettier --tab-width 2 --no-editorconfig --write \
	      'tests/fixtures/*.yml'; \
	elif command -v npx >/dev/null 2>&1; then \
	    npx --yes prettier --tab-width 2 --no-editorconfig --write \
	      'tests/fixtures/*.yml'; \
	else \
	    echo "❌ prettier not found. Install it via \`npm install -g prettier\` or \`brew install prettier\`."; \
	    exit 1; \
	fi
	@echo "✅ Legacy custom-rule fixtures formatted"
