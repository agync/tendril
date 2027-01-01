.DEFAULT_GOAL := help

export PATH := $(HOME)/.cargo/bin:$(HOME)/.local/bin:$(PATH)

OKF_WIKI ?= $(HOME)/.agents/skills/okf-wiki
DOCS := docs
KIND ?= Update
FMT_HOOKS := trailing-whitespace end-of-file-fixer mixed-line-ending
SHLIB_EXT := $(if $(filter Darwin,$(shell uname -s)),dylib,so)
JNI_OS := $(if $(filter Darwin,$(shell uname -s)),darwin,linux)
# One per ABI in bindings/kotlin/build.gradle.kts and jni/CMakeLists.txt.
ANDROID_RUST_TARGETS := aarch64-linux-android x86_64-linux-android

# Pass free-text messages via the environment so quotes and backticks survive shell expansion.
override MSG := $(value MSG)
export MSG

.PHONY: help setup build test rust/lint lint lint/staged fmt fmt/check check clean vectors/check bindings/go bindings/python bindings/node bindings/wasm bindings/wasm-p2p bindings/web bindings/jni bindings/jni-lib bindings/kotlin-jvm bindings/android bindings/check examples/python examples/python-ext examples/node examples/node-addon examples/http-fixture examples/go examples/rust examples/kotlin examples/swift examples/android examples/web examples/starters examples/cross examples/pipe examples/drift examples/check relay/cloudflare docs/check docs/build docs/serve docs/log site site/serve site/check site/brand site/clean hooks/require hooks/update

##@ Bootstrap

setup: ## Install git hooks, generate local tool shims, and create the scratch area
	.agents/bootstrap.sh

##@ Build & Quality

build: ## Build all workspace crates and targets
	cargo build --workspace --all-targets

test: ## Run the workspace test suite
	cargo test --workspace --all-features
	cargo test -p tendril-core --test v2_privacy

rust/lint: ## Run rustfmt check and clippy with warnings denied
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets --all-features -- -D warnings
	cargo fmt --manifest-path bindings/python/Cargo.toml -- --check
	cargo clippy --manifest-path bindings/python/Cargo.toml --all-targets -- -D warnings
	cargo fmt --manifest-path bindings/node/Cargo.toml -- --check
	cargo clippy --manifest-path bindings/node/Cargo.toml --all-targets -- -D warnings

lint: hooks/require rust/lint docs/check ## Run all linters, hooks, and docs checks
	pre-commit run --all-files

lint/staged: hooks/require ## Run pre-commit hooks on staged files only
	pre-commit run

fmt: hooks/require ## Format Rust sources and fix whitespace and line endings
	cargo fmt --all
	cargo fmt --manifest-path bindings/python/Cargo.toml
	cargo fmt --manifest-path bindings/node/Cargo.toml
	@for hook in $(FMT_HOOKS); do pre-commit run "$$hook" --all-files || true; done

fmt/check: ## Fail if Rust formatting differs from rustfmt output
	cargo fmt --all -- --check
	cargo fmt --manifest-path bindings/python/Cargo.toml -- --check
	cargo fmt --manifest-path bindings/node/Cargo.toml -- --check

vectors/check: ## Verify canonical conformance vectors in Rust and Go
	cargo test -p tendril-core --test vectors
	cd spec/vectors/verify_go && go test -count=1 ./...

check: lint test vectors/check bindings/check examples/check relay/cloudflare ## Full quality gate
	@printf 'check: ok\n'

clean: ## Remove build artifacts
	cargo clean
	cargo clean --manifest-path bindings/python/Cargo.toml
	cargo clean --manifest-path bindings/node/Cargo.toml
	rm -f bindings/python/tendril/_tendril.so bindings/node/index.node
	rm -rf bindings/web/pkg bindings/web/pkg-p2p bindings/kotlin/build-jni deploy/cloudflare/pkg deploy/cloudflare/.tools

##@ Bindings

bindings/go: ## Build tendril-ffi and run Go cgo tests with -race
	cargo build -p tendril-ffi --lib
	cargo build -p tendril-cli --bin tendril-conformance-peer
	cd bindings/go && go vet ./... && go test -race ./...

bindings/python: ## Build PyO3 extension and run Python conformance tests
	cargo build -p tendril-cli --bin tendril-conformance-peer
	cargo build --manifest-path bindings/python/Cargo.toml
	cp -f bindings/python/target/debug/lib_tendril.$(SHLIB_EXT) bindings/python/tendril/_tendril.so
	cd bindings/python && python3 -m unittest discover -s tests -v

bindings/node: ## Build N-API addon and run Node conformance tests
	cargo build -p tendril-cli --bin tendril-conformance-peer
	cargo build --manifest-path bindings/node/Cargo.toml
	cp -f bindings/node/target/debug/libtendril_node.$(SHLIB_EXT) bindings/node/index.node
	cd bindings/node && node --test

bindings/wasm: ## Build tendril-wasm for wasm32-unknown-unknown and generate browser bindings
	cargo build --release --target wasm32-unknown-unknown -p tendril-wasm
	wasm-bindgen --target web --out-dir bindings/web/pkg target/wasm32-unknown-unknown/release/tendril_wasm.wasm

bindings/wasm-p2p: ## Build opt-in p2p-iroh browser WASM module into bindings/web/pkg-p2p
	CC_wasm32_unknown_unknown=clang \
	AR_wasm32_unknown_unknown="$$(command -v llvm-ar || command -v ar)" \
	cargo build --release --target wasm32-unknown-unknown -p tendril-wasm --features p2p-iroh
	wasm-bindgen --target web --out-dir bindings/web/pkg-p2p target/wasm32-unknown-unknown/release/tendril_wasm.wasm

bindings/web: bindings/wasm bindings/wasm-p2p examples/node-addon ## Run Web SDK security tests, conformance, and live relay E2E tests
	cargo build -p tendril-relay --bin tendril-relay
	cargo build -p tendril-cli --bin tendril-conformance-peer --bin tendril
	node --test bindings/web/test/security.test.mjs
	node --test bindings/web/test/group.test.mjs
	node --test bindings/web/test/group_v2_observer.test.mjs
	node --test bindings/web/test/pairing_uri.test.mjs
	node --test bindings/web/test/share.test.mjs
	node --test bindings/web/test/connect_lock.test.mjs
	node --test bindings/web/test/await_host_confirmation.test.mjs
	node --test bindings/web/test/routes_vectors.test.mjs
	node bindings/web/test/browser_e2e.mjs

relay/cloudflare: bindings/wasm ## Build and test Cloudflare Workers Durable Object relay
	@if [ ! -x deploy/cloudflare/node_modules/.bin/wrangler ] || [ deploy/cloudflare/package-lock.json -nt deploy/cloudflare/node_modules/.package-lock.json ]; then \
	  npm --prefix deploy/cloudflare ci; \
	fi
	bash deploy/cloudflare/scripts/build.sh
	cargo build -p tendril-cli --bin tendril-conformance-peer
	TENDRIL_SKIP_WASM_BUILD=1 WRANGLER_SEND_METRICS=false CI=1 npm --prefix deploy/cloudflare test

bindings/jni-lib: ## Build libtendril_jni for the host JVM
	cargo build -p tendril-ffi --lib
	@JDK_HOME="$${JAVA_HOME:-$$(dirname "$$(dirname "$$(readlink -f "$$(command -v javac)")")")}"; \
	mkdir -p bindings/kotlin/build-jni; \
	gcc -shared -fPIC -Wall -Wextra -Werror \
	  -I"$$JDK_HOME/include" -I"$$JDK_HOME/include/$(JNI_OS)" \
	  -Icrates/tendril-ffi/include bindings/kotlin/jni/tendril_jni.c \
	  -L"$$(pwd)/target/debug" -ltendril_ffi -Wl,-rpath,"$$(pwd)/target/debug" \
	  -o bindings/kotlin/build-jni/libtendril_jni.$(SHLIB_EXT)

bindings/jni: bindings/jni-lib ## Build tendril_jni shared library and run host JVM conformance tests
	cargo build -p tendril-cli --bin tendril-conformance-peer
	@mkdir -p bindings/kotlin/build-jni/classes && \
	javac -d bindings/kotlin/build-jni/classes \
	  bindings/kotlin/src/main/java/dev/tendril/TendrilNative.java \
	  bindings/kotlin/src/main/java/dev/tendril/TendrilRefusedException.java \
	  bindings/kotlin/src/main/java/dev/tendril/TendrilCodedException.java \
	  bindings/kotlin/src/main/java/dev/tendril/TendrilMeetingException.java \
	  bindings/kotlin/src/main/java/dev/tendril/TendrilGroupV2Exception.java \
	  bindings/kotlin/src/main/java/dev/tendril/TendrilPairingException.java \
	  bindings/kotlin/src/main/java/dev/tendril/TendrilGrantException.java \
	  bindings/kotlin/src/main/java/dev/tendril/TendrilStreamException.java \
	  bindings/kotlin/src/main/java/dev/tendril/TendrilStreamStateException.java \
	  bindings/kotlin/src/main/java/dev/tendril/TendrilByteStream.java \
	  bindings/kotlin/test/TendrilJniConformanceTest.java && \
	java --enable-native-access=ALL-UNNAMED \
	  -Djava.library.path="$$(pwd)/bindings/kotlin/build-jni" \
	  -cp bindings/kotlin/build-jni/classes dev.tendril.TendrilJniConformanceTest

bindings/android: ## Cross-compile tendril-ffi for the Android AAR ABIs using local Android NDK
	@NDK_ROOT="$${ANDROID_NDK_HOME:-$$(ls -d "$(HOME)"/Android/Sdk/ndk/* 2>/dev/null | sort -V | tail -n 1)}"; \
	NDK_BIN="$$NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64/bin"; \
	for target in $(ANDROID_RUST_TARGETS); do \
	  CLANG="$$(ls "$$NDK_BIN/$$target"*-clang 2>/dev/null | sort -V | awk -F"$$target|-clang" '$$2 >= 26 {print $$0; exit}')"; \
	  test -x "$$CLANG" || { printf 'bindings/android: no Android NDK %s clang >= API 26 found under %s\n' "$$target" "$$NDK_ROOT" >&2; exit 1; }; \
	  var="$$(printf '%s' "$$target" | tr '-' '_')"; \
	  upper="$$(printf '%s' "$$var" | tr '[:lower:]' '[:upper:]')"; \
	  env "CARGO_TARGET_$${upper}_LINKER=$$CLANG" "CC_$$var=$$CLANG" "AR_$$var=$$NDK_BIN/llvm-ar" \
	    cargo build --release --target "$$target" -p tendril-ffi --lib || exit 1; \
	done

bindings/check: bindings/go bindings/python bindings/node bindings/web bindings/jni bindings/kotlin-jvm ## Verify Go, Python, Node, Web WASM, Kotlin JNI, and Kotlin JVM bindings

##@ Examples

# The quick starts under examples/, each host run against its client on loopback.
PAIR := python3 examples/run-pair.py
GRADLE ?= $(shell command -v gradle || ls "$(HOME)"/.gradle/wrapper/dists/gradle-9*/*/gradle-9*/bin/gradle 2>/dev/null | sort -V | tail -n 1)
# Gradle needs a full JDK; the `java` on PATH may be a runtime only.
EXAMPLES_JDK = $${JAVA_HOME:-$$(dirname "$$(dirname "$$(readlink -f "$$(command -v javac)")")")}
KOTLIN_RUN = java --enable-native-access=ALL-UNNAMED -Djava.library.path=bindings/kotlin/build-jni -cp 'examples/kotlin/build/install/quickstart/lib/*'

examples/python-ext:
	cargo build --manifest-path bindings/python/Cargo.toml
	cp -f bindings/python/target/debug/lib_tendril.$(SHLIB_EXT) bindings/python/tendril/_tendril.so

examples/python: examples/python-ext ## Run the Python quick start, host against client
	PYTHONPATH=bindings/python $(PAIR) uri python3 examples/python/host.py -- python3 examples/python/client.py
	PYTHONPATH=bindings/python $(PAIR) code python3 examples/python/host.py -- python3 examples/python/client.py

examples/node-addon:
	cargo build --manifest-path bindings/node/Cargo.toml
	cp -f bindings/node/target/debug/libtendril_node.$(SHLIB_EXT) bindings/node/index.node
	@mkdir -p examples/node/node_modules/@tendril-sdk
	@ln -sfn ../../../../bindings/node examples/node/node_modules/@tendril-sdk/node

# The Go host that the Node and Kotlin HTTP samples are tested against.
examples/http-fixture:
	cargo build -p tendril-ffi --lib
	cd examples/go && go build -o ../../target/examples-go/http-fixture ./http/fixture

examples/node: examples/node-addon examples/http-fixture ## Run the Node quick start and HTTP client
	$(PAIR) uri node examples/node/host.mjs -- node examples/node/client.mjs
	$(PAIR) code node examples/node/host.mjs -- node examples/node/client.mjs
	node --test examples/node/http-client.test.mjs

examples/go: ## Run the Go quick start and HTTP sample, and a release-layout build
	cargo build -p tendril-ffi --lib
	cd examples/go && go vet ./... && go build -o ../../target/examples-go/ ./host ./client
	cd examples/go && go test -race -count=1 ./http/
	$(PAIR) uri target/examples-go/host -- target/examples-go/client
	$(PAIR) code target/examples-go/host -- target/examples-go/client
	sh examples/go/check-fetch-ffi.sh
	$(if $(filter Linux,$(shell uname -s)),sh examples/go/check-release-layout.sh)

examples/rust: ## Run the Rust quick start, host against client
	cargo fmt --manifest-path examples/rust/Cargo.toml -- --check
	cargo clippy --manifest-path examples/rust/Cargo.toml --target-dir target --all-targets -- -D warnings
	cargo build --manifest-path examples/rust/Cargo.toml --target-dir target
	$(PAIR) uri target/debug/quickstart-host -- target/debug/quickstart-client
	$(PAIR) code target/debug/quickstart-host -- target/debug/quickstart-client

examples/kotlin: ## Run the Kotlin quick start and HTTP client on the JVM (skipped without Gradle)
ifeq ($(GRADLE),)
	@printf 'examples/kotlin: SKIPPED, no gradle on PATH or under ~/.gradle/wrapper\n' >&2
else
	$(MAKE) --no-print-directory bindings/jni-lib examples/http-fixture
	JAVA_HOME="$(EXAMPLES_JDK)" "$(GRADLE)" -p examples/kotlin --quiet --no-daemon installDist
	$(PAIR) uri $(KOTLIN_RUN) HostKt -- $(KOTLIN_RUN) ClientKt
	$(PAIR) code $(KOTLIN_RUN) HostKt -- $(KOTLIN_RUN) ClientKt
	$(KOTLIN_RUN) HttpCheckKt target/examples-go/http-fixture
endif

bindings/kotlin-jvm: ## Test TendrilConnection on the JVM, also against a host (skipped without Gradle)
ifeq ($(GRADLE),)
	@printf 'bindings/kotlin-jvm: SKIPPED, no gradle on PATH or under ~/.gradle/wrapper\n' >&2
else
	$(MAKE) --no-print-directory bindings/jni-lib
	JAVA_HOME="$(EXAMPLES_JDK)" "$(GRADLE)" -p bindings/kotlin/jvm-test --no-daemon test
endif

examples/swift: ## Run the Swift quick start, host against client (macOS)
	cargo build -p tendril-ffi --lib
	swift build --package-path examples/swift/quickstart -Xlinker "-L$(CURDIR)/target/debug"
	$(PAIR) uri examples/swift/quickstart/.build/debug/Host -- examples/swift/quickstart/.build/debug/Client
	$(PAIR) code examples/swift/quickstart/.build/debug/Host -- examples/swift/quickstart/.build/debug/Client

examples/android: bindings/android ## Build the example Android app (debug APK)
	ANDROID_HOME="$${ANDROID_HOME:-$(HOME)/Android/Sdk}" \
	JAVA_HOME="$(EXAMPLES_JDK)" "$(GRADLE)" -p examples/android --no-daemon assembleDebug

examples/web: bindings/wasm examples/node-addon ## Run the browser client under Node against the Node host
	cargo build -p tendril-relay --bin tendril-relay
	@mkdir -p examples/web/node_modules/@tendril-sdk
	@ln -sfn ../../../../bindings/web examples/web/node_modules/@tendril-sdk/web
	$(PAIR) --relay target/debug/tendril-relay uri node examples/node/host.mjs -- node examples/web/run-node.mjs

examples/starters: bindings/wasm examples/node-addon ## Run the MCP approval and CRDT browser sync starters
	cargo build -p tendril-relay --bin tendril-relay
	@mkdir -p examples/starters/node_modules/@tendril-sdk
	@ln -sfn ../../../../bindings/node examples/starters/node_modules/@tendril-sdk/node
	@ln -sfn ../../../../bindings/web examples/starters/node_modules/@tendril-sdk/web
	TENDRIL_RELAY_BIN="$(CURDIR)/target/debug/tendril-relay" node --test examples/starters/mcp-approval/test.mjs examples/starters/crdt-sync/test.mjs

examples/cross: examples/python-ext ## Run Python against Go, each as host and as client
	cargo build -p tendril-ffi --lib
	cd examples/go && go build -o ../../target/examples-go/ ./host ./client
	PYTHONPATH=bindings/python $(PAIR) uri python3 examples/python/host.py -- target/examples-go/client
	PYTHONPATH=bindings/python $(PAIR) code target/examples-go/host -- python3 examples/python/client.py

examples/pipe: ## Run curl against an app through `tendril pipe` (skipped without ncat)
ifeq ($(shell command -v ncat),)
	@printf 'examples/pipe: SKIPPED, no ncat on PATH\n' >&2
	@test -z "$$CI" || { printf 'examples/pipe: a skip fails in CI\n' >&2; exit 1; }
else
	cargo build -p tendril-cli --bin tendril
	PATH="$(CURDIR)/target/debug:$$PATH" python3 examples/pipe/check.py
endif

examples/drift: ## Check that the quick start page matches the example files
	python3 examples/sync-docs.py --check

examples/check: examples/drift examples/python examples/node examples/go examples/rust examples/kotlin examples/web examples/starters examples/cross examples/pipe ## Run every sample that builds on this host

##@ Docs

docs/check: ## Validate the OKF v0.2 docs bundle
	@command -v okf >/dev/null || { printf 'docs/check: okf is not installed. Install with:\n  GOBIN="$$HOME/.local/bin" GOTOOLCHAIN=auto go install github.com/okfcli/okf/cmd/okf@latest\n' >&2; exit 1; }
	okf validate $(DOCS) > /dev/null

docs/build: ## Validate and render the OKF docs bundle
	@[ -f "$(OKF_WIKI)/scripts/bundle-check.sh" ] || { printf 'docs/build: okf-wiki skill not found at %s (set OKF_WIKI)\n' "$(OKF_WIKI)" >&2; exit 1; }
	bash "$(OKF_WIKI)/scripts/bundle-check.sh" --render $(DOCS)

docs/serve: ## Render and serve the OKF docs bundle locally
	@[ -f "$(OKF_WIKI)/scripts/wiki-serve.sh" ] || { printf 'docs/serve: okf-wiki skill not found at %s (set OKF_WIKI)\n' "$(OKF_WIKI)" >&2; exit 1; }
	bash "$(OKF_WIKI)/scripts/wiki-serve.sh" $(DOCS)

docs/log: ## Add a wiki log entry page: make docs/log MSG="..." [KIND=Update]
	@[ -n "$$MSG" ] || { printf '\n  ERROR: set MSG="..."\n\n' >&2; exit 2; }
	@[ -f "$(OKF_WIKI)/scripts/log-entry.py" ] || { printf 'docs/log: okf-wiki skill not found at %s (set OKF_WIKI)\n' "$(OKF_WIKI)" >&2; exit 1; }
	python3 "$(OKF_WIKI)/scripts/log-entry.py" add --bundle "$(DOCS)" --kind "$(KIND)" "$$MSG"

##@ Site

site: ## Build the landing page and the themed docs into site/dist (the Cloudflare deploy directory)
	$(MAKE) -C site site

site/serve: ## Serve site/dist on 127.0.0.1:4180 with its _headers applied
	$(MAKE) -C site serve

site/check: ## Run axe, console, and keyboard checks against the served site in the Playwright container (needs site/serve)
	$(MAKE) -C site check

site/brand: ## Render the logos, icons and social cards from site/brand/ in the Playwright container
	$(MAKE) -C site brand

site/clean: ## Remove the site build output
	$(MAKE) -C site clean

##@ Utilities

hooks/require:
	@command -v pre-commit >/dev/null || { printf 'pre-commit is not installed; run make setup after installing it\n' >&2; exit 1; }

hooks/update: hooks/require ## Update pinned pre-commit hook revisions
	pre-commit autoupdate

# The escaped slash ends nothing in POSIX awk, keeping bare `make` portable across awk implementations.
help: ## Show this help
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} \
	  /^[a-zA-Z0-9_\/-]+:.*?##/ { printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2 } \
	  /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) }' $(MAKEFILE_LIST)
