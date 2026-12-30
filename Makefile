KERNEL := target/x86_64-unknown-none/release/lynux
INITRD ?=
CMDLINE ?=

.PHONY: test-rt test-abi test-live build run test lint clean server-image server

build:
	cargo build --release
	python3 tools/kallsyms.py $(KERNEL)

run: build
	tools/qemu.sh $(KERNEL) "$(INITRD)" "$(CMDLINE)"

# Exercise scheduler accounting with simulated timestamps on the host.
test-rt:
	mkdir -p build
	rustc --edition=2024 --test kernel/src/task/rt.rs -o build/test-rt
	build/test-rt

test: build test-rt
	python3 tests/test_mkrootfs.py
	python3 tests/test_runner.py
	tests/build.sh
	python3 tests/run.py $(if $(K),-k $(K))

# Boot the same userspace on both kernels. Keep logs under build/abi.
test-abi: build
	tests/build.sh
	tests/compare-tools.sh

# Tests that need the Internet (GitHub); CI runs them in the separate Live workflow.
test-live: build
	tests/build.sh
	python3 tests/run.py --live $(if $(K),-k $(K))

# A bootable server image (sshd, node, Claude Code) and booting it with
# SSH on localhost:2222 (tools/mkserver.sh, tools/server.sh).
server-image: build
	tests/build.sh
	tools/mkserver.sh build/server.img

server: build
	tools/server.sh build/server.img

lint:
	cargo fmt --check
	cargo clippy --release -- -D warnings

clean:
	cargo clean
	rm -rf build
