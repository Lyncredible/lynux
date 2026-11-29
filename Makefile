KERNEL := target/x86_64-unknown-none/release/lynux
INITRD ?=
CMDLINE ?=

.PHONY: build run test lint clean

build:
	cargo build --release

run: build
	tools/qemu.sh $(KERNEL) "$(INITRD)" "$(CMDLINE)"

test: build
	python3 tests/test_mkrootfs.py
	tests/build.sh
	python3 tests/run.py $(if $(K),-k $(K))

lint:
	cargo fmt --check
	cargo clippy --release -- -D warnings

clean:
	cargo clean
	rm -rf build
