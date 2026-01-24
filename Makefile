.PHONY: clean docs

clean:
	@cargo clean --quiet

docs:
	@RUSTDOCFLAGS="--cfg docsrs" cargo +nightly doc --features docs --open
