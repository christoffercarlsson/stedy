.PHONY: bench clean cpu ct docs ffi host install test uninstall vectors wycheproof

PREFIX ?= /usr/local
LIBDIR ?= $(PREFIX)/lib
INCLUDEDIR ?= $(PREFIX)/include
FFI_TARGET ?= $(shell rustc -vV | sed -n 's/^host: //p')
FFI_DIR = $(or $(CARGO_TARGET_DIR),target)/$(FFI_TARGET)/ffi

bench:
	@cargo xtask bench

clean:
	@cargo clean --quiet

cpu:
	@cargo xtask cpu

ct:
	@cargo xtask ct

docs:
	@cargo xtask docs

ffi:
	@cargo xtask ffi

host:
	@cargo xtask host

install: ffi
	@install -d $(DESTDIR)$(LIBDIR) $(DESTDIR)$(INCLUDEDIR)/stedy
	@install -m 644 $(FFI_DIR)/libstedy.a $(DESTDIR)$(LIBDIR)
	@install -m 644 include/stedy/*.h $(FFI_DIR)/config.h $(DESTDIR)$(INCLUDEDIR)/stedy

test:
	@cargo test --quiet --all-features

uninstall:
	@rm -f $(DESTDIR)$(LIBDIR)/libstedy.a
	@rm -rf $(DESTDIR)$(INCLUDEDIR)/stedy

vectors:
	@cargo xtask vectors

wycheproof:
	@cargo xtask wycheproof
