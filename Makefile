.PHONY: bench cctv clean config ct docs ffi install test uninstall wycheproof

CRATE := $(shell awk -F'"' '/^\[package\]/ { p = 1 } p && /^name = / { print $$2; exit }' Cargo.toml | tr - _)

ARCH := $(shell uname -m)
ifeq ($(ARCH),x86_64)
AES_FEATURES := +aes,+pclmulqdq
SHA_FEATURES := +sha,+ssse3,+sse4.1
else ifneq ($(filter aarch64 arm64,$(ARCH)),)
AES_FEATURES := +aes
SHA_FEATURES := +sha2,+sha3
endif

PREFIX ?= /usr/local
LIBDIR ?= $(PREFIX)/lib
INCLUDEDIR ?= $(PREFIX)/include

FFI_TARGET ?= $(shell rustc -vV | sed -n 's/^host: //p')
FFI_FEATURES ?= aes,argon2,secret_sharing
FFI_RUSTFLAGS ?=
FFI_CFLAGS ?= -std=c99 -Wall -Wextra -Werror -pedantic
FFI_CXXFLAGS ?= -std=c++11 -Wall -Wextra -Werror -pedantic
FFI_DIR := $(CURDIR)/target/$(FFI_TARGET)/ffi
FFI_LIB := $(FFI_DIR)/libstedy.a
FFI_CONFIG := $(FFI_DIR)/config.h
FFI_HEADERS := $(wildcard include/stedy/*.h)
FFI_SOURCES := $(sort $(wildcard src/ffi/*.rs))
FFI_TESTS := $(wildcard tests/ffi/*.c)

ifneq ($(findstring std,$(FFI_FEATURES)),)
FFI_BUILD_STD := std,panic_abort
FFI_CFG := --cfg stedy_ffi
FFI_LIBS := -lpthread -ldl -lm
else
FFI_BUILD_STD := core
FFI_CFG := --cfg stedy_ffi
endif
FFI_BUILD = RUSTFLAGS="$(FFI_CFG) $(FFI_RUSTFLAGS)" cargo +nightly rustc --quiet --lib \
	-Z build-std=$(FFI_BUILD_STD) --profile ffi --target $(FFI_TARGET) \
	--features "$(FFI_FEATURES)" --crate-type staticlib
FFI_WRITE_CONFIG = mkdir -p $(FFI_DIR) && { \
	echo "\#ifndef STEDY_CONFIG_H"; echo "\#define STEDY_CONFIG_H"; echo; \
	echo "$(FFI_FEATURES)" | tr ',a-z' '\nA-Z' | sed -n 's/^./\#define STEDY_&/p'; \
	echo; \
	sed -n 's/^const \(STEDY_[A-Z0-9_]*_WORDS\): usize = \([0-9]*\);$$/\#define \1 \2/p' $(FFI_SOURCES); \
	echo; echo "\#endif"; } > $(FFI_CONFIG)
FFI_TEST_DEFINES = $(shell rustc +nightly --print cfg --target $(FFI_TARGET) $(FFI_RUSTFLAGS) | \
	sed -n 's/^target_feature="\(.*\)"$$/\1/p' | tr 'a-z.-' 'A-Z__' | \
	sed 's/^/-DSTEDY_TARGET_FEATURE_/')
FFI_TEST_CC = $(CC) $(FFI_CFLAGS) $(FFI_TEST_DEFINES) -Iinclude -I$(FFI_DIR)
FFI_TEST_CXX := $(CXX) $(FFI_CXXFLAGS) -Iinclude -I$(FFI_DIR)
CT_CONTROL := tests/ct/control.c
CT_TESTS := $(filter-out $(CT_CONTROL),$(wildcard tests/ct/*.c))
VALGRIND ?= valgrind
VALGRIND_FLAGS ?= --quiet --error-exitcode=1
FFI_TEST_RESULT = if [ -t 1 ]; then printf 'test result: \033[$(1)m%s\033[0m. %s\n' $(2) $(3); \
	else printf 'test result: %s. %s\n' $(2) $(3); fi

CCTV_REF := main
CCTV_URL := https://raw.githubusercontent.com/C2SP/CCTV/$(CCTV_REF)
CCTV_DIR := tests/cctv/vectors

WYCHEPROOF_REF := main
WYCHEPROOF_URL := https://raw.githubusercontent.com/C2SP/wycheproof/$(WYCHEPROOF_REF)
WYCHEPROOF_DIR := tests/wycheproof/vectors
WYCHEPROOF_FILES := \
	aes_gcm \
	chacha20_poly1305 \
	ecdh_secp256r1_ecpoint \
	ecdh_secp384r1_ecpoint \
	ecdh_secp521r1_ecpoint \
	ecdsa_secp256r1_sha256_p1363 \
	ecdsa_secp384r1_sha384_p1363 \
	ecdsa_secp521r1_sha512_p1363 \
	ed448 \
	ed25519 \
	hkdf_sha1 \
	hkdf_sha256 \
	hkdf_sha384 \
	hkdf_sha512 \
	hmac_sha1 \
	hmac_sha256 \
	hmac_sha384 \
	hmac_sha3_224 \
	hmac_sha3_256 \
	hmac_sha3_384 \
	hmac_sha3_512 \
	hmac_sha512 \
	mldsa_44_sign_noseed \
	mldsa_44_sign_seed \
	mldsa_44_verify \
	mldsa_65_sign_noseed \
	mldsa_65_sign_seed \
	mldsa_65_verify \
	mldsa_87_sign_noseed \
	mldsa_87_sign_seed \
	mldsa_87_verify \
	mlkem_1024 \
	mlkem_1024_encaps \
	mlkem_1024_keygen_seed \
	mlkem_1024_semi_expanded_decaps \
	mlkem_512 \
	mlkem_512_encaps \
	mlkem_512_keygen_seed \
	mlkem_512_semi_expanded_decaps \
	mlkem_768 \
	mlkem_768_encaps \
	mlkem_768_keygen_seed \
	mlkem_768_semi_expanded_decaps \
	pbkdf2_hmacsha1 \
	pbkdf2_hmacsha256 \
	pbkdf2_hmacsha384 \
	pbkdf2_hmacsha512 \
	x448 \
	x25519 \
	xchacha20_poly1305

bench:
	@RUSTFLAGS="-C target-feature=$(AES_FEATURES),$(SHA_FEATURES)" cargo bench --quiet --all-features

cctv:
	@mkdir -p $(CCTV_DIR)
	@curl -fsSL -o $(CCTV_DIR)/LICENSE $(CCTV_URL)/ed25519/LICENSE
	@curl -fsSL -o $(CCTV_DIR)/ed25519vectors.json $(CCTV_URL)/ed25519/ed25519vectors.json
	@echo "$(CCTV_DIR): 1 file from C2SP/CCTV@$(CCTV_REF)"

clean:
	@cargo clean --quiet

config:
	@$(FFI_WRITE_CONFIG)
	@echo "$(FFI_CONFIG)"

ct: FFI_CFG += --cfg stedy_ct -C debuginfo=line-tables-only
ct:
	@printf 'running CT tests\n\n'
	@$(FFI_BUILD)
	@$(FFI_WRITE_CONFIG)
	@binary=$(FFI_DIR)/ct_control; \
		$(FFI_TEST_CC) -DSTEDY_CT -o $$binary $(CT_CONTROL) && \
		! $(VALGRIND) $(VALGRIND_FLAGS) $$binary 2>/dev/null || \
		{ $(call FFI_TEST_RESULT,31,FAILED,$(CT_CONTROL)); exit 1; }
	@for test in $(FFI_TESTS) $(CT_TESTS); do \
		binary=$(FFI_DIR)/ct_$$(basename $$test .c); \
		$(FFI_TEST_CC) -DSTEDY_CT -g -o $$binary $$test $(FFI_LIB) $(FFI_LIBS) && \
		$(VALGRIND) $(VALGRIND_FLAGS) $$binary || \
			{ $(call FFI_TEST_RESULT,31,FAILED,$$test); exit 1; }; \
	done
	@$(call FFI_TEST_RESULT,32,ok,"$(words $(FFI_TESTS) $(CT_TESTS)) programs passed")

docs:
	@RUSTDOCFLAGS="--cfg docsrs" cargo +nightly doc --quiet --all-features
	@echo "$${CARGO_TARGET_DIR:-target}/doc/$(CRATE)/index.html"

ffi:
	@$(FFI_BUILD)
	@$(FFI_WRITE_CONFIG)
	@echo "$(FFI_LIB)"
	@echo "$(FFI_CONFIG)"

install: ffi
	@install -d $(DESTDIR)$(LIBDIR) $(DESTDIR)$(INCLUDEDIR)/stedy
	@install -m 644 $(FFI_LIB) $(DESTDIR)$(LIBDIR)
	@install -m 644 $(FFI_HEADERS) $(FFI_CONFIG) $(DESTDIR)$(INCLUDEDIR)/stedy

test:
	@cargo test --quiet --all-features
	@printf 'running FFI tests\n\n'
	@$(FFI_BUILD)
	@$(FFI_WRITE_CONFIG)
	@for header in $(FFI_HEADERS); do \
		$(FFI_TEST_CXX) -fsyntax-only -x c++ $$header || \
			{ $(call FFI_TEST_RESULT,31,FAILED,$$header); exit 1; }; \
	done
	@for test in $(FFI_TESTS); do \
		binary=$(FFI_DIR)/$$(basename $$test .c); \
		$(FFI_TEST_CC) -o $$binary $$test $(FFI_LIB) $(FFI_LIBS) && $$binary || \
			{ $(call FFI_TEST_RESULT,31,FAILED,$$test); exit 1; }; \
	done
	@$(call FFI_TEST_RESULT,32,ok,"$(words $(FFI_TESTS)) programs passed")

uninstall:
	@rm -f $(DESTDIR)$(LIBDIR)/libstedy.a
	@rm -rf $(DESTDIR)$(INCLUDEDIR)/stedy

wycheproof:
	@mkdir -p $(WYCHEPROOF_DIR)
	@curl -fsSL -o $(WYCHEPROOF_DIR)/LICENSE $(WYCHEPROOF_URL)/LICENSE
	@for file in $(WYCHEPROOF_FILES); do \
		curl -fsSL \
			-o $(WYCHEPROOF_DIR)/$${file}_test.json \
			$(WYCHEPROOF_URL)/testvectors_v1/$${file}_test.json \
			|| exit 1; \
	done
	@echo "$(WYCHEPROOF_DIR): $(words $(WYCHEPROOF_FILES)) files from C2SP/wycheproof@$(WYCHEPROOF_REF)"
