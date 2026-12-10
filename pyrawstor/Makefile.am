if ENABLE_TESTS
ENABLE_TESTS = yes
else
ENABLE_TESTS = no
endif

AM_CFLAGS = $(GENERIC_CFLAGS) \
            $(LIBXXHASH_CFLAGS) \
            $(ASAN_CFLAGS) \
            $(COVERAGE_CFLAGS) \
            -I$(top_srcdir)/include

AM_LDFLAGS = $(ASAN_LDFLAGS) $(COVERAGE_LDFLAGS)

C_SOURCES = \
    rawstor/libpki/module.c \
    rawstor/librawstor/module.c \
    rawstor/librawstor/object_bindings.c \
    rawstor/librawstor/object_bindings.h \
    rawstor/librawstor/rawio_sync.c \
    rawstor/librawstor/rawio_sync.h

SOURCES = \
    $(C_SOURCES) \
    rawstor/__init__.py \
    rawstor/constants.py \
    rawstor/location.py \
    rawstor/pki.py \
    rawstor/target.py \
    config.py \
    MANIFEST.in \
    pyproject.toml \
    setup.py

if ENABLE_TESTS
SOURCES += \
    tests/__init__.py \
    tests/test_location.py \
    tests/test_pki.py \
    tests/test_target.py
endif


$(builddir)/sources-stamp:
	@if [ "$(srcdir)" != "$(builddir)" ]; then \
	    cp -fR --no-preserve=mode \
	        $(srcdir)/rawstor \
	        $(srcdir)/MANIFEST.in \
	        $(srcdir)/pyproject.toml \
	        $(srcdir)/setup.py \
	        .; \
	    if [ "x$(ENABLE_TESTS)" = "xyes" ]; then \
	        cp -fR --no-preserve=mode \
	            $(srcdir)/tests \
	            .; \
	    fi \
	fi
	touch $@

$(builddir)/build-stamp: $(C_SOURCES) $(builddir)/sources-stamp setup.py $(top_builddir)/src/.libs/librawstor.la
	CFLAGS="$(CFLAGS) $(AM_CFLAGS)" \
	LDFLAGS="$(LDFLAGS) $(AM_LDFLAGS)" \
	$(PYTHON) -m pip install \
	    --no-deps \
	    --no-build-isolation \
	    -e $(builddir)
	touch $@

if WITH_PYTHON3
install-exec-local: $(SOURCES) sources-stamp
	if [ -n "$(DESTDIR)" ]; then \
	    CFLAGS="$(CFLAGS) $(AM_CFLAGS)" \
	    LDFLAGS="$(LDFLAGS) $(AM_LDFLAGS)" \
	    $(PYTHON) -m pip install \
	        --no-deps \
	        --root=$(DESTDIR) \
	        --prefix=$(prefix) \
	        $(builddir); \
	else \
	    CFLAGS="$(CFLAGS) $(AM_CFLAGS)" \
	    LDFLAGS="$(LDFLAGS) $(AM_LDFLAGS)" \
	    $(PYTHON) -m pip install \
	        --no-deps \
	        --prefix=$(prefix) \
	        $(builddir); \
	fi


uninstall-local:
	@echo "Uninstalling python package..."
	-rm -r $(DESTDIR)$(prefix)/lib/python$(PYTHON_VERSION)/site-packages/rawstor*
	-rm -r $(DESTDIR)$(prefix)/lib/python$(PYTHON_VERSION)/dist-packages/rawstor*
	-rm -r $(DESTDIR)$(prefix)/local/lib/python$(PYTHON_VERSION)/site-packages/rawstor*
	-rm -r $(DESTDIR)$(prefix)/local/lib/python$(PYTHON_VERSION)/dist-packages/rawstor*

if ENABLE_TESTS
test: $(builddir)/build-stamp
	if [ -n "$(ASAN_LDFLAGS)" ]; then \
	    export LD_PRELOAD="$$($(CC) -print-file-name=libasan.so):$$($(CC) -print-file-name=libstdc++.so)$${LD_PRELOAD:+:$$LD_PRELOAD}"; \
	    export ASAN_OPTIONS="detect_odr_violation=0$${ASAN_OPTIONS:+,$$ASAN_OPTIONS}"; \
	fi; \
	LD_LIBRARY_PATH=$(top_srcdir)/src/.libs:$(LD_LIBRARY_PATH) \
	DYLD_LIBRARY_PATH=$(top_srcdir)/src/.libs:$(DYLD_LIBRARY_PATH) \
	$(PYTHON) -m unittest discover -s $(builddir)/tests -t $(builddir)
endif

clean-local:
	@if [ "$(srcdir)" != "$(builddir)" ]; then \
	    rm -rf \
	        rawstor \
	        tests \
	        MANIFEST.in \
	        pyproject.toml \
	        setup.py ; \
	fi
	-find . -name __pycache__ -exec rm -r {} \;
	-rm -rf \
	    $(builddir)/build \
	    $(builddir)/build-stamp \
	    $(builddir)/dist \
	    $(builddir)/sources-stamp
	-rm -rf rawstor.egg-info
	-rm -f rawstor/*.so

all-local: $(builddir)/build-stamp
endif

EXTRA_DIST = $(SOURCES)

PHONY_TARGETS =

if ENABLE_TESTS
PHONY_TARGETS += test
endif

.PHONY: $(PHONY_TARGETS)
