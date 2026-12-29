AM_CFLAGS =

WHEEL_SOURCES = \
    rawstor_csi/__init__.py \
    rawstor_csi/controller.py \
    rawstor_csi/device.py \
    rawstor_csi/identity.py \
    rawstor_csi/main.py \
    rawstor_csi/node.py \
    rawstor_csi/proto.py \
    rawstor_csi/volume.py \
    proto/csi.proto \
    MANIFEST.in \
    pyproject.toml \
    setup.py

SOURCES = $(WHEEL_SOURCES) \
    config.py \
    deploy/rawstor-csi.yaml.in \
    tests/__init__.py \
    tests/test_attachment_cleanup.py \
    tests/test_blank.py \
    tests/test_capacity.py \
    tests/test_driver.py \
    tests/test_node_expand.py \
    tests/test_readonly.py \
    tests/test_validation.py


# The sources are built in the build directory, which is also where the gRPC
# stubs of proto/csi.proto are generated: the source directory of a distcheck
# is read-only.
$(builddir)/sources-stamp: $(addprefix $(srcdir)/,$(WHEEL_SOURCES))
	@if [ "$(srcdir)" != "$(builddir)" ]; then \
	    cp -fR --no-preserve=mode \
	        $(srcdir)/rawstor_csi \
	        $(srcdir)/proto \
	        $(srcdir)/MANIFEST.in \
	        $(srcdir)/pyproject.toml \
	        $(srcdir)/setup.py \
	        .; \
	fi
	touch $@

$(builddir)/build-stamp: config.py $(builddir)/sources-stamp
	$(PYTHON) -m build --wheel --no-isolation \
	    --outdir $(builddir)/dist $(builddir)
	touch $@

if WITH_CSI
install-exec-local: $(SOURCES) sources-stamp
	$(PYTHON) -m pip install \
	    --no-deps \
	    --prefix=$(prefix) \
	    --root=$(DESTDIR) \
	    $(builddir)/dist/rawstor_csi-*.whl

uninstall-local:
	@echo "Uninstalling python package..."
	-rm -r $(DESTDIR)$(prefix)/lib/python$(PYTHON_VERSION)/site-packages/rawstor_csi*
	-rm -r $(DESTDIR)$(prefix)/lib/python$(PYTHON_VERSION)/dist-packages/rawstor_csi*
	-rm -r $(DESTDIR)$(prefix)/local/lib/python$(PYTHON_VERSION)/site-packages/rawstor_csi*
	-rm -r $(DESTDIR)$(prefix)/local/lib/python$(PYTHON_VERSION)/dist-packages/rawstor_csi*
	-rm -f $(DESTDIR)$(prefix)/bin/rawstor-csi-controller
	-rm -f $(DESTDIR)$(prefix)/bin/rawstor-csi-node

all-local: $(builddir)/build-stamp
endif

test: $(builddir)/build-stamp
	@if [ "$(srcdir)" != "$(builddir)" ]; then \
	    cp -fR --no-preserve=mode $(srcdir)/tests .; \
	fi
	$(PYTHON) -m unittest discover -s $(builddir)/tests -t $(builddir)

clean-local:
	@if [ "$(srcdir)" != "$(builddir)" ]; then \
	    rm -rf \
	        rawstor_csi \
	        proto \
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
	-rm -rf rawstor_csi.egg-info
	-rm -f rawstor_csi/csi_pb2.py rawstor_csi/csi_pb2_grpc.py

EXTRA_DIST = $(SOURCES)

.PHONY: test
