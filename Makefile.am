SUBDIRS = librawstd \
          librawio \
          librawthread \
          librawtls

if WITH_LIBXXHASH
    SUBDIRS += librawlogstore
endif

if WITH_RDMA
    SUBDIRS += librawrdma
endif

SUBDIRS += src \
           cli \
           vhost \
           ost \
           mds

if ENABLE_VDUSE_BACKEND
    SUBDIRS += vduse
endif

# After ost/mds: tests/ links against ost's libost.la and mds's
# libmds.la/libmdsstore.la (mds::Backend's real MDS+OST wire path,
# tests/object_env.*).
if ENABLE_TESTS
    SUBDIRS += tests
endif

if WITH_PYTHON3
    SUBDIRS += pyrawstor
endif

if WITH_CSI
    SUBDIRS += csi
endif

SUBDIRS += proxmox


ACLOCAL_AMFLAGS = -I m4


README: $(srcdir)/README.md
	cp $(srcdir)/README.md README


ChangeLog: $(srcdir)/ChangeLog.md
	cp $(srcdir)/ChangeLog.md ChangeLog


NEWS: $(srcdir)/NEWS.md
	cp $(srcdir)/NEWS.md NEWS


deb/librawstor/changelog: $(srcdir)/ChangeLog.md $(srcdir)/.github/tools/deb-changelog.sh
	MAINTAINER="$(MAINTAINER)" $(srcdir)/.github/tools/deb-changelog.sh librawstor $(PACKAGE_VERSION_SHORT) $(PACKAGE_VERSION) $(srcdir)/ChangeLog.md $(srcdir)/changelog-authors.tsv > $@


deb/python3-rawstor/changelog: $(srcdir)/ChangeLog.md $(srcdir)/.github/tools/deb-changelog.sh
	MAINTAINER="$(MAINTAINER)" $(srcdir)/.github/tools/deb-changelog.sh rawstor $(PACKAGE_VERSION_SHORT) $(PACKAGE_VERSION) $(srcdir)/ChangeLog.md $(srcdir)/changelog-authors.tsv > $@


deb/rawstor-csi/changelog: $(srcdir)/ChangeLog.md $(srcdir)/.github/tools/deb-changelog.sh
	MAINTAINER="$(MAINTAINER)" $(srcdir)/.github/tools/deb-changelog.sh rawstor-csi $(PACKAGE_VERSION_SHORT) $(PACKAGE_VERSION) $(srcdir)/ChangeLog.md $(srcdir)/changelog-authors.tsv > $@


deb/rawstor-proxmox/changelog: $(srcdir)/ChangeLog.md $(srcdir)/.github/tools/deb-changelog.sh
	MAINTAINER="$(MAINTAINER)" $(srcdir)/.github/tools/deb-changelog.sh rawstor-proxmox $(PACKAGE_VERSION_SHORT) $(PACKAGE_VERSION) $(srcdir)/ChangeLog.md $(srcdir)/changelog-authors.tsv > $@


EXTRA_DIST = deb/librawstor/compat \
             deb/librawstor/format \
             deb/librawstor/librawstor.install \
             deb/librawstor/librawstor-dev.install \
             deb/librawstor/librawstor-rdma.install \
             deb/librawstor/librawstor-uring.install \
             deb/librawstor/rawstor-ost.install \
             deb/librawstor/rawstor-ost.postinst \
             deb/librawstor/rawstor-ost.prerm \
             deb/librawstor/rawstor-vhost.install \
             deb/librawstor/rawstor-vhost.postinst \
             deb/librawstor/rawstor-vhost.prerm \
             deb/librawstor/rawstor-vduse.install \
             deb/librawstor/rawstor-vduse.postinst \
             deb/librawstor/rawstor-vduse.prerm \
             deb/librawstor/rawstor-mds.install \
             deb/librawstor/rawstor-mds.postinst \
             deb/librawstor/rawstor-mds.prerm \
             deb/librawstor/rules \
             deb/python3-rawstor/compat \
             deb/python3-rawstor/format \
             deb/python3-rawstor/rules \
             deb/rawstor-csi/compat \
             deb/rawstor-csi/format \
             deb/rawstor-csi/rules \
             deb/rawstor-proxmox/compat \
             deb/rawstor-proxmox/format \
             deb/rawstor-proxmox/rules \
             systemd/rawstor-ost@.service \
             systemd/rawstor-vhost@.service \
             systemd/rawstor-vduse@.service \
             systemd/rawstor-vduse.conf \
             systemd/rawstor-mds@.service \
             udev/60-rawstor-vduse.rules \
             .github/tools/deb-changelog.sh \
             ChangeLog.md \
             README.md \
             docs \
             CONTRIBUTING.md \
             NEWS.md \
             changelog-authors.tsv


CLEANFILES = ChangeLog \
             README \
             NEWS \
             deb/librawstor/changelog \
             deb/python3-rawstor/changelog \
             deb/rawstor-csi/changelog \
             deb/rawstor-proxmox/changelog


if ENABLE_TESTS

if ENABLE_VDUSE_BACKEND
ENABLE_VDUSE_BACKEND = yes
else
ENABLE_VDUSE_BACKEND = no
endif

if WITH_LIBXXHASH
if WITH_LIBURING
    ENABLE_LOGSTORE = yes
endif
endif

# The module is not installed yet: point the tests at the one just built.
TEST_ENV =
if WITH_LIBURING
TEST_ENV += RAWSTOR_OPTS_RAWIO_URING_PLUGIN=$(abs_top_builddir)/librawio/src/.libs/librawio-uring.so
endif
if WITH_RDMA
TEST_ENV += RAWSTOR_OPTS_RDMA_PLUGIN=$(abs_top_builddir)/librawrdma/src/.libs/librawrdma-verbs.so
endif

test: all
	@tmp=$$(mktemp -d) && tmp=$$(cd "$$tmp" && pwd) && TMPDIR="$$tmp" $(MAKE) TMPDIR="$$tmp" test-run; res=$$?; rm -rf -- "$$tmp"; exit $$res

test-run:
	$(TEST_ENV) make -C proxmox test
	$(TEST_ENV) make -C librawstd test
	$(TEST_ENV) make -C librawio test
	@if [ "x$(ENABLE_LOGSTORE)" = "xyes" ]; then \
	  $(TEST_ENV) make -C librawlogstore test; \
	fi
	$(TEST_ENV) make -C librawthread test
	$(TEST_ENV) make -C librawtls test
	@if [ "x$(WITH_RDMA)" = "xyes" ]; then \
	  $(TEST_ENV) make -C librawrdma test; \
	fi
	$(TEST_ENV) make -C vhost test
	@if [ "x$(ENABLE_VDUSE_BACKEND)" = "xyes" ]; then \
	  $(TEST_ENV) make -C vduse test; \
	fi
	$(TEST_ENV) make -C tests test
	$(TEST_ENV) make -C ost test
	$(TEST_ENV) make -C mds test
	@if [ "x$(WITH_PYTHON3)" = "xyes" ]; then \
	  $(TEST_ENV) make -C pyrawstor test; \
	fi
	@if [ "x$(WITH_CSI)" = "xyes" ]; then \
	  $(TEST_ENV) make -C csi test; \
	fi

.PHONY: test test-run
endif
EXTRA_DIST += \
	.github/tools/check-logstore-tla.sh \
	spec/RawLogStore.tla \
	spec/RawLogStore.cfg \
	spec/RawLogStoreBuggy.cfg \
	spec/RawLogStoreSkipFence.cfg \
	spec/RawLogStoreTwoLba.cfg \
	spec/RawLogStoreVulnerable.cfg \
	spec/RawLogStoreSnapshots.tla \
	spec/RawLogStoreSnapshots.cfg \
	spec/RawLogStoreDropHistory.cfg \
	spec/RawLogStoreSkipDrain.cfg
