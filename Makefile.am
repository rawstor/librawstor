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
           vhost-qemu \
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


EXTRA_DIST = deb/librawstor/compat \
             deb/librawstor/format \
             deb/librawstor/librawstor.install \
             deb/librawstor/librawstor-dev.install \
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
             systemd/rawstor-ost@.service \
             systemd/rawstor-vhost@.service \
             systemd/rawstor-vduse@.service \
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
             deb/python3-rawstor/changelog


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

test: all
	make -C librawstd test
	make -C librawio test
	@if [ "x$(ENABLE_LOGSTORE)" = "xyes" ]; then \
	  make -C librawlogstore test; \
	fi
	make -C librawthread test
	make -C librawtls test
	@if [ "x$(WITH_RDMA)" = "xyes" ]; then \
	  make -C librawrdma test; \
	fi
	make -C vhost test
	@if [ "x$(ENABLE_VDUSE_BACKEND)" = "xyes" ]; then \
	  make -C vduse test; \
	fi
	make -C tests test
	make -C ost test
	make -C mds test
	@if [ "x$(WITH_PYTHON3)" = "xyes" ]; then \
	  make -C pyrawstor test; \
	fi

.PHONY: test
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
