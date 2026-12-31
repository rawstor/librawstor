lib_LTLIBRARIES = librawstor.la


AM_CFLAGS = $(GENERIC_CFLAGS) \
            $(LIBXXHASH_CFLAGS) \
            $(ASAN_CFLAGS) \
            $(COVERAGE_CFLAGS) \
            -I$(top_srcdir)/librawstd/include \
            -I$(top_srcdir)/librawio/include \
            -I$(top_srcdir)/librawthread/include \
            -I$(top_srcdir)/include

AM_CXXFLAGS = $(GENERIC_CXXFLAGS) \
              $(LIBXXHASH_CFLAGS) \
              $(OPENSSL_CFLAGS) \
              $(ASAN_CFLAGS) \
              $(COVERAGE_CFLAGS) \
              -I$(top_srcdir)/librawstd/include \
              -I$(top_srcdir)/librawio/include \
              -I$(top_srcdir)/librawthread/include \
              -I$(top_srcdir)/librawtls/include \
              -I$(top_srcdir)/librawlogstore/include \
              -I$(top_srcdir)/include \
              -I$(top_srcdir)/src/3rdparty

if WITH_RDMA
AM_CXXFLAGS += -I$(top_srcdir)/librawrdma/include
endif

AM_LDFLAGS = $(ASAN_LDFLAGS) $(COVERAGE_LDFLAGS)


librawstor_base_ladir = $(includedir)

librawstor_base_la_HEADERS = $(top_srcdir)/include/rawstor.h

librawstor_ladir = $(includedir)/rawstor

librawstor_la_HEADERS = $(top_srcdir)/include/rawstor/list.h \
                        $(top_srcdir)/include/rawstor/location.h \
                        $(top_srcdir)/include/rawstor/object.h \
                        $(top_srcdir)/include/rawstor/pki.h \
                        $(top_srcdir)/include/rawstor/protocol.h \
                        $(top_srcdir)/include/rawstor/rawio.h \
                        $(top_srcdir)/include/rawstor/rawstor.h \
                        $(top_srcdir)/include/rawstor/target.h \
                        $(top_builddir)/include/rawstor/version.h

librawstor_la_SOURCES = 3rdparty/nlohmann/json.hpp \
                        backend.cpp \
                        backend.hpp \
                        blk_backend.cpp \
                        blk_backend.hpp \
                        chunk.cpp \
                        chunk_move.cpp \
                        chunk_move.hpp \
                        chunk.hpp \
                        ec_chunk.cpp \
                        ec_chunk.hpp \
                        file_backend.cpp \
                        file_backend.hpp \
                        image.cpp \
                        image.hpp \
                        list.c \
                        location.cpp \
                        location.hpp \
                        lvm_backend.cpp \
                        lvm_backend.hpp \
                        mds_backend.cpp \
                        mds_backend.hpp \
                        mds_plan.hpp \
                        object.cpp \
                        object.hpp \
                        opts.c \
                        opts.h \
                        pki.cpp \
                        plan_change.cpp \
                        plan_change.hpp \
                        wire_backend.cpp \
                        wire_backend.hpp \
                        wire_backend_op.hpp \
                        ost_backend.cpp \
                        ost_backend.hpp \
                        ost_registration.cpp \
                        ost_registration.hpp \
                        meta_cache.cpp \
                        meta_cache.hpp \
                        rawstor.cpp \
                        rate_pacer.cpp \
                        rate_pacer.hpp \
                        slot.cpp \
                        slot.hpp \
                        subprocess.cpp \
                        subprocess.hpp \
                        target.cpp \
                        target.hpp \
                        telemetry.cpp \
                        telemetry.hpp \
                        tls.cpp \
                        tls.hpp \
                        zfs_backend.cpp \
                        zfs_backend.hpp

librawstor_la_LDFLAGS = -version-info $(LIBRARY_VERSION)

librawstor_la_LIBADD = $(top_builddir)/librawthread/src/librawthread.la \
                       $(top_builddir)/librawtls/src/librawtls.la \
                       $(top_builddir)/librawio/src/librawio.la \
                       $(top_builddir)/librawstd/src/librawstd.la \
                       $(LIBXXHASH_LIBS) \
                       $(OPENSSL_LIBS) \
                       -lstdc++

if WITH_RDMA
librawstor_la_LIBADD += $(top_builddir)/librawrdma/src/librawrdma.la
endif

if WITH_LIBXXHASH
    librawstor_la_SOURCES += raw_backend.cpp \
                             raw_backend.hpp
    librawstor_la_LIBADD += $(top_builddir)/librawlogstore/src/librawlogstore.la
endif


pkgconfigdir = $(libdir)/pkgconfig

pkgconfig_DATA = rawstor.pc
