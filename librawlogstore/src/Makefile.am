noinst_LTLIBRARIES = librawlogstore.la

if ENABLE_TESTS
    noinst_LTLIBRARIES += librawlogstore_test.la
endif


AM_CXXFLAGS = $(GENERIC_CXXFLAGS) \
              $(ASAN_CFLAGS) \
              $(COVERAGE_CFLAGS) \
              $(LIBXXHASH_CFLAGS) \
              -I$(top_srcdir)/librawlogstore/include \
              -I$(top_srcdir)/librawio/include \
              -I$(top_srcdir)/librawstd/include

AM_LDFLAGS = $(ASAN_LDFLAGS) $(COVERAGE_LDFLAGS)


librawlogstore_common_sources = $(top_srcdir)/librawlogstore/include/rawlogstore/types.hpp \
                                $(top_srcdir)/librawlogstore/include/rawlogstore/block_device.hpp \
                                $(top_srcdir)/librawlogstore/include/rawlogstore/adaptive_map.hpp \
                                $(top_srcdir)/librawlogstore/include/rawlogstore/store.hpp \
                                $(top_srcdir)/librawlogstore/include/rawlogstore/rawio_adapter.hpp \
                                block_device.cpp \
                                adaptive_map.cpp \
                                io_batch.hpp \
                                store_internal.hpp \
                                store.cpp \
                                io.cpp \
                                flush.cpp \
                                compaction.cpp \
                                recovery.cpp \
                                transaction.cpp \
                                snapshot.cpp

librawlogstore_la_SOURCES = $(librawlogstore_common_sources)
librawlogstore_test_la_SOURCES = $(librawlogstore_common_sources) \
                                 test_hooks.cpp \
                                 test_hooks.hpp
librawlogstore_test_la_CXXFLAGS = $(AM_CXXFLAGS) -DRAWLOG_TESTING

librawlogstore_la_LIBADD = $(LIBXXHASH_LIBS)
librawlogstore_test_la_LIBADD = $(librawlogstore_la_LIBADD)

if WITH_LIBURING
    AM_CXXFLAGS += $(LIBURING_CFLAGS)
    librawlogstore_la_LIBADD += $(LIBURING_LIBS)
endif
