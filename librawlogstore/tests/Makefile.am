noinst_PROGRAMS = test_all


AM_CXXFLAGS = $(GENERIC_CXXFLAGS) \
              $(ASAN_CFLAGS) \
              $(COVERAGE_CFLAGS) \
              $(LIBXXHASH_CFLAGS) \
              -I$(top_srcdir)/librawlogstore/include \
              -I$(top_srcdir)/librawlogstore/src \
              -I$(top_srcdir)/librawio/include \
              -I$(top_srcdir)/librawstd/include \
              -I$(top_srcdir)/include

AM_LDFLAGS = $(ASAN_LDFLAGS) $(COVERAGE_LDFLAGS)

if WITH_LIBURING
    AM_CXXFLAGS += $(LIBURING_CFLAGS)
endif


test_all_SOURCES = test_store_core.cpp test_devices.cpp test_devices.hpp
test_all_CXXFLAGS = $(AM_CXXFLAGS) -DRAWLOG_TESTING
test_all_LDADD = $(top_builddir)/librawlogstore/src/librawlogstore_test.la \
                 $(top_builddir)/librawio/src/librawio.la \
                 $(top_builddir)/librawstd/src/librawstd.la \
                 $(LIBXXHASH_LIBS)

if WITH_LIBURING
    test_all_LDADD += $(LIBURING_LIBS)
endif


test: all
	./test_all

.PHONY: test
