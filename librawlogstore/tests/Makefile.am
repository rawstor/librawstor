noinst_PROGRAMS = test_primitives test_all test_boundaries test_wal_crash


AM_CXXFLAGS = $(GENERIC_CXXFLAGS) \
              $(ASAN_CFLAGS) \
              $(COVERAGE_CFLAGS) \
              $(LIBXXHASH_CFLAGS) \
              -I$(top_srcdir)/librawlogstore/include \
              -I$(top_srcdir)/librawlogstore/src \
              -I$(top_srcdir)/librawio/include \
              -I$(top_srcdir)/librawstd/include \
              -I$(top_srcdir)/librawthread/include \
              -I$(top_srcdir)/include

AM_LDFLAGS = $(ASAN_LDFLAGS) $(COVERAGE_LDFLAGS) $(PLUGIN_HOST_LDFLAGS)


test_all_SOURCES = test_store.cpp test_devices.cpp test_devices.hpp
test_all_CXXFLAGS = $(AM_CXXFLAGS) -DRAWLOG_TESTING
test_all_LDADD = $(top_builddir)/librawlogstore/src/librawlogstore_test.la \
                 $(top_builddir)/librawthread/src/librawthread.la \
                 $(top_builddir)/librawio/src/librawio.la \
                 $(top_builddir)/librawstd/src/librawstd.la \
                 $(LIBXXHASH_LIBS)


test_primitives_SOURCES = test_primitives.cpp test_devices.cpp test_devices.hpp
test_primitives_CXXFLAGS = $(test_all_CXXFLAGS)
test_primitives_LDADD = $(test_all_LDADD)

test_boundaries_SOURCES = test_boundaries.cpp test_devices.cpp test_devices.hpp
test_boundaries_CXXFLAGS = $(test_all_CXXFLAGS)
test_boundaries_LDADD = $(test_all_LDADD)

test_wal_crash_SOURCES = test_wal_crash.cpp test_devices.cpp test_devices.hpp
test_wal_crash_CXXFLAGS = $(test_all_CXXFLAGS)
test_wal_crash_LDADD = $(test_all_LDADD)

test: all
	./test_primitives
	./test_all
	./test_boundaries
	./test_wal_crash

.PHONY: test
