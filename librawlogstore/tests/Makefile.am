noinst_PROGRAMS = test_all logstore_stress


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


test_all_SOURCES = test_store.cpp history.hpp test_devices.cpp test_devices.hpp
test_all_CXXFLAGS = $(AM_CXXFLAGS) -DRAWLOG_TESTING
test_all_LDADD = $(top_builddir)/librawlogstore/src/librawlogstore_test.la \
                 $(top_builddir)/librawio/src/librawio.la \
                 $(top_builddir)/librawstd/src/librawstd.la \
                 $(LIBXXHASH_LIBS)

if WITH_LIBURING
    test_all_LDADD += $(LIBURING_LIBS)
endif


logstore_stress_SOURCES = logstore_stress.cpp history.hpp test_devices.cpp test_devices.hpp
logstore_stress_CXXFLAGS = $(test_all_CXXFLAGS)
logstore_stress_LDADD = $(test_all_LDADD)

test: all
	./test_all
	./logstore_stress 83 256

.PHONY: test
