noinst_PROGRAMS = test_all


AM_CXXFLAGS = $(GENERIC_CXXFLAGS) \
              $(ASAN_CFLAGS) \
              $(COVERAGE_CFLAGS) \
              $(GTEST_CFLAGS) \
              -I$(top_srcdir)/librawstd/include \
              -I$(top_srcdir)/librawio/include \
              -I$(top_srcdir)/librawthread/include \
              -I$(top_srcdir)/librawtls/include \
              -I$(top_srcdir)/include \
              -I$(top_srcdir)/ost/include \
              -I$(top_srcdir)/src

if WITH_RDMA
AM_CXXFLAGS += $(IBVERBS_CFLAGS) -I$(top_srcdir)/librawrdma/include
endif

AM_LDFLAGS = $(ASAN_LDFLAGS) $(COVERAGE_LDFLAGS) \
             $(GTEST_LIBS)


test_all_SOURCES = client.cpp \
                   client.hpp \
                   main.cpp \
                   queue.cpp \
                   queue.hpp \
                   test_client.cpp \
                   test_freeze_gate.cpp \
                   tmp_dir.cpp \
                   tmp_dir.hpp
test_all_LDADD = $(top_builddir)/ost/src/libost.la \
                 $(top_builddir)/src/librawstor.la \
                 $(top_builddir)/librawstd/src/librawstd.la

if WITH_RDMA
test_all_LDADD += $(top_builddir)/librawrdma/src/librawrdma.la $(IBVERBS_LIBS)
endif


test: all
	./test_all


.PHONY: test
