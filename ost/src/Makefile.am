noinst_LTLIBRARIES = libost.la

bin_PROGRAMS = rawstor-ost

AM_CXXFLAGS = $(GENERIC_CXXFLAGS) \
              $(ASAN_CFLAGS) \
              $(COVERAGE_CFLAGS) \
              -pthread \
              -I$(top_srcdir)/ost/include \
              -I$(top_srcdir)/librawstd/include \
              -I$(top_srcdir)/librawio/include \
              -I$(top_srcdir)/librawthread/include \
              -I$(top_srcdir)/librawtls/include \
              -I$(top_srcdir)/include \
              -I$(top_srcdir)/src

if WITH_RDMA
AM_CXXFLAGS += $(IBVERBS_CFLAGS) -I$(top_srcdir)/librawrdma/include
endif

AM_LDFLAGS = $(ASAN_LDFLAGS) $(COVERAGE_LDFLAGS) \
             -pthread


libost_la_SOURCES = $(top_srcdir)/ost/include/ost/server.hpp \
                    $(top_srcdir)/ost/include/ost/client.hpp \
                    $(top_srcdir)/ost/include/ost/freeze_gate.hpp \
                    $(top_srcdir)/ost/include/ost/registrar.hpp \
                    freeze_gate.cpp \
                    registrar.cpp \
                    server.cpp \
                    client.cpp

rawstor_ost_SOURCES = main.cpp

rawstor_ost_LDADD = libost.la \
                    $(top_builddir)/src/librawstor.la \
                    $(top_builddir)/librawstd/src/librawstd.la \
                    -lstdc++

if WITH_RDMA
rawstor_ost_LDADD += $(top_builddir)/librawrdma/src/librawrdma.la $(IBVERBS_LIBS)
endif
