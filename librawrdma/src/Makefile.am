noinst_LTLIBRARIES = librawrdma.la


AM_CXXFLAGS = $(GENERIC_CXXFLAGS) \
              $(ASAN_CFLAGS) \
              $(COVERAGE_CFLAGS) \
              $(IBVERBS_CFLAGS) \
              -I$(top_srcdir)/librawrdma/include \
              -I$(top_srcdir)/librawio/include \
              -I$(top_srcdir)/librawstd/include \
              -I$(top_srcdir)/include

AM_LDFLAGS = $(ASAN_LDFLAGS) $(COVERAGE_LDFLAGS)


librawrdma_la_SOURCES = $(top_srcdir)/librawrdma/include/rawrdma/client_session.hpp \
                        $(top_srcdir)/librawrdma/include/rawrdma/device.hpp \
                        $(top_srcdir)/librawrdma/include/rawrdma/qp.hpp \
                        $(top_srcdir)/librawrdma/include/rawrdma/server_session.hpp \
                        client_session.cpp \
                        device.cpp \
                        qp.cpp \
                        server_session.cpp

librawrdma_la_LIBADD = $(IBVERBS_LIBS)
