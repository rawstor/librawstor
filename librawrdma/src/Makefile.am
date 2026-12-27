# librawrdma.la is what the hosts link: the loader of the module. The module
# is librawrdma-verbs.so, the only part that needs libibverbs.
noinst_LTLIBRARIES = librawrdma.la \
                     librawrdma-sessions.la


AM_CXXFLAGS = $(GENERIC_CXXFLAGS) \
              $(ASAN_CFLAGS) \
              $(COVERAGE_CFLAGS) \
              -I$(top_srcdir)/librawrdma/include \
              -I$(top_srcdir)/librawio/include \
              -I$(top_srcdir)/librawstd/include \
              -I$(top_srcdir)/include \
              -DRAWRDMA_PLUGIN_PATH='"$(pkglibdir)/librawrdma-verbs.so"'

AM_LDFLAGS = $(ASAN_LDFLAGS) $(COVERAGE_LDFLAGS)


librawrdma_la_SOURCES = $(top_srcdir)/librawrdma/include/rawrdma/provider.hpp \
                        provider.cpp

librawrdma_sessions_la_SOURCES = $(top_srcdir)/librawrdma/include/rawrdma/client_session.hpp \
                                 $(top_srcdir)/librawrdma/include/rawrdma/device.hpp \
                                 $(top_srcdir)/librawrdma/include/rawrdma/qp.hpp \
                                 $(top_srcdir)/librawrdma/include/rawrdma/server_session.hpp \
                                 client_session.cpp \
                                 device.cpp \
                                 qp.cpp \
                                 server_session.cpp
librawrdma_sessions_la_CXXFLAGS = $(AM_CXXFLAGS) $(IBVERBS_CFLAGS)


pkglib_LTLIBRARIES = librawrdma-verbs.la

librawrdma_verbs_la_SOURCES = verbs_plugin.cpp
librawrdma_verbs_la_CXXFLAGS = $(AM_CXXFLAGS) $(IBVERBS_CFLAGS)
librawrdma_verbs_la_LDFLAGS = $(AM_LDFLAGS) -module -avoid-version -shared
librawrdma_verbs_la_LIBADD = librawrdma-sessions.la $(IBVERBS_LIBS)
