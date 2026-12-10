noinst_LTLIBRARIES = librawlogstore.la


AM_CXXFLAGS = $(GENERIC_CXXFLAGS) \
              $(ASAN_CFLAGS) \
              $(LIBXXHASH_CFLAGS) \
              -I$(top_srcdir)/librawlogstore/include \
              -I$(top_srcdir)/librawio/include \
              -I$(top_srcdir)/librawstd/include

AM_LDFLAGS = $(ASAN_LDFLAGS)


librawlogstore_la_SOURCES = $(top_srcdir)/librawlogstore/include/rawlogstore/types.hpp \
                            $(top_srcdir)/librawlogstore/include/rawlogstore/block_device.hpp \
                            $(top_srcdir)/librawlogstore/include/rawlogstore/adaptive_map.hpp \
                            $(top_srcdir)/librawlogstore/include/rawlogstore/store.hpp \
                            $(top_srcdir)/librawlogstore/include/rawlogstore/rawio_adapter.hpp \
                            block_device.cpp \
                            adaptive_map.cpp \
                            store.cpp

librawlogstore_la_LIBADD = $(LIBXXHASH_LIBS)

if WITH_LIBURING
    AM_CXXFLAGS += $(LIBURING_CFLAGS)
    librawlogstore_la_LIBADD += $(LIBURING_LIBS)
endif
