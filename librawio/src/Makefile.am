noinst_LTLIBRARIES = librawio.la


AM_CFLAGS = $(GENERIC_CFLAGS) \
            $(ASAN_CFLAGS) \
            $(COVERAGE_CFLAGS) \
            -I$(top_srcdir)/librawio/include \
            -I$(top_srcdir)/librawstd/include \
            -I$(top_srcdir)/include

AM_CXXFLAGS = $(GENERIC_CXXFLAGS) \
              $(ASAN_CFLAGS) \
              $(COVERAGE_CFLAGS) \
              -I$(top_srcdir)/librawio/include \
              -I$(top_srcdir)/librawstd/include \
              -I$(top_srcdir)/include

AM_LDFLAGS = $(ASAN_LDFLAGS) $(COVERAGE_LDFLAGS)


librawio_la_SOURCES = $(top_srcdir)/librawio/include/rawio/awaitable.hpp \
                      $(top_srcdir)/librawio/include/rawio/queue.hpp \
                      $(top_srcdir)/librawio/include/rawio/stream.hpp \
                      $(top_srcdir)/librawio/include/rawio/with_timeout.hpp \
                      queue.cpp \
                      rawio.cpp

librawio_la_LIBADD =


if LIBURING_PLUGIN
    # The libc backend is part of the library, the io_uring one is a module
    # loaded at runtime (backend.cpp).
    AM_CXXFLAGS += -DRAWIO_URING_PLUGIN_PATH='"$(pkglibdir)/librawio-uring.so"'
    librawio_la_SOURCES += backend.cpp \
                           backend.hpp

    pkglib_LTLIBRARIES = librawio-uring.la
    librawio_uring_la_SOURCES = uring_buffer.cpp \
                                uring_buffer.hpp \
                                uring_plugin.cpp \
                                uring_queue.cpp \
                                uring_queue.hpp
    librawio_uring_la_CXXFLAGS = $(AM_CXXFLAGS) $(LIBURING_CFLAGS)
    librawio_uring_la_LDFLAGS = $(AM_LDFLAGS) -module -avoid-version -shared
    librawio_uring_la_LIBADD = $(LIBURING_LIBS)
endif

if BUILTIN_URING
    AM_CFLAGS += $(LIBURING_CFLAGS)
    AM_CXXFLAGS += $(LIBURING_CFLAGS)
    librawio_la_SOURCES += uring_buffer.cpp \
                           uring_buffer.hpp \
                           uring_queue.cpp \
                           uring_queue.hpp
    librawio_la_LIBADD += $(LIBURING_LIBS)
endif

if LIBC_BACKEND
    AM_CFLAGS += -pthread
    AM_CXXFLAGS += -pthread
    librawio_la_SOURCES += libc_op.hpp \
                           libc_pool.cpp \
                           libc_pool.hpp \
                           libc_queue.cpp \
                           libc_queue.hpp \
                           libc_stream.cpp \
                           libc_stream.hpp
    librawio_la_LIBADD += -lpthread
endif
