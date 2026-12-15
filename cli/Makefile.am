bin_PROGRAMS = rawstor

AM_CFLAGS = $(GENERIC_CFLAGS) \
            $(ASAN_CFLAGS) \
            $(COVERAGE_CFLAGS) \
            -I$(top_srcdir)/librawstd/include \
            -I$(top_srcdir)/librawio/include \
            -I$(top_srcdir)/include

AM_CXXFLAGS = $(GENERIC_CXXFLAGS) \
              $(ASAN_CFLAGS) \
              $(COVERAGE_CFLAGS) \
              -I$(top_srcdir)/librawstd/include \
              -I$(top_srcdir)/librawio/include \
              -I$(top_srcdir)/include \
              -I$(top_srcdir)/src/3rdparty

AM_LDFLAGS = $(ASAN_LDFLAGS) $(COVERAGE_LDFLAGS)


rawstor_SOURCES = chunks.c \
                  chunks.h \
                  create.c \
                  create.h \
                  image.c \
                  image.h \
                  info.c \
                  info.h \
                  list.c \
                  list.h \
                  locations.c \
                  locations.h \
                  main.c \
                  output.cpp \
                  output.h \
                  migrate.c \
                  migrate.h \
                  pki.c \
                  pki.h \
                  rawio_sync.c \
                  rawio_sync.h \
                  remove.c \
                  remove.h \
                  resize.c \
                  resize.h \
                  resolve.c \
                  resolve.h \
                  show.c \
                  slots.c \
                  slots.h \
                  show.h \
                  create_version.c \
                  create_version.h \
                  testio.c \
                  testio.h

rawstor_LDADD = $(top_builddir)/src/librawstor.la \
                $(top_builddir)/librawstd/src/librawstd.la \
                -lstdc++
