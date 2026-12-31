noinst_LTLIBRARIES = librawstd.la


AM_CFLAGS = $(GENERIC_CFLAGS) \
            $(ASAN_CFLAGS) \
            $(COVERAGE_CFLAGS) \
            -I$(top_srcdir)/librawstd/include \
            -I$(top_srcdir)/include

AM_CXXFLAGS = $(GENERIC_CXXFLAGS) \
              $(ASAN_CFLAGS) \
              $(COVERAGE_CFLAGS) \
              -I$(top_srcdir)/librawstd/include \
              -I$(top_srcdir)/include

AM_LDFLAGS = $(ASAN_LDFLAGS) $(COVERAGE_LDFLAGS)


librawstd_la_SOURCES = $(top_srcdir)/librawstd/include/rawstd/caspaxos.hpp \
                       $(top_srcdir)/librawstd/include/rawstd/coro.hpp \
                       $(top_srcdir)/librawstd/include/rawstd/endian.h \
                       $(top_srcdir)/librawstd/include/rawstd/env.h \
                       $(top_srcdir)/librawstd/include/rawstd/erasure_code.hpp \
                       $(top_srcdir)/librawstd/include/rawstd/exitcode.h \
                       $(top_srcdir)/librawstd/include/rawstd/fsm.hpp \
                       $(top_srcdir)/librawstd/include/rawstd/gcc.h \
                       $(top_srcdir)/librawstd/include/rawstd/gpp.hpp \
                       $(top_srcdir)/librawstd/include/rawstd/hash.h \
                       $(top_srcdir)/librawstd/include/rawstd/iovec.h \
                       $(top_srcdir)/librawstd/include/rawstd/list.h \
                       $(top_srcdir)/librawstd/include/rawstd/logging.h \
                       $(top_srcdir)/librawstd/include/rawstd/logging.hpp \
                       $(top_srcdir)/librawstd/include/rawstd/mempool.h \
                       $(top_srcdir)/librawstd/include/rawstd/mempool.hpp \
                       $(top_srcdir)/librawstd/include/rawstd/notify.h \
                       $(top_srcdir)/librawstd/include/rawstd/pipe.hpp \
                       $(top_srcdir)/librawstd/include/rawstd/plugin.hpp \
                       $(top_srcdir)/librawstd/include/rawstd/ringbuf.hpp \
                       $(top_srcdir)/librawstd/include/rawstd/socket.h \
                       $(top_srcdir)/librawstd/include/rawstd/startup.hpp \
                       $(top_srcdir)/librawstd/include/rawstd/stats.hpp \
                       $(top_srcdir)/librawstd/include/rawstd/target.h \
                       $(top_srcdir)/librawstd/include/rawstd/threading.h \
                       $(top_srcdir)/librawstd/include/rawstd/units.h \
                       $(top_srcdir)/librawstd/include/rawstd/uri.hpp \
                       $(top_srcdir)/librawstd/include/rawstd/uuid.h \
                       $(top_srcdir)/librawstd/include/rawstd/zero.h \
                       env.c \
                       erasure_code.cpp \
                       exitcode.c \
                       hash.c \
                       hash_simd.h \
                       hash_simd_impl.h \
                       iovec.c \
                       list.c \
                       logging.cpp \
                       mempool.c \
                       notify.c \
                       pipe.cpp \
                       socket.c \
                       startup.cpp \
                       stats.cpp \
                       target.c \
                       threading.c \
                       units.c \
                       uri.cpp \
                       uuid.c \
                       uuid_internals.h \
                       zero.c

nodist_librawstd_la_SOURCES = \
    $(top_builddir)/librawstd/include/rawstd/logging_config.h

librawstd_la_LIBADD =


if WITH_LIBXXHASH
    AM_CFLAGS += $(LIBXXHASH_CFLAGS)
    librawstd_la_LIBADD += $(LIBXXHASH_LIBS)
endif

if WITH_XXHASH_AVX2
    noinst_LTLIBRARIES += librawstd_hash_avx2.la
    librawstd_hash_avx2_la_SOURCES = hash_avx2.c hash_simd.h hash_simd_impl.h
    librawstd_hash_avx2_la_CFLAGS = $(AM_CFLAGS) -mavx2
    librawstd_la_LIBADD += librawstd_hash_avx2.la
endif

if WITH_XXHASH_AVX512
    noinst_LTLIBRARIES += librawstd_hash_avx512.la
    librawstd_hash_avx512_la_SOURCES = hash_avx512.c hash_simd.h hash_simd_impl.h
    librawstd_hash_avx512_la_CFLAGS = $(AM_CFLAGS) -mavx512f
    librawstd_la_LIBADD += librawstd_hash_avx512.la
endif
