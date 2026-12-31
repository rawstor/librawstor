noinst_PROGRAMS = test_all


AM_CXXFLAGS = $(GENERIC_CXXFLAGS) \
              $(ASAN_CFLAGS) \
              $(COVERAGE_CFLAGS) \
              $(GTEST_CFLAGS) \
              -I$(top_srcdir)/librawstd/src \
              -I$(top_srcdir)/librawstd/include \
              -I$(top_srcdir)/include

AM_LDFLAGS = $(ASAN_LDFLAGS) $(COVERAGE_LDFLAGS) \
             $(GTEST_LIBS)

if WITH_LIBXXHASH
    AM_CXXFLAGS += $(LIBXXHASH_CFLAGS)
endif


test_all_SOURCES = test_caspaxos.cpp \
                   test_coro.cpp \
                   test_env.cpp \
                   test_erasure_code.cpp \
                   test_fsm.cpp \
                   test_hash.cpp \
                   test_iovec.cpp \
                   test_list.cpp \
                   test_mempool.cpp \
                   test_notify.cpp \
                   test_pipe.cpp \
                   test_ringbuf.cpp \
                   test_socket.cpp \
                   test_startup.cpp \
                   test_target.cpp \
                   test_threading.cpp \
                   test_units.cpp \
                   test_uri.cpp \
                   test_uuid.cpp \
                   test_zero.cpp
test_all_LDADD = $(top_builddir)/librawstd/src/librawstd.la -lgtest_main


test: all
	./test_all


.PHONY: test
