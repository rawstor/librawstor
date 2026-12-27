noinst_PROGRAMS = test_all


AM_CXXFLAGS = $(GENERIC_CXXFLAGS) \
              $(ASAN_CFLAGS) \
              $(COVERAGE_CFLAGS) \
              $(GTEST_CFLAGS) \
              -I$(top_srcdir)/librawstd/include \
              -I$(top_srcdir)/librawio/src \
              -I$(top_srcdir)/librawio/include \
              -I$(top_srcdir)/include

AM_LDFLAGS = $(ASAN_LDFLAGS) $(COVERAGE_LDFLAGS) $(PLUGIN_HOST_LDFLAGS) \
             $(GTEST_LIBS)


test_all_SOURCES = main.cpp \
                   fixture.hpp \
                   fixture.cpp \
                   server.hpp \
                   server.cpp \
                   socket.hpp \
                   socket.cpp \
                   test_basics.cpp \
                   test_cancel.cpp \
                   test_file.cpp \
                   test_flow.cpp \
                   test_multiplex.cpp \
                   test_multishot.cpp \
                   test_overflow.cpp \
                   test_pollhup.cpp \
                   test_rawio_c_api.cpp \
                   test_shutdown.cpp \
                   test_timeout.cpp \
                   test_with_timeout.cpp
test_all_LDADD = $(top_builddir)/librawio/src/librawio.la \
                 $(top_builddir)/librawstd/src/librawstd.la


if WITH_LIBURING
# The backend RAWSTOR_OPTS_RAWIO names, both if it is not set.
test: all
	for rawio in $${RAWSTOR_OPTS_RAWIO:-uring libc}; do \
	    echo "RAWSTOR_OPTS_RAWIO=$$rawio"; \
	    RAWSTOR_OPTS_RAWIO=$$rawio \
	    RAWSTOR_OPTS_RAWIO_URING_PLUGIN=$(abs_top_builddir)/librawio/src/.libs/librawio-uring.so \
	    ./test_all || exit 1; \
	done
else
test: all
	./test_all
endif


.PHONY: test
