noinst_PROGRAMS = test_all


AM_CXXFLAGS = $(GENERIC_CXXFLAGS) \
              $(ASAN_CFLAGS) \
              $(COVERAGE_CFLAGS) \
              $(GTEST_CFLAGS) \
              -I$(top_srcdir)/librawstd/include \
              -I$(top_srcdir)/librawio/include \
              -I$(top_srcdir)/librawthread/include \
              -I$(top_srcdir)/librawtls/include \
              -I$(top_srcdir)/librawtls/tests \
              $(OPENSSL_CFLAGS) \
              -I$(top_srcdir)/include \
              -I$(top_srcdir)/src \
              -I$(top_srcdir)/ost/include
if WITH_RDMA
AM_CXXFLAGS += $(IBVERBS_CFLAGS) -I$(top_srcdir)/librawrdma/include
endif

AM_LDFLAGS = $(ASAN_LDFLAGS) $(COVERAGE_LDFLAGS) -pthread \
             $(OPENSSL_LIBS) \
             $(GTEST_LIBS)


test_all_SOURCES = main.cpp \
                   ost_server.hpp \
                   tls_process.hpp \
                   owner.hpp \
                   ports.hpp \
                   rawio_sync.hpp \
                   register.hpp \
                   revision.hpp \
                   server.cpp \
                   server.hpp \
                   session.cpp \
                   session.hpp \
                   stderr_capture.hpp \
                   tmp_dir.cpp \
                   tmp_dir.hpp \
                   test_blk_backend.cpp \
                   test_blk_missing.cpp \
                   test_chunk.cpp \
                   test_io.cpp \
                   test_lifecycle.cpp \
                   test_list.cpp \
                   test_location_info.cpp \
                   test_tls.cpp \
                   test_member_state.cpp \
                   test_meta_cache.cpp \
                   test_subprocess.cpp \
                   test_account.cpp \
                   test_session_replace.cpp \
                   test_mirror.cpp \
                   test_multichunk.cpp \
                   test_multiqueue.cpp \
                   test_object_errors.cpp \
                   test_opts.cpp \
                   test_pagination_token.cpp \
                   test_pki.cpp \
                   test_register.cpp \
                   test_rate_pacer.cpp \
                   test_target.cpp

if WITH_LIBXXHASH
AM_CXXFLAGS += -I$(top_srcdir)/librawlogstore/include
test_all_SOURCES += test_raw_backend.cpp \
                    test_ec_ost.cpp
endif

# Object::create_version()/version_remove()'s real MDS+OST wire path
# needs a live rawstor::mdsserver::Server + rawstor::ostserver::Server pair
# (object_env.*).
AM_CXXFLAGS += -pthread \
               -I$(top_srcdir)/mds/include \
               $(SQLITE3_CFLAGS)
AM_LDFLAGS += -pthread
test_all_SOURCES += object_env.cpp \
                    object_env.hpp \
                    test_barrier.cpp \
                    test_plan_wire.cpp \
                    test_image.cpp \
                    test_tls_mds.cpp \
                    test_object.cpp \
                    test_quorum_recovery.cpp \
                    test_resync_stress.cpp \
                    test_registration.cpp \
                    test_witness.cpp

# The server libraries come before librawstor, which they take symbols from.
test_all_LDADD = $(top_builddir)/ost/src/libost.la \
                 $(top_builddir)/mds/src/libmds.la \
                 $(top_builddir)/mds/src/libmdsstore.la \
                 $(top_builddir)/src/librawstor.la \
                 $(SQLITE3_LIBS) \
                 -lstdc++

if WITH_RDMA
test_all_SOURCES += test_rdma.cpp
test_all_LDADD += $(top_builddir)/librawrdma/src/librawrdma-sessions.la \
                  $(IBVERBS_LIBS)
endif


test: all
	./test_all


.PHONY: test
