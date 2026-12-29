bin_PROGRAMS = rawstor-mds

noinst_LTLIBRARIES = libmdsstore.la libmds.la


AM_CXXFLAGS = $(GENERIC_CXXFLAGS) \
              $(SQLITE3_CFLAGS) \
              $(LIBPQ_CFLAGS) \
              $(ASAN_CFLAGS) \
              $(COVERAGE_CFLAGS) \
              -I$(top_srcdir)/mds/include \
              -I$(top_srcdir)/librawstd/include \
              -I$(top_srcdir)/librawio/include \
              -I$(top_srcdir)/librawthread/include \
              -I$(top_srcdir)/librawtls/include \
              -I$(top_srcdir)/include \
              -I$(top_srcdir)/src

AM_LDFLAGS = $(ASAN_LDFLAGS) $(COVERAGE_LDFLAGS)


libmdsstore_la_SOURCES = ballot_box.cpp \
                         $(top_srcdir)/mds/include/mds/ballot_box.hpp \
                         database.cpp \
                         database.hpp \
                         sqlite_database.cpp \
                         sqlite_database.hpp \
                         placement.cpp \
                         $(top_srcdir)/mds/include/mds/placement.hpp \
                         store.cpp \
                         $(top_srcdir)/mds/include/mds/store.hpp \
                         topology.cpp \
                         $(top_srcdir)/mds/include/mds/topology.hpp

if WITH_LIBPQ
libmdsstore_la_SOURCES += postgres_database.cpp \
                          postgres_database.hpp
endif

libmdsstore_la_LIBADD = $(SQLITE3_LIBS) $(LIBPQ_LIBS)

# Split out from rawstor_mds_SOURCES (matching ost/src/Makefile.am's own
# libost.la split) so tests/ can drive a real mdsserver::Server in-process,
# the same way ost/tests/ already reuses ost::Server -- without this,
# Object::create_version()/version_remove()'s actual MDS wire path would be
# untestable outside of spawning the rawstor-mds binary itself.
libmds_la_SOURCES = opts.cpp \
                    $(top_srcdir)/mds/include/mds/db_pool.hpp \
                    $(top_srcdir)/mds/include/mds/plan_ender.hpp \
                    plan_ender.cpp \
                    $(top_srcdir)/mds/include/mds/reconciler.hpp \
                    reconciler.cpp \
                    $(top_srcdir)/mds/include/mds/opts.hpp \
                    server.cpp \
                    $(top_srcdir)/mds/include/mds/server.hpp \
                    client.cpp \
                    $(top_srcdir)/mds/include/mds/client.hpp

rawstor_mds_SOURCES = main.cpp

rawstor_mds_LDADD = libmds.la \
                    libmdsstore.la \
                    $(top_builddir)/src/librawstor.la \
                    $(top_builddir)/librawstd/src/librawstd.la \
                    $(SQLITE3_LIBS) \
                    $(LIBPQ_LIBS)
