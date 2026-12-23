AC_INIT([librawstor], [m4_esyscmd_s(.github/tools/git-version.sh)])
AM_INIT_AUTOMAKE([1.9 tar-pax])

# AM_SILENT_RULES([yes])

AC_CONFIG_HEADERS([config.h])

AC_CANONICAL_HOST

AC_PROG_CC
AC_PROG_CXX

LT_INIT

AC_CONFIG_MACRO_DIRS([m4])

# rawstd::Stats::stddev() (librawstd/src/stats.cpp) uses std::sqrt(). A
# shared build gets libm transitively via libstdc++'s own dependency, but
# --disable-shared's static archives don't propagate that to consumers --
# add -lm to LIBS globally so every binary's link line gets it, rather
# than one static-only fixup per consumer (cli, ost, vhost, tests, ...).
AC_SEARCH_LIBS([sqrt], [m])


AC_SUBST([PACKAGE_VERSION_SHORT], [`echo ${PACKAGE_VERSION%%-*}`])
AC_SUBST([PACKAGE_VERSION_MAJOR], [`echo ${PACKAGE_VERSION_SHORT%%.*}`])
AC_SUBST([PACKAGE_VERSION_MINOR_PATCH], [`echo ${PACKAGE_VERSION_SHORT#*.}`])
AC_SUBST([PACKAGE_VERSION_MINOR], [`echo ${PACKAGE_VERSION_MINOR_PATCH%%.*}`])
AC_SUBST([PACKAGE_VERSION_PATCH], [`echo ${PACKAGE_VERSION_MINOR_PATCH#*.}`])
AC_SUBST([PACKAGE_VERSION_MAJOR_NEXT], [`expr $PACKAGE_VERSION_MAJOR + 1`])
AC_SUBST([PACKAGE_VERSION_MINOR_NEXT], [`expr $PACKAGE_VERSION_MINOR + 1`])
AC_SUBST([RPM_RELEASE], [`[[[ ${PACKAGE_VERSION} == *-* ]]] && RELEASE=${PACKAGE_VERSION#*-} && echo ${RELEASE//-/^} || echo "0"`])
AC_SUBST([LIBRARY_VERSION], [`VERSION=${PACKAGE_VERSION_SHORT%.*} && echo ${VERSION//./:}:0`])

AC_SUBST([MAINTAINER], ["m4_esyscmd_s([.github/tools/git-committer.sh])"])

AC_SUBST([GENERIC_CFLAGS], ["-std=gnu99 -Wall -Wextra -Werror -fPIC"])
AC_SUBST([GENERIC_CXXFLAGS], ["-std=c++20 -Wall -Wextra -Werror -fPIC"])


AC_ARG_ENABLE([tests], [AS_HELP_STRING([--disable-tests],
    [disable testing code])],
    [enable_tests=$enableval],
    [enable_tests="yes"])
AM_CONDITIONAL([ENABLE_TESTS], [test "x$enable_tests" = "xyes"])
AS_IF([test "x$enable_tests" = "xyes"], [
    PKG_CHECK_MODULES([GTEST], [gtest])
])


AC_ARG_ENABLE([debug], [AS_HELP_STRING([--enable-debug],
    [enable DEBUG logging])],
    [enable_debug=$enableval],
    [enable_debug="no"])
AS_IF([test "x$enable_debug" = "xyes"], [
    AC_SUBST([maybe_loglevel_define], ["#define RAWSTD_LOGLEVEL RAWSTD_LOGLEVEL_DEBUG"])
])


AC_ARG_ENABLE([trace], [AS_HELP_STRING([--enable-trace],
    [enable TRACE logging])],
    [enable_trace=$enableval],
    [enable_trace="no"])
AS_IF([test "x$enable_trace" = "xyes"], [
    AC_SUBST([maybe_loglevel_define], ["#define RAWSTD_LOGLEVEL RAWSTD_LOGLEVEL_TRACE"])
])


AC_ARG_ENABLE([asan], [AS_HELP_STRING([--enable-asan],
    [Enable address sanitizer])],
    [enable_asan=$enableval],
    [enable_asan="no"])
AS_IF([test "x$enable_asan" = "xyes"], [
    AC_SUBST([ASAN_CFLAGS], ["-fsanitize=address -g"])
    AC_SUBST([ASAN_LDFLAGS], ["-fsanitize=address"])
    AC_SUBST([maybe_asan], ["-fsanitize=address"])
    AC_DEFINE([RAWSTOR_ASAN], 1, [Built with AddressSanitizer])
], [
    AC_SUBST([ASAN_CFLAGS], [""])
    AC_SUBST([ASAN_LDFLAGS], [""])
    AC_SUBST([maybe_asan], [""])
])


AC_ARG_ENABLE([coverage], [AS_HELP_STRING([--enable-coverage],
    [Build with gcov code coverage instrumentation])],
    [enable_coverage=$enableval],
    [enable_coverage="no"])
AS_IF([test "x$enable_coverage" = "xyes"], [
    AC_SUBST([COVERAGE_CFLAGS], ["--coverage -O0 -g"])
    AC_SUBST([COVERAGE_LDFLAGS], ["--coverage"])
], [
    AC_SUBST([COVERAGE_CFLAGS], [""])
    AC_SUBST([COVERAGE_LDFLAGS], [""])
])


AC_ARG_ENABLE([telemetry], [AS_HELP_STRING([--disable-telemetry],
    [do not collect and report I/O latency/queue-depth statistics])],
    [enable_telemetry=$enableval],
    [enable_telemetry="yes"])
AS_IF([test "x$enable_telemetry" = "xyes"], [
    AC_DEFINE([RAWSTOR_TELEMETRY], 1,
        [Collect and report I/O latency/queue-depth statistics])
])


AC_SUBST([LIBURING_MIN_VERSION], ["2.3"])

AC_ARG_WITH([liburing], [AS_HELP_STRING([--without-liburing],
    [disable support for liburing])],
    [with_liburing=$withval],
    [with_liburing="yes"])
AM_CONDITIONAL([WITH_LIBURING], [test "x$with_liburing" = "xyes"])
AS_IF([test "x$with_liburing" = "xyes"], [
    PKG_CHECK_MODULES([LIBURING], [liburing >= $LIBURING_MIN_VERSION])
    AC_SUBST([maybe_liburing], ["liburing"])
    AC_DEFINE([RAWIO_WITH_LIBURING], 1, [Enable liburing integration])
], [
    AC_SUBST([maybe_liburing], [""])
])


AC_ARG_WITH([libxxhash], [AS_HELP_STRING([--without-libxxhash],
    [disable support for libxxhash])],
    [with_libxxhash=$withval],
    [with_libxxhash="yes"])
AM_CONDITIONAL([WITH_LIBXXHASH], [test "x$with_libxxhash" = "xyes"])
AS_IF([test "x$with_libxxhash" = "xyes"], [
    AC_DEFINE([RAWSTOR_WITH_LIBXXHASH], 1, [With libxxhash])
    PKG_CHECK_MODULES([LIBXXHASH], [libxxhash])
    AC_SUBST([maybe_libxxhash], ["libxxhash"])
], [
    AC_SUBST([maybe_libxxhash], [""])
])


AC_SUBST([OPENSSL_MIN_VERSION], ["3.0"])
PKG_CHECK_MODULES([OPENSSL], [openssl >= $OPENSSL_MIN_VERSION])


PKG_CHECK_MODULES([SQLITE3], [sqlite3])


AS_CASE([$host_os],
    [linux*], [vduse_backend_default="yes"],
    [vduse_backend_default="no"]
)
AC_ARG_ENABLE([vduse-backend], [AS_HELP_STRING([--disable-vduse-backend],
    [disable VDUSE backend (Linux-only; the VDUSE kernel uAPI it vendors
     headers for does not exist on other platforms)])],
    [enable_vduse_backend=$enableval],
    [enable_vduse_backend=$vduse_backend_default])
AM_CONDITIONAL([ENABLE_VDUSE_BACKEND], [test "x$enable_vduse_backend" = "xyes"])

AC_ARG_WITH([rdma], [AS_HELP_STRING([--with-rdma],
    [enable RDMA transport support via libibverbs (Linux-only, default: auto)])],
    [with_rdma=$withval],
    [with_rdma="auto"])
AS_CASE([$host_os],
    [linux*], [],
    [with_rdma="no"]
)
AS_IF([test "x$with_rdma" = "xyes"], [
    PKG_CHECK_MODULES([IBVERBS], [libibverbs])
], [test "x$with_rdma" = "xauto"], [
    PKG_CHECK_MODULES([IBVERBS], [libibverbs], [with_rdma="yes"], [with_rdma="no"])
])
AM_CONDITIONAL([WITH_RDMA], [test "x$with_rdma" = "xyes"])
AC_SUBST([WITH_RDMA], [$with_rdma])
AS_IF([test "x$with_rdma" = "xyes"], [
    AC_DEFINE([RAWSTOR_WITH_RDMA], [1], [Enable RDMA transport support via libibverbs])
    AC_SUBST([maybe_libibverbs], ["libibverbs"])
], [
    AC_SUBST([maybe_libibverbs], [""])
])


AC_ARG_WITH([python3], [AS_HELP_STRING([--without-python3],
    [disable support for python3 bindings])],
    [with_python3=$withval],
    [with_python3="yes"])
AM_CONDITIONAL([WITH_PYTHON3], [test "x$with_python3" = "xyes"])
AC_SUBST([WITH_PYTHON3], [$with_python3])
AS_IF([test "x$with_python3" = "xyes"], [
    AM_PATH_PYTHON([3.9])
    PKG_CHECK_MODULES([PYTHON3], [python3])
    AC_MSG_CHECKING([for python3-build usability])
    AS_IF([$PYTHON -m build --version >/dev/null 2>&1], [
        AC_MSG_RESULT([yes])
    ], [
        AC_MSG_ERROR([python3-build module not found])
    ])
])


AC_CONFIG_FILES(
    [Makefile]
    [include/rawstor/version.h]
    [librawstd/include/rawstd/logging_config.h]
    [librawstd/Makefile]
    [librawstd/src/Makefile]
    [librawstd/tests/Makefile]
    [librawio/Makefile]
    [librawio/src/Makefile]
    [librawio/tests/Makefile]
    [librawlogstore/Makefile]
    [librawlogstore/src/Makefile]
    [librawlogstore/tests/Makefile]
    [librawthread/Makefile]
    [librawthread/src/Makefile]
    [librawthread/tests/Makefile]
    [librawtls/Makefile]
    [librawtls/src/Makefile]
    [librawtls/tests/Makefile]
    [librawrdma/Makefile]
    [librawrdma/src/Makefile]
    [librawrdma/tests/Makefile]
    [src/Makefile]
    [src/rawstor.pc]
    [cli/Makefile]
    [vhost/Makefile]
    [vhost/src/Makefile]
    [vhost/tests/Makefile]
    [vhost-qemu/Makefile]
    [vhost-qemu/3rdparty/Makefile]
    [vhost-qemu/3rdparty/qemu/Makefile]
    [vhost-qemu/3rdparty/qemu/libvhost-user/Makefile]
    [vduse/Makefile]
    [vduse/src/Makefile]
    [vduse/tests/Makefile]
    [ost/Makefile]
    [ost/src/Makefile]
    [ost/tests/Makefile]
    [mds/Makefile]
    [mds/src/Makefile]
    [mds/tests/Makefile]
    [tests/Makefile]
    [deb/librawstor/control]
    [deb/python3-rawstor/control]
    [rpm/librawstor.spec]
    [rpm/python3-rawstor.spec]
    [pyrawstor/config.py]
    [pyrawstor/Makefile]
)

AC_OUTPUT
