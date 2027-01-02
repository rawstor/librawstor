# PVE has its own Debian package: ordinary library installs must not add a
# host-specific storage plugin, including on non-PVE systems and RPM builds.
EXTRA_DIST = RawstorPlugin.pm rawstor-pve \
    tests/test_helper.py tests/plugin.t tests/lib/PVE/Storage/Plugin.pm \
    tests/lib/PVE/Tools.pm

.PHONY: test
test:
	PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s $(srcdir)/tests -p 'test_*.py'
	perl -I$(srcdir)/tests/lib $(srcdir)/tests/plugin.t
