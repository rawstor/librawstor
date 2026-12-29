# The storage plugin targets PVE storage API 17 (libpve-storage-perl >= 9.1.26).
rawstor_pve_plugindir = /usr/share/perl5/PVE/Storage/Custom
rawstor_pve_plugin_DATA = RawstorPlugin.pm
rawstor_pve_helperdir = /usr/libexec
rawstor_pve_helper_SCRIPTS = rawstor-pve

EXTRA_DIST = $(rawstor_pve_plugin_DATA) $(rawstor_pve_helper_SCRIPTS) \
    tests/test_helper.py tests/plugin.t tests/lib/PVE/Storage/Plugin.pm \
    tests/lib/PVE/Tools.pm

.PHONY: test
test:
	PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s $(srcdir)/tests -p 'test_*.py'
	perl -I$(srcdir)/tests/lib $(srcdir)/tests/plugin.t
