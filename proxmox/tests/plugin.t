use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/lib";
require "$FindBin::Bin/../RawstorPlugin.pm";

my $plugin = 'PVE::Storage::Custom::RawstorPlugin';
my $config = { 'rawstor-location' => 'mds://host:1234', shared => 0 };
is($plugin->api(), 17, 'API 17');
is($plugin->type(), 'rawstor', 'type');
is_deeply($plugin->plugindata()->{content}, [{'vm-vol' => 1}, {'vm-vol' => 1}], 'only VM disks');
is($plugin->plugindata()->{'isolate-properties'}, 1, 'isolated properties');
is_deeply([$plugin->parse_volname('vm-123-disk-0')],
    ['vm-vol', 'vm-123-disk-0', '123', undef, undef, 0, 'raw'], 'parse tuple');
for my $name ('../vm-123-disk-0', 'vm-123-disk-0.raw', 'base-123-disk-0', 'vm-0-disk-0', 'vm-123-state-x') {
    eval { $plugin->parse_volname($name); };
    ok($@, "reject $name");
}
for my $feature (qw(snapshot clone copy rename template sparseinit replicate unknown)) {
    is($plugin->volume_has_feature($config, $feature), 0, "deny $feature");
}
$plugin->cluster_lock_storage('store', 0, undef, sub { return 1; });
is_deeply($PVE::Storage::Plugin::locks[-1], ['store', 1], 'nonshared uses cluster lock');
$PVE::Tools::result = 'vm-123-disk-0';
is($plugin->alloc_image('store', $config, 123, 'raw', undef, 1048576), 'vm-123-disk-0', 'allocate');
is($PVE::Tools::requests[-1]->{size}, 1048576, 'allocation forwards KiB');
eval { $plugin->alloc_image('store', $config, 123, 'qcow2', undef, 1048576); };
ok($@, 'deny qcow2');
$PVE::Tools::result = '/run/rawstor-proxmox/store/id/device';
is_deeply([$plugin->path($config, 'vm-123-disk-0', 'store')],
    ['/run/rawstor-proxmox/store/id/device', '123', 'vm-vol'], 'path tuple');
is($PVE::Tools::requests[-1]->{operation}, 'path', 'path does not activate');
eval { $plugin->path($config, 'vm-123-disk-0', 'store', 'snapshot'); };
ok($@, 'deny snapshot path');
$PVE::Tools::result = undef;
$plugin->volume_resize($config, 'store', 'vm-123-disk-0', 2147483648, 1);
is($PVE::Tools::requests[-1]->{size}, 2147483648, 'resize forwards bytes');
is_deeply($PVE::Storage::Plugin::locks[-1], ['store', 1], 'resize locks inventory');
$plugin->activate_volume('store', $config, 'vm-123-disk-0');
is($PVE::Tools::requests[-1]->{operation}, 'activate', 'activate helper');
is_deeply($PVE::Storage::Plugin::locks[-1], ['store', 1], 'activate locks inventory');
$plugin->deactivate_volume('store', $config, 'vm-123-disk-0');
is($PVE::Tools::requests[-1]->{operation}, 'deactivate', 'deactivate helper');
is_deeply($PVE::Storage::Plugin::locks[-1], ['store', 1], 'deactivate locks inventory');
$PVE::Tools::result = [
    { volid => 'store:vm-123-disk-0', vmid => 123, size => 1024, used => 1024 },
    { volid => 'store:vm-124-disk-0', vmid => 124, size => 1024, used => 1024 },
];
is(scalar(@{$plugin->list_images('store', $config, 123)}), 1, 'filter VM');
is($plugin->list_images('store', $config, 123, ['store:vm-124-disk-0'])->[0]->{vmid}, 124,
    'explicit list overrides VM filter as PVE expects');
is($plugin->volume_size_info($config, 'store', 'vm-123-disk-0'), 1024, 'size info');
$PVE::Tools::result = [10, 7, 3, 1];
is_deeply([$plugin->status('store', $config)], [10, 7, 3, 1], 'physical status');
done_testing();
