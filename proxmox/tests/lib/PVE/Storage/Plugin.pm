package PVE::Storage::Plugin;
use strict;
use warnings;
our @locks;
sub cluster_lock_storage {
    my ($class, $storeid, $shared, $timeout, $func, @args) = @_;
    push @locks, [$storeid, $shared];
    return $func->(@args);
}
1;
