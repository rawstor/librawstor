package PVE::Storage::Custom::RawstorPlugin;

use strict;
use warnings;
use base qw(PVE::Storage::Plugin);
use JSON::PP qw(encode_json decode_json);
use PVE::Tools qw(run_command);

sub api { return 17; }
sub type { return 'rawstor'; }

sub plugindata {
    return {
        'isolate-properties' => 1,
        content => [{ 'vm-vol' => 1 }, { 'vm-vol' => 1 }],
        format => [{ raw => 1 }, 'raw'],
    };
}

sub properties {
    return {
        'rawstor-location' => {
            description => 'Rawstor location (mds://, ost:// or file://); no credentials in URI.',
            type => 'string',
        },
        'rawstor-width' => {
            description => 'Number of data copies for new volumes.',
            type => 'integer', minimum => 1, maximum => 255, default => 1,
        },
        'rawstor-failure-domain' => {
            description => 'MDS placement failure domain for new volumes.',
            type => 'string', enum => [qw(dc row rack server ost)],
        },
        'rawstor-insecure' => {
            description => 'Laboratory use only: disable TLS and peer authentication.',
            type => 'boolean', default => 0,
        },
    };
}

sub options {
    return {
        'rawstor-location' => { fixed => 1 },
        'rawstor-width' => { optional => 1 },
        'rawstor-failure-domain' => { optional => 1 },
        'rawstor-insecure' => { optional => 1 },
        nodes => { optional => 1 },
        shared => { optional => 1 },
        disable => { optional => 1 },
        content => { optional => 1 },
    };
}

# Inventory is in pmxcfs even for storage not marked shared. Every allocator
# must therefore use the cluster lock, not PVE's default node-local lock.
sub cluster_lock_storage {
    my ($class, $storeid, $shared, $timeout, $func, @param) = @_;
    return $class->SUPER::cluster_lock_storage($storeid, 1, $timeout, $func, @param);
}

sub parse_volname {
    my ($class, $volname) = @_;
    if ($volname =~ /\A(vm-([1-9][0-9]*)-disk-(?:0|[1-9][0-9]*))\z/) {
        return ('vm-vol', $1, $2, undef, undef, 0, 'raw');
    }
    die "invalid rawstor VM disk name\n";
}

my sub helper {
    my ($storeid, $scfg, $operation, %params) = @_;
    die "invalid storage ID\n" if !defined($storeid) || $storeid !~ /\A[A-Za-z][A-Za-z0-9_-]*\z/;
    my $config = { map { $_ => $scfg->{$_} } grep { /^rawstor-/ } keys %$scfg };
    my $input = encode_json({ storeid => $storeid, config => $config,
        operation => $operation, %params });
    my $output = '';
    run_command(['/usr/libexec/rawstor-pve'], input => $input,
        outfunc => sub { $output .= "$_[0]\n"; });
    return decode_json($output);
}

my sub no_snapshot {
    die "rawstor snapshots are not supported\n" if defined($_[0]);
}

sub path {
    my ($class, $scfg, $volname, $storeid, $snapname) = @_;
    no_snapshot($snapname);
    my (undef, undef, $vmid) = $class->parse_volname($volname);
    my $path = helper($storeid, $scfg, 'path', name => $volname);
    return wantarray ? ($path, $vmid, 'vm-vol') : $path;
}

sub alloc_image {
    my ($class, $storeid, $scfg, $vmid, $fmt, $name, $size) = @_;
    die "rawstor supports only raw VM disks\n" if $fmt ne 'raw';
    $class->parse_volname($name) if defined($name);
    return helper($storeid, $scfg, 'alloc', vmid => 0 + $vmid,
        name => $name, size => 0 + $size);
}

sub free_image {
    my ($class, $storeid, $scfg, $volname, $is_base, $format) = @_;
    die "rawstor base images are not supported\n" if $is_base;
    $class->parse_volname($volname);
    helper($storeid, $scfg, 'free', name => $volname);
    return undef;
}

sub list_images {
    my ($class, $storeid, $scfg, $vmid, $vollist, $cache) = @_;
    my $images = helper($storeid, $scfg, 'list');
    my %wanted = map { $_ => 1 } @{ $vollist // [] };
    return [grep { $vollist ? $wanted{$_->{volid}} : !defined($vmid) || $_->{vmid} == $vmid } @$images];
}

sub status {
    my ($class, $storeid, $scfg, $cache) = @_;
    return @{ helper($storeid, $scfg, 'status') };
}

sub activate_storage { return 1; }
sub deactivate_storage { return 1; }

sub activate_volume {
    my ($class, $storeid, $scfg, $volname, $snapname, $cache, $hints) = @_;
    no_snapshot($snapname);
    $class->parse_volname($volname);
    $class->cluster_lock_storage($storeid, 1, undef, sub {
        helper($storeid, $scfg, 'activate', name => $volname);
    });
    return 1;
}

sub deactivate_volume {
    my ($class, $storeid, $scfg, $volname, $snapname, $cache) = @_;
    no_snapshot($snapname);
    $class->parse_volname($volname);
    $class->cluster_lock_storage($storeid, 1, undef, sub {
        helper($storeid, $scfg, 'deactivate', name => $volname);
    });
    return 1;
}

sub volume_resize {
    my ($class, $scfg, $storeid, $volname, $size, $running, $snapname) = @_;
    no_snapshot($snapname);
    $class->parse_volname($volname);
    # Unlike alloc/free, PVE's volume_resize wrapper does not take this lock.
    $class->cluster_lock_storage($storeid, 1, undef, sub {
        helper($storeid, $scfg, 'resize', name => $volname, size => 0 + $size);
    });
    return undef;
}

sub volume_size_info {
    my ($class, $scfg, $storeid, $volname, $timeout) = @_;
    $class->parse_volname($volname);
    my $images = helper($storeid, $scfg, 'list');
    for my $image (@$images) {
        if ($image->{volid} eq "$storeid:$volname") {
            return wantarray ? ($image->{size}, 'raw', $image->{used}, undef) : $image->{size};
        }
    }
    die "rawstor volume is not in inventory\n";
}

sub volume_has_feature { return 0; }
sub storage_can_replicate { return 0; }
sub volume_snapshot { die "rawstor snapshots are not supported\n"; }
sub volume_snapshot_delete { die "rawstor snapshots are not supported\n"; }
sub volume_snapshot_rollback { die "rawstor snapshots are not supported\n"; }
sub clone_image { die "rawstor clones are not supported\n"; }
sub create_base { die "rawstor templates are not supported\n"; }
sub rename_volume { die "rawstor rename is not supported\n"; }

1;
