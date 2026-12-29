package PVE::Tools;
use strict;
use warnings;
use Exporter 'import';
use JSON::PP qw(decode_json encode_json);
our @EXPORT_OK = qw(run_command);
our @requests;
our $result;
sub run_command {
    my ($argv, %options) = @_;
    die 'unexpected helper argv' if @$argv != 1 || $argv->[0] ne '/usr/libexec/rawstor-pve';
    push @requests, decode_json($options{input});
    $options{outfunc}->(encode_json($result));
}
1;
