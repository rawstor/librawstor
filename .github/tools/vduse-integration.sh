#!/bin/bash
# Exercise installed packages and the packaged service on an isolated CI host.
set -euo pipefail

[[ $EUID == 0 ]] || { printf 'Run as root\n' >&2; exit 1; }
work=$(mktemp -d /run/rawstor-vduse-ci.XXXXXX)
uid=
unit=
cleanup() {
    status=$?
    trap - EXIT
    printf 'Exit status: %s\nKernel: %s\n' "$status" "$(uname -r)" > "$work/journal.log"
    dmesg | tail -n 150 >> "$work/journal.log" || true
    if [[ -n $unit ]]; then
        journalctl -u "$unit" --no-pager >> "$work/journal.log" || true
        vdpa dev del "$uid" || true
        systemctl stop "$unit" || true
        rm -rf "/run/systemd/system/$unit.d"
        systemctl daemon-reload
    fi
    cp "$work/journal.log" "${VDUSE_TEST_LOG:-/var/tmp/vduse-integration.log}" 2>/dev/null || true
    rm -rf "$work"
    exit "$status"
}
trap 'printf "Failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
trap cleanup EXIT
PS4='+ line ${LINENO}: '
set -x

# Direct I/O requires aligned userspace buffers; use GNU dd explicitly.
dd_bin=$(command -v gnudd || command -v dd)
"$dd_bin" --version | grep -q '^dd (coreutils)'

# Missing kernel support is a failed integration test, never a silent skip.
modprobe vduse
modprobe virtio_vdpa
modprobe virtio_blk
udevadm settle
[[ -c /dev/vduse/control ]]
[[ $(stat -c '%U:%G:%a' /run/rawstor-vduse) == rawstor:rawstor:700 ]]
chown rawstor:rawstor "$work"
created=$(runuser -u rawstor -- rawstor --insecure object create \
    "file://$work" --size=64M --mirrors=1 --format value --column object_id,target)
read -r uid target <<< "$created"
[[ $uid =~ ^[0-9a-f-]{36}$ ]]
unit="rawstor-vduse@$uid.service"
mkdir -p "/run/systemd/system/$unit.d"
printf '[Service]\nEnvironment="LOCATION=file://%s"\nEnvironment="EXTRA_ARGS=--insecure --num-queues 1"\nEnvironment=RAWSTOR_OPTS_RAWIO=libc\nReadWritePaths=%s\n' "$work" "$work" \
    > "/run/systemd/system/$unit.d/integration.conf"
systemctl daemon-reload
systemctl start "$unit"
[[ $(systemctl show "$unit" -p Type --value) == notify ]]
[[ $(systemctl show "$unit" -p ActiveState --value) == active ]]
vdpa dev add name "$uid" mgmtdev vduse
node=
for ((i=0; i<100; i++)); do
    paths=(/sys/bus/vdpa/devices/"$uid"/virtio*/block/*)
    if [[ -e ${paths[0]} ]]; then
        node="/dev/${paths[0]##*/}"
        [[ -b $node ]] && break
    fi
    sleep 0.1
done
[[ -n $node && -b $node ]]
[[ $(blockdev --getsize64 "$node") == 67108864 ]]

"$dd_bin" if=/dev/urandom of="$work/pattern" bs=1M count=4 status=none
"$dd_bin" if="$work/pattern" of="$node" bs=1M conv=fsync status=none
verify() {
    "$dd_bin" if="$node" of="$work/readback" bs=1M count=4 iflag=direct status=none
    cmp "$work/pattern" "$work/readback"
}
verify

# A bound kernel device and its recovery state survive backend death.
old_pid=$(systemctl show "$unit" -p MainPID --value)
systemctl kill --kill-whom=main --signal=SIGKILL "$unit"
restarted=false
for ((i=0; i<100; i++)); do
    pid=$(systemctl show "$unit" -p MainPID --value)
    state=$(systemctl show "$unit" -p ActiveState --value)
    if [[ $state == active && $pid != 0 && $pid != "$old_pid" ]]; then
        restarted=true
        break
    fi
    sleep 0.1
done
[[ $restarted == true ]]
verify

# Fail closed on missing recovery state, without destroying the live device.
systemctl stop "$unit"
log="/run/rawstor-vduse/$uid.inflight"
[[ -f $log && -d /sys/class/vduse/$uid ]]
mv "$log" "$work/saved.inflight"
if systemctl start "$unit"; then
    printf 'Unexpected readiness without a recovery log\n' >&2
    exit 1
fi
systemctl stop "$unit"
[[ ! -e $log && -d /sys/class/vduse/$uid ]]
mv "$work/saved.inflight" "$log"
systemctl reset-failed "$unit"
systemctl start "$unit"
verify

# Destroy the writable device before recreating it with backend-enforced RO.
vdpa dev del "$uid"
systemctl stop "$unit"
[[ ! -e $log ]]
printf '[Service]\nEnvironment="LOCATION=file://%s"\nEnvironment="EXTRA_ARGS=--insecure --num-queues 1 --readonly"\nEnvironment=RAWSTOR_OPTS_RAWIO=libc\nReadWritePaths=%s\n' "$work" "$work" \
    > "/run/systemd/system/$unit.d/integration.conf"
systemctl daemon-reload
systemctl start "$unit"
vdpa dev add name "$uid" mgmtdev vduse
udevadm settle
for ((i=0; i<100; i++)); do
    paths=(/sys/bus/vdpa/devices/"$uid"/virtio*/block/*)
    if [[ -e ${paths[0]} && -b /dev/${paths[0]##*/} ]]; then
        node="/dev/${paths[0]##*/}"
        break
    fi
    sleep 0.1
done
[[ $(blockdev --getro "$node") == 1 ]]
if "$dd_bin" if=/dev/zero of="$node" bs=512 count=1 conv=fsync status=none; then
    printf 'Read-only VDUSE device accepted a write\n' >&2
    exit 1
fi
verify
printf 'VDUSE package integration: PASS\n'
