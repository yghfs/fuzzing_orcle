#!/bin/sh
# Execute one (program, fault plan) variant against a pristine ext4 image.
#
# Fresh-mount contract:
#   base image -> fresh copy -> losetup -> mount -> seed tree -> snapshots ->
#   trace window -> workload (EFI session) -> snapshots -> umount -> e2fsck.
# Nothing survives between variants: no accumulated directory tree, no dirty
# journal, no EXT4_ERROR_FS state, no learned inode identities.
#
# The artifact layout is the counter-trace experiment's layout, so its
# trajectory/checker analyzers apply unchanged, plus fresh-mount evidence:
# image.sha256, e2fsck.txt, umount.txt, seed-*.json.
set -u
out=$1
program=$2
base_image=$3
run=$4
limit=$5
uuid=$6
hash_seed=$7
# Extra mount options, empty by default. The quota feature needs usrquota,grpquota
# for sb_any_quota_loaded to become true, and that guard class accounted for 51%
# of the gate-closed events in the 2026-11-30 run. Passed rather than hardcoded
# because the option changes what the image means: with quotas on, an injection
# that fails a quota write path is reachable, and with them off it is not.
mount_opts=${8:-}
# Fill the filesystem before the workload runs. R-ACL-MODE needs posix_acl_chmod
# to fail with ENOSPC, which only happens when the shared ACL block has to be
# cloned and there is no free block to clone into. A syzkaller program cannot
# write enough to fill a filesystem inside its 24-call budget, so the round
# does it: `prefill` is a loop count of 4 MiB appends, and the loop stops at
# the first failure, so passing a generous number means "fill until full".
prefill=${9:-0}

mnt=/mnt/fuzz
img=$out/image.ext4
trace=/sys/kernel/tracing
mkdir -p "$out/coverage" "$mnt"

fail()
{
  echo "$*" > "$out/harness-error.txt"
  echo "harness_error=$*"
  exit 70
}

echo 0 > "$trace/tracing_on" 2>/dev/null || true
echo 0 > "$trace/events/raw_syscalls/sys_enter/filter" 2>/dev/null || true
echo 0 > "$trace/events/raw_syscalls/sys_exit/filter" 2>/dev/null || true
echo > "$trace/trace" 2>/dev/null || true
cat /proc/sys/kernel/random/boot_id > "$out/boot-id.txt"

# 1. Pristine copy of the campaign base image.
cp "$base_image" "$img" || fail cp_image
sha256sum "$img" | cut -d' ' -f1 > "$out/image.sha256"
loop=$(losetup --find --show "$img") || fail losetup
devname=$(basename "$loop")
echo "$loop" > "$out/loop-device.txt"
trap 'umount "$mnt" 2>/dev/null; losetup -d "$loop" 2>/dev/null' EXIT

# shellcheck disable=SC2086  # mount_opts is a comma list, no field splitting wanted
if [ -n "$mount_opts" ]; then
  mount -t ext4 -o "$mount_opts" "$loop" "$mnt" || fail mount
else
  mount -t ext4 "$loop" "$mnt" || fail mount
fi
# Quota needs no userspace tool here: when the image carries the quota feature
# and is mounted read-write, ext4_enable_quotas() runs during mount and sets
# DQUOT_USAGE_ENABLED itself -- that is what sb_any_quota_loaded() reads. The
# guest image has no quotacheck/quotaon, and neither is needed; calling them
# would only produce a false harness error. Verified by the mount banner
# "Quota mode: journalled" and by sites 149/152 becoming injectable.
if [ -n "$mount_opts" ] && command -v quotacheck >/dev/null 2>&1; then
  quotacheck -cug "$mnt" > "$out/quotacheck.txt" 2>&1 || true
  quotaon "$mnt" >> "$out/quotacheck.txt" 2>&1 || true
fi
stat -c '%d' "$mnt" > "$out/target-device.txt"
stat -L -c '%t %T' "$loop" > "$out/device-numbers.txt"

# 2. Fresh seed tree. These are the names syzkaller's filename generator can
#    reach, so an unmodified program still finds plausible regular files.
mkdir -p "$mnt/file0" "$mnt/file1" "$mnt/file2" "$mnt/file3" \
         "$mnt/dir0" "$mnt/empty0" "$mnt/srcdir" "$mnt/dstdir" || fail seed_dirs
for name in file0/file0 file1/data dir0/file0 source replacement exchange0 exchange1; do
  printf 'counter-trace-seed\n' > "$mnt/$name" || fail seed_files
done
sync

# 2b. Optional prefill, before the workload so the steady state it sees is a
#     full filesystem. Stops at the first append that fails, which is the
#     ENOSPC we want; a short read here is success, not a harness error.
#     acl-prep runs first: the shared ACL block has to exist while there are
#     still free blocks, because creating it after the fill fails with ENOSPC
#     and then no ACL exists for chmod to rewrite.
#
#     The end state is recorded in prefill.txt because it is not implied by
#     the round count alone (see scripts/analysis.py:prefill_evidence). It is
#     deliberately NOT forced to a canonical value: writing block by block
#     instead of 4 MiB at a time was measured on 2026-12-02 and did not remove
#     the variance, so the fill is left as it is and the state is recorded.
if [ "$prefill" -gt 0 ] 2>/dev/null; then
  if [ -x /tmp/fm/acl-prep ]; then
    /tmp/fm/acl-prep "$mnt" > "$out/acl-prep.txt" 2>&1 || \
      echo "acl_prep_failed" >> "$out/acl-prep.txt"
  fi
  i=0
  while [ "$i" -lt "$prefill" ]; do
    dd if=/dev/zero of="$mnt/prefill.bin" bs=1M count=4 oflag=append \
       conv=notrunc status=none 2>/dev/null || break
    i=$((i + 1))
  done
  sync
  printf 'prefill_rounds=%s\n' "$i" > "$out/prefill.txt"
  df -Pk "$mnt" >> "$out/prefill.txt" 2>/dev/null || true
fi

stable()
{
  source=$1
  dest=$2
  for attempt in $(seq 1 30); do
    sh -c 'echo "CT_PHASE phase=BEGIN source=stable_snapshot target_pid=$$ id=snapshot-$$" > /sys/kernel/tracing/trace_marker; exec cat "$1"' sh "$source" > "$dest" &
    observer=$!
    wait "$observer"
    echo "CT_PHASE phase=END source=stable_snapshot target_pid=$observer id=snapshot-$observer" > "$trace/trace_marker"
    if grep -q '"valid":true' "$dest" && grep -q '"namespace_valid":true' "$dest" && grep -q '"relations_valid":true' "$dest"; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}

# Open and close the counter window only from an idle trace state. A writer
# already in flight at either boundary looks like an unpaired scope to the
# checker, so retry instead of accepting a torn boundary.
wait_idle()
{
  for wait in $(seq 1 50); do
    if grep -q '"active":0' "/sys/fs/ext4/$devname/counter_trace_state"; then return 0; fi
    sleep 0.01
  done
  return 1
}

start_window()
{
  for attempt in $(seq 1 10); do
    wait_idle || true
    echo 0 > "$trace/tracing_on"
    echo > "$trace/trace"
    echo 1 > "$trace/tracing_on"
    cat "/sys/fs/ext4/$devname/counter_trace_state" > "$1"
    if grep -q '"active":0' "$1"; then return 0; fi
  done
  return 1
}

end_window()
{
  for attempt in $(seq 1 10); do
    wait_idle || true
    cat "/sys/fs/ext4/$devname/counter_trace_state" > "$1"
    if grep -q '"active":0' "$1"; then return 0; fi
  done
  return 1
}

# 3. The window opens on the freshly mounted, freshly populated image.
start_window "$out/target-start.json" || echo start_active > "$out/boundary-issue.txt"
stable "/sys/fs/ext4/$devname/counter_snapshot" "$out/target-before.json" || echo before_unstable > "$out/snapshot-issue.txt"
# Sample the model counters after the snapshot: the scan itself increments
# them, and sampling ahead of it keeps that contribution out of the delta.
cat "/sys/kernel/debug/ext4/$devname/invariant_summary" > "$out/invariant-before.txt" 2>/dev/null || true
stat -L -c '{"dev":%d,"ino":%i,"nlink":%h,"size":%s}' "$mnt/file0/file0" > "$out/seed-before.json" 2>/dev/null || true
seed_dev=$(stat -L -c '%d' "$mnt/file0/file0" 2>/dev/null || echo 0)
seed_ino=$(stat -L -c '%i' "$mnt/file0/file0" 2>/dev/null || echo 0)

dmesg > "$out/dmesg-before.txt" 2>&1 || true

# 4. Run the variant.
(
  cd "$mnt" || exit 71
  CT_ROOT="$mnt" CT_PROGRAM_ID=p CT_CALL_PREFIX="r$run" CT_COVERAGE_DIR="$out/coverage" \
  CT_KCOV_ENTRIES=1048576 CT_KCOV_FEATURE_SET=1 \
  EFI_RUN_ID="$run" EFI_PLAN="$out/plan.txt" EFI_RESULT="$out/session.txt" \
  EFI_SEED_REFERENCE="$mnt/file0/file0" EFI_SEED_DEVICE="$seed_dev" EFI_SEED_INODE="$seed_ino" \
    timeout -k 2 "$limit" "$program" > "$out/workload.txt" 2>&1
)
rc=$?
echo "$rc" > "$out/exit-code.txt"

# 5. Close the window on the same mount, then destroy it.
cat "/sys/kernel/debug/ext4/$devname/invariant_summary" > "$out/invariant-after.txt" 2>/dev/null || true
stat -L -c '{"dev":%d,"ino":%i,"nlink":%h,"size":%s}' "$mnt/file0/file0" > "$out/seed-after.json" 2>/dev/null || true
stable "/sys/fs/ext4/$devname/counter_snapshot" "$out/target-after.json" || echo after_unstable >> "$out/snapshot-issue.txt"
end_window "$out/target-end.json" || echo end_active >> "$out/boundary-issue.txt"
echo 0 > "$trace/tracing_on"
cat "$trace/trace" > "$out/trace.txt"
for cpu in "$trace"/per_cpu/cpu*; do
  cat "$cpu/stats" > "$out/$(basename "$cpu")-stats.txt" 2>/dev/null || true
done
dmesg > "$out/dmesg.txt" 2>&1 || true

# 6. Tear the mount down. A workload that left an fd on a deleted inode cannot
# be forced out with a plain umount; record which path was needed.
if umount "$mnt"; then
  echo plain_ok > "$out/umount.txt"
else
  echo "plain_failed errno=$?" > "$out/umount.txt"
  umount -l "$mnt" 2>/dev/null || true
  echo lazy_detach >> "$out/umount.txt"
fi
sync
trap - EXIT
if ! losetup -d "$loop" 2>/dev/null; then
  echo "loop_busy $loop" >> "$out/umount.txt"
  for attempt in $(seq 1 100); do
    losetup -d "$loop" 2>/dev/null && break
    sleep 0.05
  done
fi

# 7. Offline oracle: a clean mount must remain clean, and an injected fault
# that damaged on-disk state must be visible here too.
e2fsck -fn "$img" > "$out/e2fsck.txt" 2>&1
echo "e2fsck_rc=$?" >> "$out/e2fsck.txt"
rm -f "$img"
echo "efi_round=$run exit=$rc"
