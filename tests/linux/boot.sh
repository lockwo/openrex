#!/bin/sh
# Run by cloud-init in the VM that tests/linux/run.sh boots, with the shared
# directory mounted at /mnt/share. Reports the VM's address, runs guest.sh
# unless the host asked for a shell, records its status and powers off.
share=/mnt/share
for _ in $(seq 1 60); do
  address=$(ip -4 -o addr show scope global | awk '{sub(/\/.*/, "", $4); print $4; exit}')
  [ -n "$address" ] && break
  sleep 1
done
printf '%s\n' "$address" > "$share/out/address"
[ "$(cat "$share/mode")" = shell ] && exit 0
status=0
sh "$share/src/tests/linux/guest.sh" "$share" > "$share/out/guest.log" 2>&1 || status=$?
printf '%s\n' "$status" > "$share/out/status"
sync
systemctl poweroff
