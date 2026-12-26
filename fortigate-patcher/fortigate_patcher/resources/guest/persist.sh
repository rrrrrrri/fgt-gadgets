#!/bin/busybox sh
# Generated-policy guest bootstrap. Substitutions are made by the Python build engine.
bb=/bin/busybox
dropbear=/bin/dropbearmulti
media=/mnt/fortigate-patcher-media

fortios_data_ready() {
    # /etc is a symlink to /data/etc.  Writing before FortiOS mounts /data
    # only changes the initramfs directory that the mount later hides.
    [ -f /data/flatkc ] || [ -f /data/flatkc_p ] || [ -f /data/rootfs.gz ]
}

install_login_state() {
    # Keep the root password locked.  Password authentication is also disabled
    # independently with Dropbear -s; only the injected public key is accepted.
    $bb mkdir -p /etc /root/.ssh 2>/dev/null || return 1
    $bb printf 'root:x:0:0:root:/root:/bin/rootshell\n' > /etc/passwd 2>/dev/null || return 1
    $bb printf 'root:!:0:0:99999:7:::\n' > /etc/shadow 2>/dev/null || return 1
    $bb printf '/bin/rootshell\n/bin/sh\n/bin/ash\n/bin/busybox\n' > /etc/shells \
        2>/dev/null || return 1
    $bb cp /bin/authorized_keys /root/.ssh/authorized_keys 2>/dev/null || return 1
    $bb chmod 644 /etc/passwd /etc/shells 2>/dev/null || return 1
    $bb chmod 600 /etc/shadow /root/.ssh/authorized_keys 2>/dev/null || return 1
    $bb chmod 700 /root/.ssh 2>/dev/null || return 1
}

account_ready=0
account_attempts=0
while ! fortios_data_ready && [ "$account_attempts" -lt 240 ]; do
    $bb sleep 1
    account_attempts=$((account_attempts + 1))
done
if fortios_data_ready && install_login_state; then
    account_ready=1
    $bb printf 'FGT_PATCHER_ACCOUNT_READY data=/data\n' >/dev/ttyS0 2>/dev/null
else
    $bb printf 'FGT_PATCHER_ACCOUNT_FAILED status=data-or-write\n' \
        >/dev/ttyS0 2>/dev/null
fi

mount_patch_media() {
    $bb mkdir -p "$media" 2>/dev/null
    for device in /dev/sd?4 /dev/vd?4 /dev/xvd?4 /dev/nvme*n?p4; do
        [ -b "$device" ] || continue
        $bb umount "$media" 2>/dev/null || true
        $bb mount -t ext4 -o ro "$device" "$media" 2>/dev/null || continue
        [ -f "$media/identity/dropbear_rsa_host_key" ] &&
            [ -f "$media/identity/dropbear_ed25519_host_key" ] && return 0
        $bb umount "$media" 2>/dev/null || true
    done
    return 1
}

@@NETWORK_SETUP@@

if [ "@@SSH_ENABLED@@" = 1 ] && [ "$account_ready" = 1 ]; then
    dropbear_pid_file=/tmp/fortigate-patcher-dropbear.pid
    dropbear_port_hex=$("$bb" printf '%04X' @@SSH_PORT@@)

    dropbear_listening() {
        "$bb" grep -Eiq ":${dropbear_port_hex}[[:space:]]" /proc/net/tcp
    }

    dropbear_port_inodes() {
        # Only LISTEN sockets (state 0A) whose local port is SSH_PORT.
        "$bb" awk -v p=":${dropbear_port_hex}" \
            '$2 ~ (p "$") && $4 == "0A" {print $10}' /proc/net/tcp 2>/dev/null
    }

    dropbear_owns_port() {
        pid_from_file=$("$bb" cat "$dropbear_pid_file" 2>/dev/null)
        [ -n "$pid_from_file" ] || return 1
        "$bb" kill -0 "$pid_from_file" 2>/dev/null || return 1
        dropbear_exe=$("$bb" readlink "/proc/$pid_from_file/exe" 2>/dev/null)
        case "$dropbear_exe" in
            */dropbearmulti*) ;;
            *) return 1 ;;
        esac
        listen_inodes=$(dropbear_port_inodes)
        [ -n "$listen_inodes" ] || return 1
        owned_inodes=$("$bb" ls -l "/proc/$pid_from_file/fd" 2>/dev/null |
            "$bb" sed -n 's/.*socket:\[\([0-9][0-9]*\)\].*/\1/p')
        [ -n "$owned_inodes" ] || return 1
        for listen_inode in $listen_inodes; do
            for owned_inode in $owned_inodes; do
                [ "$listen_inode" = "$owned_inode" ] && return 0
            done
        done
        return 1
    }

    start_dropbear() {
        if ! mount_patch_media; then
            "$bb" printf 'FGT_PATCHER_SSH_FAILED status=media-unavailable\n' \
                >/dev/ttyS0 2>/dev/null
            return 1
        fi
        if ! [ -f "$media/identity/dropbear_rsa_host_key" ] ||
           ! [ -f "$media/identity/dropbear_ed25519_host_key" ]; then
            "$bb" printf 'FGT_PATCHER_SSH_FAILED status=missing-host-identity\n' \
                >/dev/ttyS0 2>/dev/null
            $bb umount "$media" 2>/dev/null || true
            return 1
        fi
        if ! install_login_state; then
            "$bb" printf 'FGT_PATCHER_SSH_FAILED status=account-overlay-write\n' \
                >/dev/ttyS0 2>/dev/null
            $bb umount "$media" 2>/dev/null || true
            return 1
        fi

        dropbear_pid=$("$bb" cat "$dropbear_pid_file" 2>/dev/null)
        if [ -n "$dropbear_pid" ] && "$bb" kill -0 "$dropbear_pid" 2>/dev/null; then
            "$bb" kill "$dropbear_pid" 2>/dev/null || true
            $bb sleep 1
        fi
        "$bb" rm -f "$dropbear_pid_file"

        "$dropbear" dropbear -s -g -E -p 0.0.0.0:@@SSH_PORT@@ -P "$dropbear_pid_file" \
            -r "$media/identity/dropbear_rsa_host_key" \
            -r "$media/identity/dropbear_ed25519_host_key" \
            >/dev/null 2>/dev/ttyS0
        dropbear_status=$?

        poll=0
        while [ "$poll" -lt 15 ]; do
            if dropbear_owns_port; then
                "$bb" printf 'FGT_PATCHER_SSH_READY port=@@SSH_PORT@@\n' \
                    >/dev/ttyS0 2>/dev/null
                return 0
            fi
            $bb sleep 1
            poll=$((poll + 1))
        done

        dropbear_pid=$("$bb" cat "$dropbear_pid_file" 2>/dev/null)
        if dropbear_listening; then
            "$bb" printf 'FGT_PATCHER_SSH_FAILED status=port-not-dropbear pid=%s\n' \
                "${dropbear_pid:-none}" >/dev/ttyS0 2>/dev/null
        else
            "$bb" printf 'FGT_PATCHER_SSH_FAILED status=%s pid=%s\n' \
                "$dropbear_status" "${dropbear_pid:-none}" >/dev/ttyS0 2>/dev/null
        fi
        return 1
    }

    # FortiOS init remounts /tmp and rewrites early-boot state after wini
    # starts. Let userspace settle before launching the listener.
    delay=0
    while [ "$delay" -lt 12 ]; do
        $bb sleep 5
        delay=$((delay + 1))
    done

    started=0
    retries=0
    while [ "$started" = 0 ] && [ "$retries" -lt 12 ]; do
        if start_dropbear; then
            started=1
        else
            $bb sleep 5
            retries=$((retries + 1))
        fi
    done

    if [ "$started" = 1 ]; then
        (
            while true; do
                $bb sleep 10
                dropbear_owns_port || start_dropbear || true
            done
        ) &
    else
        "$bb" printf 'FGT_PATCHER_SSH_FAILED status=retry-exhausted\n' \
            >/dev/ttyS0 2>/dev/null
    fi
elif [ "@@SSH_ENABLED@@" = 1 ]; then
    "$bb" printf 'FGT_PATCHER_SSH_FAILED status=account-overlay\n' \
        >/dev/ttyS0 2>/dev/null
fi

@@UNSAFE_SERVICES@@

$bb printf 'FGT_PATCHER_READY environment=@@ENVIRONMENT_ID@@\n' >/dev/ttyS0 2>/dev/null
