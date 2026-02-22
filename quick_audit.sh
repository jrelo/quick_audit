#!/bin/bash
# Quick linux audit

[ "$EUID" -ne 0 ] && { echo "ERROR: must be run as root"; exit 1; }

HOST=$(hostname -s 2>/dev/null || echo "unknown")
OUTDIR="/tmp/sec_audit_${HOST}_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

log()     { echo "[$(date +%H:%M:%S)] $*" | tee -a "$OUTDIR/_collector.log"; }
section() { log ""; log "=== $1 ==="; }
has()     { command -v "$1" &>/dev/null; }
# cap FILE CMD [ARGS...] — appends "### cmd ###" header + output to OUTDIR/FILE
cap() {
    local f="$OUTDIR/$1"; shift
    { echo "### $* ###"; "$@"; echo; } >> "$f" 2>&1 || true
}

log "Audit: $HOST | kernel: $(uname -r) | $(date)"
log "Output dir: $OUTDIR"

# ── 1. SYSTEM INFO ──────────────────────────────────────────────────────────
section "System Info"
cap sysinfo.txt uname -a
cap sysinfo.txt cat /etc/os-release
cap sysinfo.txt hostname -f
cap sysinfo.txt uptime
cap sysinfo.txt lscpu
cap sysinfo.txt free -h
cap sysinfo.txt df -h
cap sysinfo.txt mount
cap dmesg-errors.txt dmesg --level=err,crit,alert,emerg

# ── 2. NETWORK ──────────────────────────────────────────────────────────────
section "Network"
cap net-interfaces.txt  ip addr show
cap net-interfaces.txt  ip link show
cap net-routes.txt      ip route show
cap net-routes.txt      ip -6 route show
cap net-arp.txt         ip neigh show
cap net-ss.txt          ss -tulpn
cap net-ss.txt          ss -tupn
cap net-ss.txt          ss -xpn
has lsof && cap net-lsof.txt lsof -i -n -P
cap net-config.txt      cat /etc/hosts
cap net-config.txt      cat /etc/resolv.conf
cap net-config.txt      cat /etc/hosts.allow
cap net-config.txt      cat /etc/hosts.deny
# Raw kernel socket tables — reliable even if ss/netstat are replaced/tampered
cap proc-net.txt        cat /proc/net/tcp
cap proc-net.txt        cat /proc/net/tcp6
cap proc-net.txt        cat /proc/net/udp
cap proc-net.txt        cat /proc/net/udp6

# ── 3. FIREWALL ──────────────────────────────────────────────────────────────
section "Firewall"
if has iptables; then
    cap fw-iptables.txt        iptables  -L -n -v
    cap fw-iptables.txt        iptables  -t nat    -L -n -v
    cap fw-iptables.txt        iptables  -t mangle -L -n -v
    cap fw-iptables-save.txt   iptables-save
fi
has ip6tables    && cap fw-ip6tables.txt  ip6tables -L -n -v
has nft          && cap fw-nftables.txt   nft list ruleset
has ufw          && cap fw-ufw.txt        ufw status verbose
has firewall-cmd && cap fw-firewalld.txt  firewall-cmd --list-all-zones

# ── 4. SSH ───────────────────────────────────────────────────────────────────
section "SSH"
cap ssh-sshd_config.txt grep -vE "^\s*(#|$)" /etc/ssh/sshd_config
cap ssh-hostkeys.txt    ls -la /etc/ssh/

# Every authorized_keys file on the system (backdoor detection)
find / -xdev -name "authorized_keys" -type f 2>/dev/null | while read -r f; do
    { echo "=== $f ==="; ls -la "$f"; cat "$f"; echo; } >> "$OUTDIR/ssh-authorized_keys-all.txt"
done

# known_hosts reveals what other hosts this box connects to (lateral movement)
find / -xdev -name "known_hosts" -type f 2>/dev/null | while read -r f; do
    { echo "=== $f ==="; cat "$f"; echo; } >> "$OUTDIR/ssh-known_hosts-all.txt"
done

# ── 5. USERS & AUTH ──────────────────────────────────────────────────────────
section "Users & Auth"
cap users-passwd.txt        cat /etc/passwd
cap users-shadow.txt        cat /etc/shadow
cap users-group.txt         cat /etc/group
cap users-sudoers.txt       cat /etc/sudoers
cap users-sudoers-d.txt     ls -laR /etc/sudoers.d/
[ -d /etc/sudoers.d ] && for f in /etc/sudoers.d/*; do
    [ -f "$f" ] && { echo "=== $f ==="; cat "$f"; echo; } >> "$OUTDIR/users-sudoers-d-contents.txt" 2>&1
done
cap users-lastlog.txt       lastlog
cap users-last.txt          last -n 200 -i
has faillog && cap users-faillog.txt faillog -a
cap users-login-defs.txt    grep -vE "^\s*(#|$)" /etc/login.defs
cap users-pam-d.txt         ls -la /etc/pam.d/
# Accounts with real interactive shells
grep -vE "nologin|/false$" /etc/passwd > "$OUTDIR/users-with-shell.txt" 2>&1 || true
# Bash history for every user with a home directory
awk -F: 'NF>=6 {print $6}' /etc/passwd | sort -u | while read -r home; do
    [ -f "$home/.bash_history" ] && {
        echo "=== $home/.bash_history ===" >> "$OUTDIR/users-bash-history.txt"
        cat "$home/.bash_history"          >> "$OUTDIR/users-bash-history.txt"
        echo                               >> "$OUTDIR/users-bash-history.txt"
    }
done

# ── 6. CRON & SCHEDULED TASKS ────────────────────────────────────────────────
section "Cron & Scheduled Tasks"
cap cron-etc-crontab.txt    cat /etc/crontab
cap cron-dirs-listing.txt   ls -laR /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly
[ -d /etc/cron.d ] && for f in /etc/cron.d/*; do
    [ -f "$f" ] && { echo "=== $f ==="; cat "$f"; echo; } >> "$OUTDIR/cron-cron.d.txt" 2>&1
done
# Per-user crontabs (only write file if user actually has one)
cut -f1 -d: /etc/passwd | while read -r user; do
    out=$(crontab -u "$user" -l 2>/dev/null) && [ -n "$out" ] && \
        echo "$out" > "$OUTDIR/cron-user-${user}.txt"
done
has atq       && cap cron-at-jobs.txt        atq
has systemctl && cap cron-systemd-timers.txt systemctl list-timers --all --no-pager

# ── 7. PROCESSES & SERVICES ──────────────────────────────────────────────────
section "Processes & Services"
cap proc-ps.txt         ps auxf
cap svc-running.txt     systemctl list-units     --type=service --state=running  --no-pager
cap svc-enabled.txt     systemctl list-unit-files --type=service --state=enabled --no-pager
cap svc-failed.txt      systemctl list-units     --state=failed --no-pager
cap svc-sockets.txt     systemctl list-units     --type=socket  --no-pager
cap kernel-modules.txt  lsmod
# Environment of every running process — reveals LD_PRELOAD, secrets in env vars, etc.
for pid_env in /proc/[0-9]*/environ; do
    [ -r "$pid_env" ] || continue
    pid="${pid_env%/environ}"; pid="${pid#/proc/}"
    comm=$(cat "/proc/$pid/comm" 2>/dev/null || echo "?")
    echo "=== PID $pid ($comm) ===" >> "$OUTDIR/proc-all-environ.txt"
    tr '\0' '\n' < "$pid_env"       >> "$OUTDIR/proc-all-environ.txt" 2>/dev/null
    echo                             >> "$OUTDIR/proc-all-environ.txt"
done

# ── 8. PACKAGES ──────────────────────────────────────────────────────────────
section "Packages"
has rpm  && cap pkg-rpm.txt  rpm -qa --qf '%{name}-%{version}-%{release}.%{arch}\n' | sort
has dpkg && cap pkg-dpkg.txt dpkg -l
has snap && cap pkg-snap.txt snap list
has pip3 && cap pkg-pip3.txt pip3 list --format=columns
has pip  && cap pkg-pip.txt  pip  list --format=columns

# ── 9. WEB SERVER CONFIGS ────────────────────────────────────────────────────
section "Web Server Configs"
if [ -d /etc/nginx ]; then
    if has nginx; then
        cap web-nginx.txt nginx -T   # dumps full effective config with all includes resolved
    else
        find /etc/nginx -type f -name "*.conf" 2>/dev/null | sort | while read -r f; do
            { echo "=== $f ==="; grep -vE "^\s*(#|$)" "$f"; echo; } >> "$OUTDIR/web-nginx.txt"
        done
    fi
fi
for apachedir in /etc/httpd /etc/apache2; do
    [ -d "$apachedir" ] || continue
    find "$apachedir" -type f -name "*.conf" 2>/dev/null | sort | while read -r f; do
        { echo "=== $f ==="; grep -vE "^\s*(#|$)" "$f"; echo; } >> "$OUTDIR/web-apache.txt"
    done
done

# ── 10. SECURITY FRAMEWORKS ──────────────────────────────────────────────────
section "Security Frameworks"
has sestatus  && cap sec-selinux.txt  sestatus
has aa-status && cap sec-apparmor.txt aa-status
if has fail2ban-client; then
    cap sec-fail2ban.txt fail2ban-client status
    fail2ban-client status 2>/dev/null \
        | awk -F: '/Jail list/{print $2}' | tr ',' '\n' | tr -d ' ' \
        | while read -r jail; do
            [ -n "$jail" ] && cap "sec-fail2ban-${jail}.txt" fail2ban-client status "$jail"
        done
fi

# ── 11. KERNEL & SYSCTL ──────────────────────────────────────────────────────
section "Kernel & Sysctl"
cap kernel-sysctl.txt sysctl -a

# ── 12. FILESYSTEM & SUSPICIOUS FILES ────────────────────────────────────────
section "Filesystem"
cap fs-sensitive-perms.txt ls -la /etc/passwd /etc/shadow /etc/group /etc/sudoers /etc/ssh/sshd_config
log "Finding SUID/SGID binaries..."
find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null > "$OUTDIR/fs-suid-sgid.txt"
log "Finding world-writable files..."
find / -xdev -perm -0002 -not -type l 2>/dev/null > "$OUTDIR/fs-world-writable.txt"
cap fs-tmp-files.txt find /tmp /var/tmp /dev/shm -maxdepth 4 -type f
has lsattr && lsattr -R /etc 2>/dev/null | grep "i" > "$OUTDIR/fs-immutable-etc.txt" || true

# ── 13. PERSISTENCE INDICATORS ───────────────────────────────────────────────
section "Persistence Indicators"
cap persist-rc-local.txt    cat /etc/rc.local
cap persist-init-d.txt      ls -la /etc/init.d/
cap persist-profile.txt     cat /etc/profile
cap persist-profile-d.txt   ls -laR /etc/profile.d/
cap persist-environment.txt cat /etc/environment
# User-level startup files
for home in /root /home/*; do
    [ -d "$home" ] || continue
    for dotfile in .bashrc .bash_profile .profile .bash_logout .zshrc; do
        [ -f "$home/$dotfile" ] && {
            echo "=== $home/$dotfile ===" >> "$OUTDIR/persist-user-dotfiles.txt"
            cat "$home/$dotfile"         >> "$OUTDIR/persist-user-dotfiles.txt"
            echo                         >> "$OUTDIR/persist-user-dotfiles.txt"
        }
    done
done
# LD_PRELOAD / LD_LIBRARY_PATH anywhere in config files
grep -rn "LD_PRELOAD\|LD_LIBRARY_PATH" /etc/ 2>/dev/null > "$OUTDIR/persist-ld-preload.txt" || true
# Systemd unit files modified within the last 30 days
find /etc/systemd /lib/systemd /usr/lib/systemd -name "*.service" -mtime -30 2>/dev/null \
    > "$OUTDIR/persist-new-systemd-units.txt"

# ── 14. CAPABILITIES ─────────────────────────────────────────────────────────
section "Capabilities"
if has getcap; then
    log "Finding files with capabilities (may take a moment)..."
    find / -xdev -type f 2>/dev/null | xargs -r getcap 2>/dev/null > "$OUTDIR/caps-file-caps.txt"
fi

# ── 15. LOGS ─────────────────────────────────────────────────────────────────
section "Logs"
[ -f /var/log/auth.log ] && tail -2000 /var/log/auth.log > "$OUTDIR/log-auth.txt"
[ -f /var/log/secure ]   && tail -2000 /var/log/secure   > "$OUTDIR/log-secure.txt"
[ -f /var/log/syslog ]   && tail -2000 /var/log/syslog   > "$OUTDIR/log-syslog.txt"
[ -f /var/log/messages ] && tail -2000 /var/log/messages > "$OUTDIR/log-messages.txt"
if has journalctl; then
    journalctl -n 2000 --no-pager                            > "$OUTDIR/log-journal.txt"
    journalctl -p 0..3 -n 500 --no-pager                    > "$OUTDIR/log-journal-errors.txt"
    journalctl _SYSTEMD_UNIT=sshd.service -n 500 --no-pager > "$OUTDIR/log-journal-sshd.txt"
fi

# ── 16. FILE HASHES ──────────────────────────────────────────────────────────
section "File Hashes"
sha256sum \
    /etc/passwd /etc/shadow /etc/group /etc/sudoers \
    /etc/ssh/sshd_config /etc/ssh/ssh_host_*_key.pub \
    2>/dev/null > "$OUTDIR/hashes-sensitive.txt"

# ─── WRAP UP ─────────────────────────────────────────────────────────────────
log "Collection complete. Creating tarball..."
TARBALL="${OUTDIR}.tar.gz"
tar czf "$TARBALL" -C /tmp "$(basename "$OUTDIR")"
TARSIZE=$(du -sh "$TARBALL" | cut -f1)

# Quick summary — flags worth a second look
echo ""
echo "========================================="
echo " QUICK SUMMARY"
echo "========================================="
echo "Host:                  $HOST"
echo "SUID/SGID binaries:    $(wc -l < "$OUTDIR/fs-suid-sgid.txt")"
echo "World-writable files:  $(wc -l < "$OUTDIR/fs-world-writable.txt")"
echo "Files with caps:       $(wc -l < "$OUTDIR/caps-file-caps.txt" 2>/dev/null || echo 0)"
echo "Users with shells:     $(wc -l < "$OUTDIR/users-with-shell.txt")"
echo "authorized_keys files: $(grep -c "^=== /" "$OUTDIR/ssh-authorized_keys-all.txt" 2>/dev/null || echo 0)"
echo "Failed svc units:      $(grep -c "failed" "$OUTDIR/svc-failed.txt" 2>/dev/null || echo 0)"
echo "LD_PRELOAD hits:       $(wc -l < "$OUTDIR/persist-ld-preload.txt")"
echo "New systemd units:     $(wc -l < "$OUTDIR/persist-new-systemd-units.txt")"
echo "========================================="
echo "Tarball: $TARBALL ($TARSIZE)"
echo ""
echo "Transfer options:"
echo "  scp $TARBALL user@yourbox:~/"
echo "  python3 -m http.server 8888"
echo "  # then: wget http://$(ip route get 1 2>/dev/null | awk '/src/{print $7; exit}'):8888/$(basename "$TARBALL")"
