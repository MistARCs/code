#!/usr/bin/env bash
# Starts the lab's services again after WSL was restarted (setup.sh has run
# before; nothing is installed or reconfigured here). Run as root:
#   wsl -d Ubuntu-24.04 -u root -- bash /mnt/c/.../SpareFiles/wsl-testlab/start.sh
set -euo pipefail
LAB=/opt/lab; TLS=$LAB/tls; R=$LAB/bin/rclone
[ -x "$R" ] || { echo "the lab is not set up: run setup.sh first"; exit 1; }
systemctl disable --now ssh.socket >/dev/null 2>&1 || true
systemctl restart ssh.service vsftpd dovecot
systemctl restart smbd 2>/dev/null || true
pkill -f 'rclone serve' 2>/dev/null || true
nohup "$R" serve s3 --addr 127.0.0.1:9000 --auth-key "MISTARCSKEY,MISTARCSSECRET0123" "$LAB/s3-data" >"$LAB/logs/s3.log" 2>&1 &
nohup "$R" serve s3 --addr 127.0.0.1:9443 --cert "$TLS/server.crt" --key "$TLS/server.key" --auth-key "MISTARCSKEY,MISTARCSSECRET0123" "$LAB/s3tls-data" >"$LAB/logs/s3tls.log" 2>&1 &
nohup "$R" serve s3 --addr 127.0.0.1:9444 --cert "$TLS/bad.crt" --key "$TLS/bad.key" --auth-key "MISTARCSKEY,MISTARCSSECRET0123" "$LAB/s3bad-data" >"$LAB/logs/s3bad.log" 2>&1 &
nohup "$R" serve webdav --addr 127.0.0.1:8080 --user dav --pass davpass "$LAB/webdav-data" >"$LAB/logs/webdav.log" 2>&1 &
nohup "$R" serve webdav --addr 127.0.0.1:8443 --cert "$TLS/server.crt" --key "$TLS/server.key" --user dav --pass davpass "$LAB/webdav-tls-data" >"$LAB/logs/webdavtls.log" 2>&1 &
sleep 1
ss -ltnp 2>/dev/null | grep -E ':9000|:9443|:9444|:8080|:8443|:21 |:2222|:993|:143 |:1445' | awk '{print $4}' | sort
