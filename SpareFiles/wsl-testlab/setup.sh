#!/usr/bin/env bash
# MistARCs connector test lab for WSL / any Ubuntu 24.04.
# Brings up five real, heterogeneous storage servers on localhost — no external
# accounts needed — so the connectors can be tested against real software:
#
#   s3     -> rclone serve s3     127.0.0.1:9000   (bucket "mistarcs", http)
#   s3tls  -> rclone serve s3     localhost:9443   (https)
#   webdav -> rclone serve webdav 127.0.0.1:8080   (http)
#   davtls -> rclone serve webdav localhost:8443   (https)
#   ftp    -> vsftpd              127.0.0.1:21
#   sftp   -> OpenSSH             127.0.0.1:2222
#   imap   -> Dovecot (TLS)       localhost:993, STARTTLS/plain :143
#   smb    -> Samba (SMB3)        127.0.0.1:1445, shares mistarcs + secure (encryption required)
#   bad    -> rclone serve s3     localhost:9444   (https, UNTRUSTED cert:
#                                                   the client must refuse it)
#
# TLS uses a throwaway lab CA (installed into the system trust store) that signs
# a proper server certificate (CA:FALSE, SAN localhost/127.0.0.1). rustls, like
# browsers, refuses a self-signed CA certificate used directly as a server cert.
#
# Run as root:  sudo bash setup.sh
# Credentials are throwaway test values written to /opt/lab/lab.env.
set -euo pipefail

LAB=/opt/lab
TLS=$LAB/tls
mkdir -p "$LAB"/{bin,s3-data/mistarcs,s3tls-data/mistarcs,s3bad-data/mistarcs,webdav-data,webdav-tls-data,logs,mail} "$TLS"

echo "== packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq dovecot-imapd vsftpd openssh-server ca-certificates curl openssl unzip \
  tor socat dosfstools mtools

echo "== lab TLS: throwaway CA + server certificate for localhost"
if [ ! -f "$TLS/ca.crt" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -keyout "$TLS/ca.key" -out "$TLS/ca.crt" -subj "/CN=MistARCs lab CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
fi
openssl req -newkey rsa:2048 -nodes -keyout "$TLS/server.key" -out "$TLS/server.csr" -subj "/CN=localhost" >/dev/null 2>&1
printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n' >"$TLS/server.ext"
openssl x509 -req -in "$TLS/server.csr" -CA "$TLS/ca.crt" -CAkey "$TLS/ca.key" -CAcreateserial \
  -days 365 -out "$TLS/server.crt" -extfile "$TLS/server.ext" >/dev/null 2>&1
# negative test: a well-formed server cert, but issued by a CA that is NOT in the
# trust store — so the only thing wrong with it is the unknown issuer
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout "$TLS/bad-ca.key" -out "$TLS/bad-ca.crt" -subj "/CN=Untrusted test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "$TLS/bad.key" -out "$TLS/bad.csr" -subj "/CN=localhost" >/dev/null 2>&1
openssl x509 -req -in "$TLS/bad.csr" -CA "$TLS/bad-ca.crt" -CAkey "$TLS/bad-ca.key" -CAcreateserial \
  -days 365 -out "$TLS/bad.crt" -extfile "$TLS/server.ext" >/dev/null 2>&1
rm -f /usr/local/share/ca-certificates/mistarcs-lab.crt # old self-signed lab cert
cp "$TLS/ca.crt" /usr/local/share/ca-certificates/mistarcs-lab-ca.crt
update-ca-certificates --fresh >/dev/null 2>&1

echo "== rclone (serves s3 + webdav, http and https)"
if [ ! -x "$LAB/bin/rclone" ]; then
  curl -fsSL https://downloads.rclone.org/rclone-current-linux-amd64.zip -o "$LAB/bin/rclone.zip"
  (cd "$LAB/bin" && unzip -o -q rclone.zip && cp rclone-*-linux-amd64/rclone ./rclone && chmod +x rclone)
fi
pkill -f 'rclone serve' 2>/dev/null || true
R="$LAB/bin/rclone"
nohup "$R" serve s3 --addr 127.0.0.1:9000 \
  --auth-key "MISTARCSKEY,MISTARCSSECRET0123" "$LAB/s3-data" >"$LAB/logs/s3.log" 2>&1 &
nohup "$R" serve s3 --addr 127.0.0.1:9443 --cert "$TLS/server.crt" --key "$TLS/server.key" \
  --auth-key "MISTARCSKEY,MISTARCSSECRET0123" "$LAB/s3tls-data" >"$LAB/logs/s3tls.log" 2>&1 &
nohup "$R" serve s3 --addr 127.0.0.1:9444 --cert "$TLS/bad.crt" --key "$TLS/bad.key" \
  --auth-key "MISTARCSKEY,MISTARCSSECRET0123" "$LAB/s3bad-data" >"$LAB/logs/s3bad.log" 2>&1 &
nohup "$R" serve webdav --addr 127.0.0.1:8080 \
  --user dav --pass davpass "$LAB/webdav-data" >"$LAB/logs/webdav.log" 2>&1 &
nohup "$R" serve webdav --addr 127.0.0.1:8443 --cert "$TLS/server.crt" --key "$TLS/server.key" \
  --user dav --pass davpass "$LAB/webdav-tls-data" >"$LAB/logs/webdavtls.log" 2>&1 &

echo "== users (throwaway)"
id sftpuser >/dev/null 2>&1 || useradd -m -s /bin/bash sftpuser; echo "sftpuser:sftppass" | chpasswd
id ftpuser  >/dev/null 2>&1 || useradd -m -s /bin/bash ftpuser;  echo "ftpuser:ftppass"  | chpasswd
mkdir -p /home/ftpuser/mistarcs && chown -R ftpuser:ftpuser /home/ftpuser

echo "== sshd on 2222 (no socket activation): key-only admin, sftp-only test user"
# The sftp server is also reachable as an onion service, so: no passwords except
# for the throwaway sftp test user, and that user gets SFTP only (no shell, no
# forwarding). Optional admin key for root: LAB_ADMIN_PUBKEY="ssh-ed25519 ..."
cat > /etc/ssh/sshd_config.d/lab.conf <<'EOF'
# MistARCs test lab
Port 2222
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password

Match User sftpuser
    PasswordAuthentication yes
    ForceCommand internal-sftp
    PermitTTY no
    AllowTcpForwarding no
    AllowAgentForwarding no
    AllowStreamLocalForwarding no
    X11Forwarding no
    PermitTunnel no
Match all
EOF
if [ -n "${LAB_ADMIN_PUBKEY:-}" ]; then
  install -d -m 700 /root/.ssh; touch /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys
  grep -qF "$LAB_ADMIN_PUBKEY" /root/.ssh/authorized_keys || echo "$LAB_ADMIN_PUBKEY" >> /root/.ssh/authorized_keys
fi
sshd -t
systemctl disable --now ssh.socket >/dev/null 2>&1 || true
systemctl restart ssh.service
SFTP_HOSTKEY=$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}')

echo "== vsftpd"
cat > /etc/vsftpd.conf <<EOF
listen=YES
listen_ipv6=NO
anonymous_enable=NO
local_enable=YES
write_enable=YES
pasv_enable=YES
pasv_address=127.0.0.1
pasv_min_port=30000
pasv_max_port=30020
seccomp_sandbox=NO
# FTPS (explicit, AUTH TLS) with the lab certificate; plain FTP stays allowed
ssl_enable=YES
rsa_cert_file=/opt/lab/tls/server.crt
rsa_private_key_file=/opt/lab/tls/server.key
allow_anon_ssl=NO
force_local_logins_ssl=NO
force_local_data_ssl=NO
require_ssl_reuse=NO
EOF
systemctl restart vsftpd

echo "== dovecot (IMAPS with the lab-CA-signed server cert; 143 for STARTTLS and plain logins)"
getent group vmail >/dev/null || groupadd -g 5000 vmail
id vmail >/dev/null 2>&1 || useradd -g vmail -u 5000 -d "$LAB/mail" -s /usr/sbin/nologin vmail
chown -R vmail:vmail "$LAB/mail"
echo 'mailuser:{PLAIN}mailpass:5000:5000::/opt/lab/mail/mailuser' > /etc/dovecot/lab.users
cat > /etc/dovecot/local.conf <<'EOF'
protocols = imap
ssl = yes
ssl_cert = </opt/lab/tls/server.crt
ssl_key = </opt/lab/tls/server.key
disable_plaintext_auth = no
mail_location = maildir:/opt/lab/mail/%u
passdb {
  driver = passwd-file
  args = scheme=PLAIN username_format=%u /etc/dovecot/lab.users
}
userdb {
  driver = passwd-file
  args = username_format=%u /etc/dovecot/lab.users
}
service imap-login {
  inet_listener imap {
    port = 143
  }
  inet_listener imaps {
    port = 993
    ssl = yes
  }
}
EOF
systemctl restart dovecot

echo "== samba (like the server: SMB3 only, signing mandatory, encryption offered; port 1445)"
apt-get install -y -qq samba >/dev/null
id smbuser >/dev/null 2>&1 || useradd -M -d /nonexistent -s /usr/sbin/nologin smbuser
install -d -o smbuser -m 0700 "$LAB/smb-data" "$LAB/smb-secure"
cat > /etc/samba/smb.conf <<'EOF'
[global]
   workgroup = LAB
   server role = standalone server
   smb ports = 1445
   server min protocol = SMB3
   server signing = mandatory
   server smb encrypt = if_required
   map to guest = never
   restrict anonymous = 2
   load printers = no
   disable spoolss = yes
   log file = /opt/lab/logs/samba.%m
[mistarcs]
   path = /opt/lab/smb-data
   valid users = smbuser
   read only = no
[secure]
   path = /opt/lab/smb-secure
   valid users = smbuser
   read only = no
   server smb encrypt = required
EOF
printf 'smbpass\nsmbpass\n' | smbpasswd -s -a smbuser >/dev/null
systemctl disable --now nmbd >/dev/null 2>&1 || true
systemctl restart smbd

echo "== tor: publish sftp and s3 as onion services (for the Tails test)"
grep -q mistarcs-sftp /etc/tor/torrc || printf '\n# MistARCs lab: SFTP as an onion service (throwaway)\nHiddenServiceDir /var/lib/tor/mistarcs-sftp/\nHiddenServicePort 22 127.0.0.1:2222\n' >> /etc/tor/torrc
# s3 goes through a logging socat (9001 -> 9000) that records the source of
# every connection: onion connections always arrive from the local Tor daemon
grep -q mistarcs-s3 /etc/tor/torrc || printf '\n# MistARCs lab: S3 (via a logging socat on 9001) as an onion service (throwaway)\nHiddenServiceDir /var/lib/tor/mistarcs-s3/\nHiddenServicePort 80 127.0.0.1:9001\n' >> /etc/tor/torrc
systemctl restart tor@default
systemctl stop mistarcs-s3log >/dev/null 2>&1 || true; systemctl reset-failed mistarcs-s3log >/dev/null 2>&1 || true
systemd-run --unit=mistarcs-s3log /bin/sh -c \
  "exec socat -d -d TCP-LISTEN:9001,bind=127.0.0.1,fork,reuseaddr TCP:127.0.0.1:9000 2>>$LAB/logs/s3-onion-access.log" >/dev/null
for i in $(seq 1 30); do [ -f /var/lib/tor/mistarcs-s3/hostname ] && break; sleep 2; done
echo "sftp onion: $(cat /var/lib/tor/mistarcs-sftp/hostname 2>/dev/null || echo '(not ready yet)')"
echo "s3 onion:   $(cat /var/lib/tor/mistarcs-s3/hostname 2>/dev/null || echo '(not ready yet)')"

cat > "$LAB/lab.env" <<EOF
# throwaway test credentials
export SFTP_HOSTKEY="$SFTP_HOSTKEY"
EOF

echo
echo "== servers up:"
ss -ltnp 2>/dev/null | grep -E ':9000|:9443|:9444|:8080|:8443|:21 |:2222|:993' || true
echo "SFTP host key: $SFTP_HOSTKEY"
echo "done. Now run test.sh"
