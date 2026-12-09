#!/bin/sh
# OPTIONAL, run on the Cloud Key AFTER you've confirmed you can log in with your key:
#   ssh -i <your key> root@<cloud key>   (no password prompt = good)
# Turns off password logins for SSH. Undo: restore /root/sshd_config.factory and restart ssh.
set -e
grep -qE '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-)' /root/.ssh/authorized_keys 2>/dev/null || {
  echo "STOP: /root/.ssh/authorized_keys has no key, you'd be locked out." >&2; exit 1; }
[ -f /root/sshd_config.factory ] || cp /etc/ssh/sshd_config /root/sshd_config.factory
sed -i -E 's/^#?\s*PasswordAuthentication.*/PasswordAuthentication no/; s/^#?\s*PermitRootLogin.*/PermitRootLogin without-password/' /etc/ssh/sshd_config
grep -q '^PasswordAuthentication no' /etc/ssh/sshd_config || echo 'PasswordAuthentication no' >> /etc/ssh/sshd_config
sshd -t && systemctl restart ssh
echo "SSH is now key-only. Keep this session open and test a NEW login before closing it."
