# RHSA Manager: read-only inventory. Prints which build of the VM this is, the running kernel,
# the Qualys agent state and every installed RPM. Writes nothing and needs no root.
LC_ALL=C; PATH=/usr/sbin:/usr/bin:/sbin:/bin; export LC_ALL PATH
echo "MACHINE|$(cat /etc/machine-id 2>/dev/null)"
echo "INSTANCE|$(cat /var/lib/cloud/data/instance-id 2>/dev/null)"
echo "HOSTKEYS|$(cat /etc/ssh/ssh_host_*_key.pub 2>/dev/null | sort | cksum)"
echo "KERNEL|$(uname -r)"
echo "BOOT|$(awk '$1=="btime"{print $2}' /proc/stat 2>/dev/null)"
if A=$(rpm -q --qf '%{VERSION}-%{RELEASE}' qualys-cloud-agent 2>/dev/null); then
  echo "AGENT|$A|$(systemctl is-active qualys-cloud-agent 2>/dev/null)|$(cat /etc/qualys/hostid 2>/dev/null)|$(stat -c %Y /var/log/qualys/qualys-cloud-agent.log 2>/dev/null)"
else
  echo "AGENT|MISSING"
fi
# Enabled module streams, RHEL 8 and later (nginx:1.26, nodejs:20, ...)
cat /etc/dnf/modules.d/*.module 2>/dev/null | awk '
  function flush() { if (n != "" && s != "" && st == "enabled") print "MODULE|" n ":" s; s = ""; st = "" }
  /^\[/ { flush(); n = substr($0, 2, index($0, "]") - 2) }
  /^stream *=/ { sub(/^[^=]*= */, ""); s = $0 }
  /^state *=/ { sub(/^[^=]*= */, ""); st = $0 }
  END { flush() }'
rpm -qa --qf 'RPM|%{NAME}|%|EPOCH?{%{EPOCH}}:{0}|:%{VERSION}-%{RELEASE}|%{ARCH}|%{INSTALLTIME}\n'
echo "END|ok"
