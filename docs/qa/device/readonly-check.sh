#!/system/bin/sh
# IHateAds QA tester 2: READ-ONLY on-device check. Changes nothing.
# Run as root:  su -c sh /sdcard/Download/ihateads-device-check.sh > /sdcard/Download/ihateads-check.txt 2>&1
M=/data/adb/modules/ihateads; D=/data/adb/ihateads
s(){ echo; echo "=== $* ==="; }
s version;      grep -E '^(version|versionCode|description)=' $M/module.prop
s daemon;       PID=$(pidof ihateadsd); echo "pid=$PID"; [ -n "$PID" ] && grep -E 'VmRSS|VmHWM|Threads|Gid' /proc/$PID/status && ls /proc/$PID/fd | wc -l | sed 's/^/fds=/' && cat /proc/$PID/oom_score_adj | sed 's/^/oom=/'
s cpu;          [ -n "$PID" ] && cat /proc/$PID/stat | awk '{print "utime="$14" stime="$15}'
s listeners;    for f in udp tcp udp6 tcp6; do echo "-- $f"; grep -E ':(3BF9|3BFA|3BFB|3C14) ' /proc/net/$f | awk '{print $2, $4}'; done
s ipt4_nat;     iptables -w 5 -t nat -S OUTPUT | grep -i ihateads; iptables -w 5 -t nat -S IHATEADS_DNS 2>&1
s ipt4_filter;  iptables -w 5 -S OUTPUT | grep -i ihateads; iptables -w 5 -S IHATEADS_DOT 2>&1 | head -5
s ipt6;         ip6tables -w 5 -t mangle -S OUTPUT | grep -i ihateads; ip6tables -w 5 -t mangle -S IHATEADS_DNS6T 2>&1; ip6tables -w 5 -S INPUT | head -5; ip6tables -w 5 -S IHATEADS_DNS6IN 2>&1
s ip6_rules;    ip -6 rule | grep -E '0x1ad|197'; ip -6 route show table 197
s private_dns;  settings get global private_dns_mode; settings get global private_dns_specifier
s dns_block_test
for h in doubleclick.net googleads.g.doubleclick.net pagead2.googlesyndication.com example.com github.com; do
  printf '%s -> ' $h; (ping -c1 -W2 $h 2>&1 | head -1) ; done
s doh_bypass_hosts; for h in dns.google cloudflare-dns.com dns.quad9.net; do printf '%s -> ' $h; ping -c1 -W2 $h 2>&1 | head -1; done
s https_mitm;   [ -f $D/config.json ] && grep -o '"https_mitm_enabled":[a-z]*' $D/config.json; ls /apex/com.android.conscrypt/cacerts 2>/dev/null | wc -l | sed 's/^/apex_certs=/'
s ct_flags;     device_config get network_security com.android.org.conscrypt.net.flags.certificate_transparency_default_enabled
s stats;        ls -la $D | head -30
s logcat_tail;  logcat -d -t 400 2>/dev/null | grep -i -E 'ihateads|avc:.*ihateads' | tail -60
s done
