# ASUSWRT inventory. Read only. Never export client identifiers, WAN IP, SSIDs or secrets.
echo __DEVICE__
nvram get odmpid
nvram get lan_ipaddr
nvram get lan_netmask
nvram get lan_ifname
nvram get dhcp_static_x
nvram get dhcp_start
nvram get dhcp_end
date +%s
echo __ARP__
awk 'NR>1 && $3=="0x2" && $6=="br0" { print $1, $4 }' /proc/net/arp
echo __NEIGH__
ip -4 neigh show dev br0 2>/dev/null | awk '$2=="lladdr" {print $1,$3,$NF}'
echo __DHCP__
for f in /var/lib/misc/dnsmasq.leases /tmp/var/lib/misc/dnsmasq.leases /tmp/dnsmasq.leases /var/lib/dnsmasq/dnsmasq.leases; do
  if [ -r "$f" ]; then
    awk 'NF>=4 && $2 ~ /:/ {print $1,$2,$3,$4}' "$f"
    break
  fi
done
echo __FIXED__
nvram get dhcp_staticlist | tr '<' '\n' | awk -F '>' 'NF>=2 && $1 ~ /:/ {print $1,$2,$4}'
echo __NAMES__
nvram get custom_clientlist | tr '<' '\n' | awk -F '>' 'NF>=2 && $2 ~ /:/ {print $2,$1}'
echo __FEATURES__
for k in wan0_pppoe_ifname wan0_proto fw_enable_x wan0_nat_x sshd_enable; do echo "$k=$(nvram get "$k")"; done
grep -Ei 'mac|addrtype|comment|connmark|^set$|physdev|iprange|conntrack' /proc/net/ip_tables_matches
grep -Ei 'fullcone|^MARK$|CONNMARK' /proc/net/ip_tables_targets
iptables -t nat -S POSTROUTING | grep -c 'ppp0 .*MASQUERADE'
iptables -t nat -S | grep 'ppp0' | grep -c FULLCONENAT
for f in /usr/sbin/ipset /usr/sbin/iptables-restore /usr/sbin/iptables-save /usr/bin/sha256sum; do [ -x "$f" ] && echo "$f"; done
echo __END__
