# BusyBox sh. Return only the fields required to resolve a LAN device.
set -efu
export LC_ALL=C
fail() { echo "ERROR $1"; exit 2; }
model=$(nvram get odmpid)
[ "${model:-$(nvram get productid)}" = TX-AX6000 ] || fail MODEL
[ "$(nvram get lan_ifname)" = br0 ] || fail LAN
[ "$(nvram get lan_netmask)" = 255.255.255.0 ] || fail LAN
[ "$(nvram get wan0_pppoe_ifname)" = ppp0 ] || fail WAN
[ "$(nvram get wan0_nat_x)" = 1 ] || fail NAT
[ "$(nvram get fw_enable_x)" = 1 ] || fail FIREWALL
case "$(nvram get dmz_ip)" in ''|0.0.0.0) ;; *) fail DMZ;; esac
grep -qx FULLCONENAT /proc/net/ip_tables_targets || fail MODULE
gw=$(nvram get lan_ipaddr)
now=$(date +%s)
[ "$now" -gt 1600000000 ] || fail CLOCK
echo "LAN $gw"
static=$(nvram get dhcp_static_x)
case "$static" in
  1)
    bindings=$(nvram get dhcp_staticlist)
    printf '%s\n' "$bindings" | tr '<' '\n' | awk -F '>' '
        NF && NF<2 {exit 2}
        NF>=2 {print "FIXED",toupper($1),$2,$4}' || fail STATIC
    ;;
  0) ;;
  *) fail STATIC;;
esac
leases=''
for file in /var/lib/misc/dnsmasq.leases /tmp/var/lib/misc/dnsmasq.leases /tmp/dnsmasq.leases /var/lib/dnsmasq/dnsmasq.leases; do
    if [ -r "$file" ]; then leases="$file"; break; fi
done
[ -n "$leases" ] || fail LEASE
# Some ASUS builds store relative lease durations. Use the current dnsmasq
# file only. Absolute expiry timestamps must be in the future.
awk -v now="$now" '
  NF && $1!="duid" && $3 !~ /:/ {
    if (NF<4 || $1 !~ /^[0-9]+$/) exit 2
    if ($1==0 || $1<1000000000 || $1>now) print "LEASE",toupper($2),$3,$4
  }' "$leases" || fail LEASE
neighbors=$(ip -4 neigh show dev br0) || fail NEIGH
printf '%s\n' "$neighbors" | awk '
  $2=="lladdr" && ($NF=="REACHABLE" || $NF=="PERMANENT") {print "LIVE",toupper($3),$1}'
# User-assigned aliases are optional. Never treat them as address evidence.
aliases=$(nvram get custom_clientlist) || aliases=''
printf '%s\n' "$aliases" | tr '<' '\n' | awk -F '>' '
  NF>=2 && $2 ~ /:/ {print "NAME",toupper($2),$1}'
echo END
