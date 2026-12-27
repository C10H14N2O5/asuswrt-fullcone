# Read-only preflight. Never dump all of NVRAM or the NAT table.
set -fu
export LC_ALL=C
echo FC_CHECK
for key in productid odmpid firmver buildno extendno lan_ipaddr lan_netmask lan_ifname wan0_pppoe_ifname wan0_nat_x fw_enable_x dmz_ip wan0_ipaddr; do
    value=$(nvram get "$key" 2>/dev/null) || value=unknown
    case "$key" in
        dmz_ip) case "$value" in ''|0.0.0.0) value=off;; *) value=on;; esac;;
        wan0_ipaddr) case "$value" in ''|unknown|0.0.0.0) value=down;; *) value=up;; esac;;
    esac
    echo "$key=$value"
done
echo "kernel=$(uname -r 2>/dev/null)"
missing=''
# On some ASUS BusyBox builds 'command -v' misses working applets.
available() {
    command -v "$1" >/dev/null 2>&1 && return 0
    for dir in /bin /sbin /usr/bin /usr/sbin; do
        [ -x "$dir/$1" ] && return 0
    done
    return 1
}
for bin in nvram iptables ip grep awk date cut tr mkdir rmdir; do
    available "$bin" || missing="$missing $bin"
done
echo "missing=$missing"
if grep -qx FULLCONENAT /proc/net/ip_tables_targets 2>/dev/null; then echo cone=yes; else echo cone=no; fi
if rules=$(iptables -t nat -S 2>/dev/null); then
    echo nat=readable
    if echo "$rules" | grep -q '^-A POSTROUTING .*ppp0 .*MASQUERADE'; then echo masq=yes; else echo masq=no; fi
    if echo "$rules" | grep -q '^-A POSTROUTING .*ppp0 .*FULLCONENAT'; then echo direct=yes; else echo direct=no; fi
else
    echo nat=unavailable
    echo masq=unknown
    echo direct=unknown
fi
echo END
