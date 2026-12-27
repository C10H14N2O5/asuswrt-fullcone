#!/bin/sh
# Local-only test: the functions below replace ALL router-facing commands.
# Launch from the repository root. No router, root or SSH access is used.
set -eu
base=$PWD
mkdir -p tmp
sandbox=$(mktemp -d "$base/tmp/mock.XXXXXXXX")
cd "$sandbox"
trap 'rm -f table next changes targets leases compat inventory router; rmdir "$sandbox"' EXIT
for file in compat inventory router; do
    sed -e 's|/proc/net/ip_tables_targets|./targets|g' \
        -e 's|/var/lib/misc/dnsmasq.leases /tmp/var/lib/misc/dnsmasq.leases /tmp/dnsmasq.leases /var/lib/dnsmasq/dnsmasq.leases|./leases|g' \
        -e 's|/tmp/yuno_desktop_fc_v1.lock|./test.lock|g' "$base/src/$file.sh" > "$file"
done
echo FULLCONENAT > targets
echo '0 02:00:00:00:00:01 10.20.30.1 demo *' > leases
gw=10.20.30.254
wan_ip=203.0.113.42
model_id=TX-AX6000
nvram() {
    case "$2" in
        odmpid|productid) echo "$model_id";;
        lan_ipaddr) echo "$gw";;
        lan_netmask) echo 255.255.255.0;;
        lan_ifname) echo br0;;
        wan0_ipaddr) echo "$wan_ip";;
        wan0_pppoe_ifname) echo ppp0;;
        dhcp_static_x|wan0_nat_x|fw_enable_x) echo 1;;
        dhcp_staticlist) echo '<02:00:00:00:00:02>10.20.30.2>>demo2';;
        *) echo '';;
    esac
}
ip() { echo '10.20.30.1 lladdr 02:00:00:00:00:01 REACHABLE'; }
iptables() {
    [ "$1 $2" = '-t nat' ] || return 1
    shift 2
    if [ "$1" = -S ]; then cat table; return 0; fi
    echo "$*" >> changes
    if [ -n "$fault" ] && [ "$1 $2" = "$fault" ]; then return 1; fi
    action=$1
    ch=$2
    shift 2
    case "$action" in
        -N) echo "-N $ch" >> table;;
        -I) shift; { echo "-A $ch $*"; cat table; } > next; mv next table;;
        -A)
            if [ "$ch" = PREROUTING ]; then
                echo "-A $ch -d $4 -i $2 -p $6 -j $8" >> table
            else
                echo "-A $ch $*" >> table
            fi;;
        -D|-X)
            line="-A $ch $*"
            if [ "$ch" = PREROUTING ]; then line="-A $ch -d $4 -i $2 -p $6 -j $8"; fi
            if [ "$action" = -X ]; then line="-N $ch"; fi
            grep -Fqx -- "$line" table || return 1
            grep -Fvx -- "$line" table > next; mv next table;;
        -F) grep -v "^-A $ch " table > next; mv next table;;
        *) return 1;;
    esac
}
fault=''
stock='-P PREROUTING ACCEPT
-P POSTROUTING ACCEPT
-A PREROUTING -d 203.0.113.42/32 -j VSERVER
-A POSTROUTING -o ppp0 -j MASQUERADE
-A POSTROUTING -s 10.20.30.0/24 -d 10.20.30.0/24 -o br0 -j FULLCONENAT'
echo "$stock" > table
: > changes
fixture() ( set +e; . "./$1"; )
run() ( set +e; set -- "$gw" "$@"; . ./router; )
expect() {
    wanted="$1"; shift
    got=$(run "$@") || :
    [ "$got" = "$wanted" ] || { echo "Expected $wanted got $got"; cat table; exit 1; }
    [ ! -d test.lock ]
}
model_id=Other
fixture compat | grep -q 'odmpid=Other'
expect 'ERROR MODEL' 10.20.30.1
[ ! -s changes ]
model_id=TX-AX6000
caps=$(fixture compat)
echo "$caps" | grep -q 'masq=yes'
echo "$caps" | grep -q 'cone=yes'
echo "$caps" | grep -q 'nat=readable'
echo "$caps" | grep -q '^missing=$'
echo '1500000000 02:00:00:00:00:03 10.20.30.3 old *' >> leases
inv=$(fixture inventory)
echo "$inv" | grep -q 'LEASE 02:00:00:00:00:01 10.20.30.1'
echo "$inv" | grep -q 'FIXED 02:00:00:00:00:02 10.20.30.2'
echo "$inv" | grep -q '^END$'
if echo "$inv" | grep -q '10.20.30.3'; then exit 1; fi
echo 'malformed' > leases
if fixture inventory >/dev/null; then echo "malformed lease passed"; exit 1; fi
[ ! -s changes ]
echo "PASS preflight and inventory are read-only"
expect 'OK APPLIED' 10.20.30.1 10.20.30.2
: > changes
expect 'OK UNCHANGED' 10.20.30.2 10.20.30.1
[ ! -s changes ]
echo "PASS installation and idempotent check"
expect 'OK APPLIED' 10.20.30.2
[ "$(wc -l < changes)" -eq 1 ]
grep -q -- '^-D YUNO_FC_OUT1 -s 10.20.30.1/32 ' changes
expect 'OK APPLIED' 10.20.30.2 10.20.30.3
[ "$(wc -l < changes)" -eq 2 ]
echo "PASS remove and restore one device without touching others"
wan_ip=203.0.113.55
expect 'OK APPLIED' 10.20.30.2
grep -Fq -- '-d 203.0.113.55/32 -i ppp0' table
expect 'OK UNCHANGED' 10.20.30.2
expect 'OK APPLIED'
expect 'OK UNCHANGED'
[ "$(cat table)" = "$stock" ]
echo "PASS redial and removal leave stock NAT intact"
fault='-I POSTROUTING'
expect 'ERROR UPDATE' 10.20.30.1
[ "$(cat table)" = "$stock" ]
fault=''
echo '-N YUNO_FC_OUT1' >> table
echo '-A YUNO_FC_OUT1 -s 10.20.30.3/32 -p udp -j DROP' >> table
: > changes
expect 'ERROR FOREIGN' 10.20.30.1
[ ! -s changes ]
echo "PASS partial failure cleanup and refusal of foreign rules"
