# ASUS TX-AX6000, original ASUSWRT 388. Runtime IPv4 NAT only.
# Run via the supplied BAT. One MAC per line; comments after # are for humans.
set -f
action=$1
whitelist=$(cat <<'END_DEVICES'
@DEVICES@
END_DEVICES
)
set -- $(printf '%s\n' "$whitelist" | awk 'NF && $1 !~ /^#/ {print toupper($1)}')
policy() (
set -u
export LC_ALL=C
mode=$1
shift
case "$mode" in apply|check|remove|status) ;; *) echo "Invalid mode"; exit 2;; esac
out=YUNO_FC_OUT1
inc=YUNO_FC_IN1
lock=/tmp/yuno_desktop_fc_v1.lock
ipt() { iptables -t nat "$@"; }
die() { echo "ERROR: $*" >&2; exit 2; }
[ "$(nvram get odmpid)" = TX-AX6000 ] || die 'Unexpected router model'
[ "$(nvram get lan_ipaddr)" = 192.168.50.1 ] && [ "$(nvram get lan_netmask)" = 255.255.255.0 ] || die 'LAN changed'
[ "$(nvram get lan_ifname)" = br0 ] || die 'LAN interface changed'
snapshot() { rules=$(ipt -S) || die 'Cannot read NAT table'; }
snapshot
if [ "$mode" = status ]; then
    echo 'Owned chains and counters:'
    for ch in "$out" "$inc"; do
        if echo "$rules" | grep -q "^-N $ch$"; then ipt -nvxL "$ch"; else echo "$ch absent"; fi
    done
    exit 0
fi
# Refuse to delete ambiguous chains, custom policy or jumps from other chains.
owned_ok() {
    echo "$rules" | awk -v oc="$out" -v ic="$inc" '
    $1=="-A" && $2==oc {if ($NF!="FULLCONENAT" || $0 !~ / -s 192[.]168[.]50[.][0-9]+\/32 / || $0 !~ / -p udp /) bad=1}
    $1=="-A" && $2==ic {if ($NF!="FULLCONENAT" || $0 !~ / -p udp /) bad=1}
    $NF==oc && $1!="-N" {if ($2!="POSTROUTING" || $0 !~ / -o ppp0 / || $0 !~ / -p udp /) bad=1}
    $NF==ic && $1!="-N" {if ($2!="PREROUTING" || $0 !~ / -i ppp0 / || $0 !~ / -p udp / || $0 !~ / -d [0-9.]+\/32 /) bad=1}
    END {exit bad+0}'
}
# Remove only the two hooks created here. The WAN address can change on PPPoE reconnect.
clear_owned() {
    current=$(ipt -S) || return 1
    if echo "$current" | grep -q "^-A POSTROUTING .* -j $out$"; then
        ipt -D POSTROUTING -o ppp0 -p udp -j "$out" || return 1
    fi
    for ip in $(echo "$current" | awk -v chain="$inc" '$1=="-A" && $2=="PREROUTING" && $NF==chain {for(i=3;i<NF;i++) if($i=="-d")print $(i+1)}'); do
        ipt -D PREROUTING -i ppp0 -d "$ip" -p udp -j "$inc" || return 1
    done
    for ch in "$out" "$inc"; do
        if echo "$current" | grep -q "^-N $ch$"; then
            ipt -F "$ch" && ipt -X "$ch" || return 1
        fi
    done
    current=$(ipt -S) || return 1
    if echo "$current" | grep -Eq "(^| )($inc|$out)( |$)"; then return 1; fi
    return 0
}
dirty=0
finish() {
    if [ "$dirty" = 1 ]; then
        clear_owned && echo 'Incomplete setup removed' || echo 'CHECK ROLLBACK: run remove'
    fi
    rmdir "$lock" 2>/dev/null || :
}
if [ "$mode" != check ]; then
    mkdir "$lock" 2>/dev/null || die 'Another run is active or lock remains'
    trap finish 0
    trap 'exit 3' HUP INT TERM
    snapshot
fi
owned_ok || die 'Unexpected contents in managed chains'
if [ "$mode" = remove ]; then
    clear_owned || die 'Could not remove managed hooks'
    echo 'REMOVED - other NAT rules retained'
    exit 0
fi
[ "$#" -gt 0 ] || die 'Empty list. No changes. Use remove to uninstall.'
[ "$(nvram get wan0_pppoe_ifname)" = ppp0 ] && [ "$(nvram get wan0_nat_x)" = 1 ] || die 'Expected PPPoE ppp0 with NAT'
[ "$(nvram get fw_enable_x)" = 1 ] || die 'Router firewall must be on'
case "$(nvram get dmz_ip)" in ''|0.0.0.0) ;; *) die 'DMZ is enabled';; esac
wan=$(nvram get wan0_ipaddr)
echo "$wan" | awk -F. 'NF!=4 || $1==0 {exit 1} {for(i=1;i<=4;i++)if($i !~ /^[0-9]+$/ || $i>255)exit 1}' || die 'No WAN address'
grep -qx FULLCONENAT /proc/net/ip_tables_targets || die 'No full cone target'
echo "$rules" | grep -q '^-A POSTROUTING .*ppp0 .*MASQUERADE' || die 'Missing default masquerade'
if echo "$rules" | grep -qE 'ppp0 .*FULLCONENAT'; then die 'Another direct WAN full cone rule exists'; fi
# Only current DHCP assignments, static reservations, or live LAN neighbors.
fixed=''
if [ "$(nvram get dhcp_static_x)" = 1 ]; then fixed=$(nvram get dhcp_staticlist | tr '<' '\n' | awk -F '>' 'NF>=2 {print "static",toupper($1),$2}'); fi
lease=''
for file in /var/lib/misc/dnsmasq.leases /tmp/var/lib/misc/dnsmasq.leases /tmp/dnsmasq.leases /var/lib/dnsmasq/dnsmasq.leases; do
    if [ -r "$file" ]; then
        lease=$(awk -v now="$(date +%s)" 'NF>=4 && $2 ~ /:/ && ($1==0 || $1<1000000000 || $1>=now) {print "lease",toupper($2),$3}' "$file")
        break
    fi
done
neigh=$(ip -4 neigh show dev br0 2>/dev/null | awk '$2=="lladdr" && ($NF=="REACHABLE" || $NF=="PERMANENT") {print "seen",toupper($3),$1}')
targets=''
missing=0
for mac in "$@"; do
    echo "$mac" | grep -Eq '^([0-9A-F][0-9A-F]:){5}[0-9A-F][0-9A-F]$' || die 'Bad MAC'
    match=$(printf '%s\n' "$fixed" "$lease" "$neigh" | awk -v m="$mac" '
      $3 ~ /^192[.]168[.]50[.][0-9]+$/ {
        if ($2==m) {if(sel!="" && sel!=$3) bad=1;sel=$3}
        else occupied[$3]=1
      }
      END {if (!bad && sel!="" && !(sel in occupied)) print sel}')
    if [ -z "$match" ]; then
        echo "SKIP *$(echo "$mac" | cut -c13-) unresolved/conflicting MAC"
        missing=1
        continue
    fi
    case " $targets " in *" $match "*) continue;; esac
    endip=$(echo "$match" | cut -d. -f4)
    [ "$endip" -gt 1 ] && [ "$endip" -lt 255 ] || die 'Invalid device IP'
    targets="$targets $match"
    echo "SELECT $match *$(echo "$mac" | cut -c13-)"
done
targets=$(echo "$targets" | awk '{$1=$1;print}')
# Compare semantic order before the stock MASQUERADE and after other DNAT rules.
matches() {
    echo "$rules" | awk -v oc="$out" -v ic="$inc" -v wan="$wan/32" -v expected="$targets" '
    $1=="-A" && $2=="POSTROUTING" && /ppp0/ && /MASQUERADE/ {masq=1}
    $1=="-A" && $2=="POSTROUTING" && $NF==oc {o++;if(masq)bad=1}
    $1=="-A" && $2=="PREROUTING" && $NF==ic {i++;if(!index($0," -d " wan " "))bad=1}
    $1=="-A" && $2==ic {r++}
    $1=="-A" && $2==oc {for(j=3;j<NF;j++)if($j=="-s"){a=$(j+1);sub(/\/32$/,"",a);got=got (got?" ":"") a}}
    END {exit !(o==1 && i==1 && r==1 && !bad && got==expected)}'
}
if [ "$mode" = check ]; then
    if matches; then echo 'MATCH'; exit "$missing"; fi
    echo 'DIFF (read only)'; exit 1
fi
if [ -z "$targets" ]; then
    clear_owned || die 'Cleanup failed'
    die 'No validated devices. Managed rules withdrawn.'
fi
if matches; then echo 'UNCHANGED'; exit "$missing"; fi
clear_owned || die 'Could not clear previous managed rules'
dirty=1
ipt -N "$out" && ipt -N "$inc" || die 'Cannot create chains'
for ip in $targets; do
    ipt -A "$out" -s "$ip/32" -p udp -j FULLCONENAT || die 'Cannot add outbound rule'
done
ipt -A "$inc" -p udp -j FULLCONENAT || die 'Cannot add inbound rule'
ipt -A PREROUTING -i ppp0 -d "$wan/32" -p udp -j "$inc" || die 'Cannot hook inbound'
ipt -I POSTROUTING 1 -o ppp0 -p udp -j "$out" || die 'Cannot hook outbound'
snapshot
owned_ok && matches || die 'Rule check failed'
dirty=0
echo 'APPLIED - new IPv4 UDP mappings only'
exit "$missing"
)
case "$action" in
    verify)
        policy apply "$@" || exit $?
        policy apply "$@" || exit $?
        policy check "$@" || exit $?
        policy status "$@" ;;
    *) policy "$action" "$@" ;;
esac
