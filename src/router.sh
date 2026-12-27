# BusyBox sh. Arguments are validated numeric IPv4 addresses only.
# Keep the legacy chain names and lock to avoid two simultaneous writers.
set -fu
export LC_ALL=C
out=YUNO_FC_OUT1
inc=YUNO_FC_IN1
lock=/tmp/yuno_desktop_fc_v1.lock
gw=$1
shift
fail() { echo "ERROR $1"; exit 2; }
ipt() { iptables -t nat "$@"; }
snapshot() { rules=$(ipt -S) || fail READ; }
check_env() {
    model=$(nvram get odmpid)
    [ "${model:-$(nvram get productid)}" = TX-AX6000 ] || fail MODEL
    [ "$(nvram get lan_ipaddr)" = "$gw" ] && [ "$(nvram get lan_netmask)" = 255.255.255.0 ] &&
        [ "$(nvram get lan_ifname)" = br0 ] || fail LAN
    [ "$(nvram get wan0_pppoe_ifname)" = ppp0 ] && [ "$(nvram get wan0_ipaddr)" = "$wan" ] || fail WAN
    [ "$(nvram get wan0_nat_x)" = 1 ] && [ "$(nvram get fw_enable_x)" = 1 ] || fail FIREWALL
    case "$(nvram get dmz_ip)" in ''|0.0.0.0) ;; *) fail DMZ;; esac
    grep -qx FULLCONENAT /proc/net/ip_tables_targets || fail MODULE
}
mkdir "$lock" 2>/dev/null || fail LOCK
trap 'rmdir "$lock" 2>/dev/null || :' 0
trap 'exit 3' HUP INT TERM
wan=$(nvram get wan0_ipaddr) || fail WAN
echo "$wan" | awk -F. 'NF!=4 || $1==0 {exit 1} {for(i=1;i<=4;i++)if($i !~ /^[0-9]+$/ || $i>255)exit 1}' || fail WAN
check_env
prefix=$(echo "$gw" | cut -d. -f1-3).
targets="$*"
# Reject foreign contents or references, even when the chain names match.
# The order of the addresses in the outbound chain is immaterial.
inspect() {
    snapshot
    state=$(printf '%s\n' "$rules" | awk -v oc="$out" -v ic="$inc" -v wan="$wan" -v gw="$gw" -v prefix="$prefix" -v wanted="$targets" '
    function valid(ip,tail) {
        tail=substr(ip,length(prefix)+1)
        return index(ip,prefix)==1 && ip!=gw && tail~/^[1-9][0-9]*$/ && tail+0<255
    }
    BEGIN {
        n=split(wanted,arr," ")
        for(i=1;i<=n;i++) if(!valid(arr[i]) || want[arr[i]]++) bad=1
    }
    $1=="-P" && $2=="PREROUTING" {pre=1}
    $1=="-P" && $2=="POSTROUTING" {post=1}
    $1=="-A" && $2=="POSTROUTING" && / -o ppp0 / && / -j MASQUERADE/ {masq=1}
    $1=="-A" && / -o ppp0 / && / -j FULLCONENAT/ {bad=1}
    $1=="-A" && $2=="PREROUTING" && hi && / -i ppp0 / && $NF!=ic {order=1}
    $1=="-N" && $2==oc {co++;next}
    $1=="-N" && $2==ic {ci++;next}
    $1=="-A" && $2==oc {
        ip=$4; sub(/\/32$/,"",ip)
        if(!valid(ip) || $0!="-A " oc " -s " ip "/32 -p udp -j FULLCONENAT" || have[ip]++) bad=1
        next
    }
    $1=="-A" && $2==ic {
        if($0!="-A " ic " -p udp -j FULLCONENAT") bad=1
        ri++; next
    }
    $1=="-A" && $NF==oc {
        if($0!="-A POSTROUTING -o ppp0 -p udp -j " oc) bad=1
        if(masq) order=1
        ho++; next
    }
    $1=="-A" && $NF==ic {
        old=$4; sub(/\/32$/,"",old)
        if(old !~ /^[0-9.]+$/ || $0!="-A PREROUTING -d " old "/32 -i ppp0 -p udp -j " ic) bad=1
        hi++; next
    }
    {for(i=1;i<=NF;i++) if($i==ic || $i==oc) bad=1}
    END {
        if(bad || ho>1 || hi>1 || ri>1 || ci>1 || co>1) {print "FOREIGN";exit}
        if(!pre || !post || !masq) {print "NOTREADY";exit}
        if(co+ci+ho+hi+ri==0) {print n?"CREATE":"MATCH";exit}
        # Interrupted installs can be cleaned up only when all remaining
        # records have the exact known format above.
        if(!n || !co || !ci || !ho || !hi || !ri || old!=wan || order) {print "REBUILD";exit}
        for(ip in have) if(!(ip in want)) {print "EDIT";exit}
        for(ip in want) if(!(ip in have)) {print "EDIT";exit}
        print "MATCH"
    }') || fail READ
    case "$state" in MATCH|CREATE|EDIT|REBUILD) ;; FOREIGN) fail FOREIGN;; *) fail READ;; esac
}
clear_owned() {
    if echo "$rules" | grep -q "^-A POSTROUTING .* -j $out$"; then
        ipt -D POSTROUTING -o ppp0 -p udp -j "$out" || return 1
    fi
    for old in $(echo "$rules" | awk -v c="$inc" '$2=="PREROUTING" && $NF==c {print $4}'); do
        ipt -D PREROUTING -i ppp0 -d "$old" -p udp -j "$inc" || return 1
    done
    for chain in "$out" "$inc"; do
        if echo "$rules" | grep -q "^-N $chain$"; then
            ipt -F "$chain" && ipt -X "$chain" || return 1
        fi
    done
}
add() { ipt -A "$out" -s "$1/32" -p udp -j FULLCONENAT; }
create_all() {
    ipt -N "$out" && ipt -N "$inc" || return 1
    for addr in "$@"; do add "$addr" || return 1; done
    ipt -A "$inc" -p udp -j FULLCONENAT &&
        ipt -A PREROUTING -i ppp0 -d "$wan/32" -p udp -j "$inc" &&
        ipt -I POSTROUTING 1 -o ppp0 -p udp -j "$out"
}
inspect
check_env
case "$state" in
  MATCH) echo 'OK UNCHANGED'; exit 0;;
  EDIT)
    current=$(echo "$rules" | awk -v c="$out" '$2==c && $1=="-A" {sub(/\/32$/,"",$4);print $4}' | tr '\n' ' ')
    for addr in $current; do
        case " $targets " in *" $addr "*) continue;; esac
        ipt -D "$out" -s "$addr/32" -p udp -j FULLCONENAT || fail UPDATE
    done
    for addr in "$@"; do
        case " $current " in *" $addr "*) continue;; esac
        add "$addr" || fail UPDATE
    done;;
  CREATE|REBUILD)
    if [ "$state" = REBUILD ]; then clear_owned || fail REMOVE; fi
    if [ "$#" -gt 0 ]; then
        if ! create_all "$@"; then
            inspect
            clear_owned || fail REMOVE
            fail UPDATE
        fi
    fi;;
esac
inspect
check_env
[ "$state" = MATCH ] || fail VERIFY
echo 'OK APPLIED'
