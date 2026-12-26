"""Collect local ASUS DHCP/ARP data without storing SSH login details."""
import csv, datetime as dt, ipaddress, os, re, subprocess as sp, sys, json
from pathlib import Path
BASE=Path(__file__).resolve().parent
PRIVATE=BASE/'local'
GW='192.168.50.1'
def log(*args):
    print(*args,flush=True)
def ssh(script,user,batch=False,identity=None):
    PRIVATE.mkdir(mode=0o700,exist_ok=True)
    if not re.fullmatch(r'[a-zA-Z0-9_.][a-zA-Z0-9_.-]{0,62}',user):
        raise ValueError("Invalid router login name")
    cmd=[str(Path(os.environ['WINDIR'])/'System32/OpenSSH/ssh.exe') if os.name=='nt' else 'ssh',
         '-T','-o','StrictHostKeyChecking='+('yes' if batch else 'ask'),
         '-o','BatchMode='+('yes' if batch else 'no'),'-o','UpdateHostKeys=no',
         '-o','UserKnownHostsFile=./known_hosts','-o','HashKnownHosts=yes',
         '-o','ForwardAgent=no','-o','ClearAllForwardings=yes','-o','PermitLocalCommand=no',
         '-o','ConnectTimeout=8','-o','ServerAliveInterval=8','-o','ServerAliveCountMax=3',
         '-o','ProxyCommand=none','-o','ProxyJump=none','-p','22','-l',user]
    if identity:cmd+=['-o','IdentitiesOnly=yes','-i',str(Path(identity).expanduser().resolve())]
    cmd+=[GW,'sh','-s']
    proc=sp.run(cmd,cwd=PRIVATE,input=script.replace('\r','').encode()+b'\n',stdout=sp.PIPE,timeout=45 if batch else 225)
    return proc.returncode,proc.stdout.decode('utf8','replace').replace('\r','')
def convert(text):
    parts={}
    for line in text.splitlines():
        if re.fullmatch(r'__[A-Z]+__',line):
            col=parts[line]=[]
        elif parts:col.append(line.strip())
    dev=parts['__DEVICE__']
    if '__END__' not in parts or dev[:4]!=['TX-AX6000',GW,'255.255.255.0','br0']:
        raise ValueError('Unexpected model, network or incomplete output')
    entries={};names={}
    def norm(mac):return mac.upper().replace('-',':')
    def add(ip,mac,kind,name='',exp=''):
        mac=norm(mac)
        if not re.fullmatch('(?:[A-F0-9]{2}:){5}[A-F0-9]{2}',mac) or mac=='00:00:00:00:00:00':return
        try:addr=ipaddress.IPv4Address(ip)
        except ValueError:return
        if addr not in ipaddress.ip_network('192.168.50.0/24') or not 1<int(ip.split('.')[-1])<255:return
        item=entries.setdefault((ip,mac),dict(name='',sources=set(),expires=''))
        item['sources'].add(kind)
        if name and name!='*':item['name']=name
        if exp:item['expires']=exp
    for line in parts['__NAMES__']:
        if len(v:=line.split(maxsplit=1))==2:names[norm(v[0])]=v[1]
    for line in parts['__FIXED__']:
        if len(v:=line.split(maxsplit=2))>=2:add(v[1],v[0],'固定' if dev[4]=='1' else '预留未启用',v[2] if len(v)>2 else '')
    for line in parts['__DHCP__']:
        if len(v:=line.split(maxsplit=3))==4:add(v[2],v[1],'租约',v[3],v[0])
    for line in parts['__ARP__']:
        if len(v:=line.split())==2:add(*v,'ARP')
    for line in parts['__NEIGH__']:
        if len(v:=line.split())==3 and v[2] in ('STALE','REACHABLE','PROBE','DELAY','PERMANENT'):add(v[0],v[1],v[2])
    rows=[]
    for (ip,mac),item in sorted(entries.items(), key=lambda e:ipaddress.ip_address(e[0][0])):
        sources=item['sources']
        name=names.get(mac,item['name']) or '—'
        name=''.join(c for c in name if c.isprintable())[:90]
        if name.lstrip().startswith(('=','+','-','@')):name="'"+name
        note='IP 多条记录' if sum(a==ip for a,m in entries)>1 else ''
        expiry=item['expires']
        if expiry.isdigit() and 1600000000<int(expiry)<4102444800:
            expiry=dt.datetime.fromtimestamp(int(expiry)).strftime('%Y-%m-%d %H:%M')
        elif expiry:expiry='长期或未标时' if expiry=='0' else ''
        rows.append([ip,mac,name,' / '.join(sorted(sources)),expiry,note])
    if not rows:raise ValueError('Empty inventory')
    return dev,parts['__FEATURES__'],rows
def export(user):
    rc,txt=ssh((BASE/'inventory.sh').read_text('utf8'),user)
    if rc:raise RuntimeError('SSH failed: '+str(rc))
    dev,features,rows=convert(txt)
    when=dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    path=PRIVATE/'设备清单.csv'
    with path.with_suffix('.tmp').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f);w.writerow(['内网 IP','MAC 地址','设备名称','记录来源','租约到期（本机时间）','核对提示']);w.writerows(rows)
    path.with_suffix('.tmp').replace(path)
    (PRIVATE/'inventory.json').write_text(json.dumps(dict(time=when,device=dev,features=features,rows=rows),ensure_ascii=False,indent=2),encoding='utf8')
    log('Read only. Rows:',len(rows),'File:',path)
if __name__=='__main__':
    log('ASUS TX-AX6000 | Read-only DHCP + ARP inventory | Check the host key if prompted.')
    try:export(input('Router SSH username: ').strip())
    except Exception as exc:log('Failed:',str(exc));sys.exit(1)
