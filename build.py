"""Generate a private runner from a local inventory. Never embeds a password."""
import json,sys,re,subprocess,shutil,zipfile,os
from pathlib import Path
from ipaddress import IPv4Address
root=Path(__file__).resolve().parent
local=root/'local'
def make(ips):
    data=json.loads((local/'inventory.json').read_text(encoding='utf8'))
    wanted=[]
    for n in ips:
        ip='192.168.50.'+n if n.isdecimal() else n
        if not ip.startswith('192.168.50.') or not 1 < int(ip.rsplit('.',1)[1]) < 255 or str(IPv4Address(ip))!=ip:raise ValueError('Bad LAN IP')
        matches=[r for r in data['rows'] if r[0]==ip]
        if len(matches)!=1:raise ValueError('Check assignment: '+ip)
        mac=matches[0][1]
        if not re.fullmatch(r'(?:[A-F0-9]{2}:){5}[A-F0-9]{2}',mac):raise ValueError('Invalid MAC')
        if any(m==mac for m,_ in wanted):raise ValueError('Duplicate MAC')
        wanted.append((mac,ip))
    if not wanted:raise ValueError('Specify at least one IP')
    params='\n'.join(m+'  # '+ip for m,ip in wanted)
    policy=(root/'policy.template.sh').read_text(encoding='ascii').replace('@DEVICES@',params)
    target=local/'policy.sh'
    if target.exists() and target.read_text(encoding='ascii')!=policy:
        shutil.copyfile(target,local/'policy.previous')
    target.write_bytes(policy.encode('ascii'))
    print('Generated',len(wanted),'devices:',', '.join(ip for m,ip in wanted))
def bundle():
    files=['FullCone.bat','Refresh.bat','local/known_hosts','local/ssh_config','local/policy.sh','使用说明.md']
    if not re.fullmatch(r'Host 192\.168\.50\.1\s+User [A-Za-z0-9_.-]+\s*',(local/'ssh_config').read_text('ascii')):
        raise ValueError('Review SSH config before packaging')
    dest=local/'FullCone-Windows.zip'
    with zipfile.ZipFile(dest,'w',zipfile.ZIP_DEFLATED) as z:
        for f in files:z.write(root/f,'FullCone/'+f)
    with zipfile.ZipFile(dest) as z:
        assert z.testzip() is None and all(z.read('FullCone/'+f)==(root/f).read_bytes() for f in files)
    print('Verified',dest)
def start():
    name=input('Router SSH username (saved locally for the runner, NO password): ').strip()
    if not re.fullmatch(r'[A-Za-z0-9_.][A-Za-z0-9_.-]{0,62}',name):raise ValueError('Check username')
    cfg=local/'ssh_config'
    cfg.write_bytes(('Host 192.168.50.1\n    User '+name+'\n').encode('ascii'))
    print('OpenSSH will ask for the router password. Check addresses below.',flush=True)
    r=subprocess.Popen([str(Path(os.environ['SystemRoot'])/'System32/cmd.exe'),'/d','/c','FullCone.bat verify'],cwd=root,stdout=subprocess.PIPE)
    with (local/'last-verify.log').open('w',encoding='utf8') as f:
        for b in r.stdout:
            line=b.decode('utf8','replace').strip()
            print(line,flush=True)
            print(line,file=f,flush=True)
    sys.exit(r.wait())
if __name__=='__main__':
    if sys.argv[1:]==['--start']:start()
    elif sys.argv[1:]==['--zip']:bundle()
    else:make(sys.argv[1:])
