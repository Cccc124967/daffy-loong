#!/usr/bin/python3
"""Install an already verified Darwin amd64 core for this user's loopback tests."""
import hashlib, os, pathlib, plistlib, secrets, shutil, sys

os.umask(0o077)
root = pathlib.Path.home()/".local/share/daffy-loong/wsm-mihomo"
run = root/"run"
tools = pathlib.Path(__file__).resolve().parent
dest = pathlib.Path.home()/".local/bin"
if len(sys.argv) != 2:
    sys.exit("usage: prepare_lab.py /path/to/decompressed/mihomo-darwin-amd64-v1-v1.19.36")
binary = pathlib.Path(sys.argv[1])
if hashlib.sha256(binary.read_bytes()).hexdigest() != '99e1faf1a7500a71e2dcde2c5a97877d19ec7a01d98f46528c9d8763ca73ffe2':
    sys.exit("Unexpected binary. Check the release and architecture.")
for name in ["fc-mihomo","mihomo"]:
    path = dest/name
    if os.path.lexists(path) and path.resolve() != (root/"bin"/name).resolve():
        sys.exit("Refusing to replace " + str(path))
for path in [dest, root/"bin", run]:
    path.mkdir(parents=True,exist_ok=True)
for name in ["fc-mihomo","fc-mihomo-smoke","mihomo"]:
    path = root/"bin"/name
    tmp = path.with_suffix(".tmp")
    shutil.copyfile(binary if name == "mihomo" else tools/name,tmp)
    tmp.chmod(0o700)
    tmp.replace(path)
    if name != "fc-mihomo-smoke" and not (dest/name).is_symlink():
        (dest/name).symlink_to(path)
cfg='''# WSM local test instance. Deliberately allow only the IPv4 loopback.
mixed-port: 17891
bind-address: "127.0.0.1"
allow-lan: false
external-controller: "127.0.0.1:17892"
secret: "''' + secrets.token_hex(32) + '''"
mode: rule
log-level: warning
ipv6: false
geo-auto-update: false
profile:
  store-selected: false
  store-fake-ip: false
tun:
  enable: false
dns:
  enable: false
rules:
  - IP-CIDR,127.0.0.1/32,DIRECT,no-resolve
  - MATCH,REJECT
'''
if not (run/'config.yaml').exists():
    (run/'config.yaml').write_text(cfg)
label='org.daffy-loong.mihomo-lab'
p={'Label':label,'ProgramArguments':[str(root/'bin/mihomo'),'-d',str(run),'-f',str(run/'config.yaml')],
   'WorkingDirectory':str(run),'RunAtLoad':True,'KeepAlive':False,'ProcessType':'Background',
   'Umask':0o077,'StandardOutPath':str(run/'core.log'),'StandardErrorPath':str(run/'core.log')}

(root/(label+'.plist')).write_bytes(plistlib.dumps(p))
print("Ready. Run ~/.local/bin/fc-mihomo start")
