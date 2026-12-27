"""Optional local-only SSH.NET transport exercise. Requires paramiko, no real router."""
import logging
from pathlib import Path
import socket
import subprocess
import sys
import threading

import paramiko

logging.getLogger("paramiko").setLevel(logging.CRITICAL)
host = paramiko.RSAKey.generate(2048)
commands = []
auth = []
errors = []
report = b"""FC_CHECK
odmpid=MockRouter
productid=Mock
firmver=3.0.0.4
buildno=388
extendno=test
kernel=fixture
lan_ipaddr=10.0.0.1
lan_netmask=255.255.255.0
lan_ifname=br0
wan0_pppoe_ifname=ppp0
wan0_nat_x=1
fw_enable_x=1
dmz_ip=off
wan0_ipaddr=up
missing=
cone=yes
nat=readable
masq=yes
direct=no
END
"""

class Mock(paramiko.ServerInterface):
    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_auth_password(self, username, password):
        auth.append("password")
        return paramiko.AUTH_SUCCESSFUL if (username, password) == ("test","fixture") else paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        auth.append("publickey")
        return paramiko.AUTH_SUCCESSFUL if username == "test" else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        commands.append(command)
        return command == b"sh -s --"

def handle(sock):
    with paramiko.Transport(sock) as t:
        t.add_server_key(host)
        try:
            t.start_server(server=Mock())
            while t.is_active():
                chan = t.accept(2)
                if chan is None:
                    continue
                with chan:
                    data = chan.makefile("rb").read()
                    if b"echo FC_CHECK" not in data or b"iptables -t nat -A" in data:
                        errors.append("expected read-only compatibility check")
                    chan.sendall(report)
                    chan.send_exit_status(0)
                    chan.shutdown_write()
        except (EOFError, OSError, paramiko.SSHException):
            pass  # Handshake interrupted by client on probe and pin mismatch.

def serve(server):
    while True:
        try:
            conn, _ = server.accept()
        except OSError:
            return
        threading.Thread(target=handle, args=(conn,), daemon=True).start()

if __name__ == "__main__":
    runner = Path(sys.argv[1]).resolve()
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(4)
        threading.Thread(target=serve, args=(server,), daemon=True).start()
        subprocess.run([str(runner), "--loopback", str(server.getsockname()[1])], check=True, timeout=80)
        assert not errors and auth.count("password") == 2 and "publickey" in auth
        assert commands == [b"sh -s --"] * 3
        print("Only the three expected read-only commands were received.")
