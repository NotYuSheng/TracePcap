# Generates credentials.pcap (#1528): cleartext logins over HTTP Basic, FTP, POP3, IMAP and SMTP
# (AUTH LOGIN and AUTH PLAIN), with the server's answer to each, some accepted and some refused.
# Every address and credential is made up.
# Run: python3 credentials.gen.py credentials.pcap
import base64
import sys
from scapy.all import IP, TCP, Ether, wrpcap

T0 = 1730000000.0
pkts = []
clock = [0.0]


def at():
    clock[0] += 0.01
    return T0 + clock[0]


def session(client, cport, server, sport, lines):
    """A TCP session: the handshake, then each (from_client, text) as one segment, acked."""
    c_seq, s_seq = 1000, 5000
    def put(p):
        p.time = at()
        pkts.append(p)
    put(Ether() / IP(src=client, dst=server) / TCP(sport=cport, dport=sport, flags='S', seq=c_seq))
    put(Ether() / IP(src=server, dst=client) / TCP(sport=sport, dport=cport, flags='SA', seq=s_seq, ack=c_seq + 1))
    c_seq += 1
    s_seq += 1
    put(Ether() / IP(src=client, dst=server) / TCP(sport=cport, dport=sport, flags='A', seq=c_seq, ack=s_seq))
    for from_client, text in lines:
        data = text.encode('latin-1')
        if from_client:
            put(Ether() / IP(src=client, dst=server) / TCP(sport=cport, dport=sport, flags='PA', seq=c_seq, ack=s_seq) / data)
            c_seq += len(data)
            put(Ether() / IP(src=server, dst=client) / TCP(sport=sport, dport=cport, flags='A', seq=s_seq, ack=c_seq))
        else:
            put(Ether() / IP(src=server, dst=client) / TCP(sport=sport, dport=cport, flags='PA', seq=s_seq, ack=c_seq) / data)
            s_seq += len(data)
            put(Ether() / IP(src=client, dst=server) / TCP(sport=cport, dport=sport, flags='A', seq=c_seq, ack=s_seq))


def b64(s):
    return base64.b64encode(s.encode()).decode()


C, S = True, False

# HTTP Basic: accepted, then refused.
session('10.1.0.10', 40001, '10.1.0.80', 80, [
    (C, 'GET /admin/ HTTP/1.1\r\nHost: intranet.example\r\nAuthorization: Basic ' + b64('alice:Wonderland1') + '\r\n\r\n'),
    (S, 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok'),
])
session('10.1.0.10', 40002, '10.1.0.80', 80, [
    (C, 'GET /admin/ HTTP/1.1\r\nHost: intranet.example\r\nAuthorization: Basic ' + b64('bob:wrongpass') + '\r\n\r\n'),
    (S, 'HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n'),
])

# FTP: a login, a refused one, and an anonymous one.
session('10.1.0.11', 40010, '10.1.0.21', 21, [
    (S, '220 FTP ready\r\n'), (C, 'USER ftpuser\r\n'), (S, '331 Password required\r\n'),
    (C, 'PASS s3cret!\r\n'), (S, '230 Login successful\r\n'), (C, 'QUIT\r\n'), (S, '221 Bye\r\n'),
])
session('10.1.0.11', 40011, '10.1.0.21', 21, [
    (S, '220 FTP ready\r\n'), (C, 'USER admin\r\n'), (S, '331 Password required\r\n'),
    (C, 'PASS admin\r\n'), (S, '530 Login incorrect\r\n'),
])
session('10.1.0.16', 40012, '10.1.0.21', 21, [
    (S, '220 FTP ready\r\n'), (C, 'USER anonymous\r\n'), (S, '331 Guest login ok\r\n'),
    (C, 'PASS guest@example.org\r\n'), (S, '230 Guest login ok\r\n'),
])

# POP3 USER / PASS.
session('10.1.0.12', 40020, '10.1.0.110', 110, [
    (S, '+OK POP3 ready\r\n'), (C, 'USER carol\r\n'), (S, '+OK\r\n'),
    (C, 'PASS popPass9\r\n'), (S, '+OK Logged in\r\n'),
])

# IMAP LOGIN.
session('10.1.0.13', 40030, '10.1.0.143', 143, [
    (S, '* OK IMAP4rev1 ready\r\n'), (C, 'a1 LOGIN dave imapPass7\r\n'), (S, 'a1 OK LOGIN completed\r\n'),
])

# SMTP AUTH LOGIN (user and password each in base64 on their own line).
session('10.1.0.14', 40040, '10.1.0.25', 25, [
    (S, '220 mail.example ESMTP\r\n'), (C, 'EHLO client\r\n'), (S, '250-mail.example\r\n250 AUTH LOGIN PLAIN\r\n'),
    (C, 'AUTH LOGIN\r\n'), (S, '334 VXNlcm5hbWU6\r\n'), (C, b64('erin') + '\r\n'), (S, '334 UGFzc3dvcmQ6\r\n'),
    (C, b64('smtpPass5') + '\r\n'), (S, '235 2.7.0 Authentication successful\r\n'),
])

# SMTP AUTH PLAIN (authzid \0 user \0 password, in one base64 argument), refused.
session('10.1.0.15', 40050, '10.1.0.25', 25, [
    (S, '220 mail.example ESMTP\r\n'), (C, 'EHLO client\r\n'), (S, '250 AUTH PLAIN\r\n'),
    (C, 'AUTH PLAIN ' + b64('\0frank\0plainPass3') + '\r\n'), (S, '535 5.7.8 Authentication failed\r\n'),
])

# SMTP AUTH PLAIN with the credentials on their own line, after the server's 334, accepted.
session('10.1.0.17', 40060, '10.1.0.25', 25, [
    (S, '220 mail.example ESMTP\r\n'), (C, 'EHLO client\r\n'), (S, '250 AUTH PLAIN\r\n'),
    (C, 'AUTH PLAIN\r\n'), (S, '334 \r\n'), (C, b64('\0gina\0pw9') + '\r\n'),
    (S, '235 2.7.0 Authentication successful\r\n'),
])

wrpcap(sys.argv[1] if len(sys.argv) > 1 else 'credentials.pcap', pkts)
