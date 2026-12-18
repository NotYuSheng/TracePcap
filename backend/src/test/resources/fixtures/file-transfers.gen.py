# Generates file-transfers.pcap (#1483): an SMTP email with an attachment and a TFTP download, so
# file extraction's email and TFTP paths have a capture to run on. Run: python3 file-transfers.gen.py file-transfers.pcap
import base64, sys
from scapy.all import IP, TCP, UDP, Ether, Raw, wrpcap

T0 = 1730000000.0
pkts = []
t = [T0]

def tick():
    t[0] += 0.01
    return t[0]

def tcp_session(client, cport, server, sport, lines_c2s, lines_s2c):
    """A TCP session: handshake, then the server's and client's lines in turn, then FIN."""
    seq_c, seq_s = 1000, 5000
    def pkt(src, dst, sp, dp, flags, seq, ack, data=b''):
        p = Ether() / IP(src=src, dst=dst) / TCP(sport=sp, dport=dp, flags=flags, seq=seq, ack=ack) / (Raw(data) if data else b'')
        p.time = tick()
        pkts.append(p)
    pkt(client, server, cport, sport, 'S', seq_c, 0); seq_c += 1
    pkt(server, client, sport, cport, 'SA', seq_s, seq_c); seq_s += 1
    pkt(client, server, cport, sport, 'A', seq_c, seq_s)
    for s2c, c2s in zip(lines_s2c, lines_c2s + [b''] * len(lines_s2c)):
        if s2c:
            pkt(server, client, sport, cport, 'PA', seq_s, seq_c, s2c); seq_s += len(s2c)
        if c2s:
            for i in range(0, len(c2s), 1200):
                chunk = c2s[i:i + 1200]
                pkt(client, server, cport, sport, 'PA', seq_c, seq_s, chunk); seq_c += len(chunk)
    pkt(client, server, cport, sport, 'FA', seq_c, seq_s); seq_c += 1
    pkt(server, client, sport, cport, 'FA', seq_s, seq_c); seq_s += 1
    pkt(client, server, cport, sport, 'A', seq_c, seq_s)

# --- SMTP: an email with a ZIP attachment ---
attachment = b'PK\x03\x04' + b'invoice payload ' * 64
body = (
    b'From: Alice Sender <alice@sender.example>\r\n'
    b'To: Bob Victim <bob@victim.example>\r\n'
    b'Subject: Invoice 4521\r\n'
    b'MIME-Version: 1.0\r\n'
    b'Content-Type: multipart/mixed; boundary="BOUNDARY"\r\n\r\n'
    b'--BOUNDARY\r\nContent-Type: text/plain\r\n\r\nPlease see the attached invoice.\r\n'
    b'--BOUNDARY\r\nContent-Type: application/zip; name="invoice_4521.zip"\r\n'
    b'Content-Disposition: attachment; filename="invoice_4521.zip"\r\n'
    b'Content-Transfer-Encoding: base64\r\n\r\n'
    + base64.encodebytes(attachment).replace(b'\n', b'\r\n') +
    b'--BOUNDARY--\r\n.\r\n'
)
client_lines = [b'EHLO client.example\r\n', b'MAIL FROM:<alice@sender.example>\r\n', b'RCPT TO:<bob@victim.example>\r\n',
                b'DATA\r\n', body, b'QUIT\r\n']
server_lines = [b'220 mail.victim.example ESMTP\r\n', b'250 mail.victim.example\r\n', b'250 OK\r\n', b'250 OK\r\n',
                b'354 End data with <CR><LF>.<CR><LF>\r\n', b'250 OK queued\r\n', b'221 Bye\r\n']
tcp_session('10.0.0.20', 51000, '203.0.113.25', 25, client_lines, server_lines)

# --- TFTP: a client reads payload.bin ---
CL, SV = '10.0.0.30', '10.0.0.2'
def udp(src, dst, sp, dp, data):
    p = Ether() / IP(src=src, dst=dst) / UDP(sport=sp, dport=dp) / Raw(data)
    p.time = tick()
    pkts.append(p)
udp(CL, SV, 52000, 69, b'\x00\x01payload.bin\x00octet\x00')
content = b'MZ' + b'\x90' * 700  # two blocks: 512 then 190
for i, off in enumerate(range(0, len(content), 512), start=1):
    block = content[off:off + 512]
    udp(SV, CL, 53000, 52000, b'\x00\x03' + i.to_bytes(2, 'big') + block)
    udp(CL, SV, 52000, 53000, b'\x00\x04' + i.to_bytes(2, 'big'))

wrpcap(sys.argv[1], pkts)
