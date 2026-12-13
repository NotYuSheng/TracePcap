# Generates ntlm-hashes.pcap (#1528): NTLM authentication over HTTP, as a server would challenge and
# a client answer. Two exchanges: a NetNTLMv2 response (alice) and a NetNTLMv1 one (bob). Every name,
# challenge and response is made up. Run: python3 ntlm-hashes.gen.py ntlm-hashes.pcap
import base64
import sys

from scapy.all import Ether, IP, TCP, wrpcap, raw
from scapy.layers.ntlm import NTLM_CHALLENGE, NTLM_AUTHENTICATE

T0 = 1730000000.0
pkts = []
clock = [0.0]
UNICODE = 0xE2898215  # NegotiateFlags with NEGOTIATE_UNICODE set, so names are UTF-16LE


def at():
    clock[0] += 0.01
    return T0 + clock[0]


def http_ntlm(client, cport, server, challenge_b64, auth_b64):
    """An HTTP NTLM handshake on one TCP stream: negotiate, the server's 401 challenge, the auth."""
    c_seq, s_seq = 1, 1

    def seg(c2s, text):
        nonlocal c_seq, s_seq
        data = text.encode("latin-1")
        if c2s:
            p = Ether() / IP(src=client, dst=server) / TCP(sport=cport, dport=80, flags="PA", seq=c_seq, ack=s_seq) / data
            c_seq += len(data)
        else:
            p = Ether() / IP(src=server, dst=client) / TCP(sport=80, dport=cport, flags="PA", seq=s_seq, ack=c_seq) / data
            s_seq += len(data)
        p.time = at()
        pkts.append(p)

    seg(True, "GET /secure/ HTTP/1.1\r\nHost: intranet\r\nAuthorization: NTLM TlRMTVNTUAABAAAA\r\n\r\n")
    seg(False, f"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM {challenge_b64}\r\nContent-Length: 0\r\n\r\n")
    seg(True, f"GET /secure/ HTTP/1.1\r\nHost: intranet\r\nAuthorization: NTLM {auth_b64}\r\n\r\n")
    seg(False, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")


def b64(pkt):
    return base64.b64encode(raw(pkt)).decode()


# alice: NetNTLMv2. The NT response is NTProofStr (16 bytes) then the client-challenge blob.
chal_a = NTLM_CHALLENGE(ServerChallenge=bytes.fromhex("1122334455667788"), TargetName="CORP", NegotiateFlags=UNICODE)
v2_resp = bytes.fromhex("aabbccddeeff00112233445566778899") + bytes.fromhex(
    "0101000000000000" + "00112233aabbccdd" + "0000000002000c00" + "43004f0052005000" + "00000000")
auth_a = NTLM_AUTHENTICATE(NtChallengeResponse=v2_resp, UserName="alice", DomainName="CORP",
                          Workstation="PC-ALICE", NegotiateFlags=UNICODE)
http_ntlm("10.0.0.5", 40001, "10.0.0.80", b64(chal_a), b64(auth_a))

# bob: NetNTLMv1. The NT response is a flat 24 bytes (no blob).
chal_b = NTLM_CHALLENGE(ServerChallenge=bytes.fromhex("8877665544332211"), TargetName="CORP", NegotiateFlags=UNICODE)
v1_resp = bytes.fromhex("1122334455667788990011223344556677889900aabbccdd")  # 24 bytes
auth_b = NTLM_AUTHENTICATE(NtChallengeResponse=v1_resp, UserName="bob", DomainName="CORP",
                          Workstation="PC-BOB", NegotiateFlags=UNICODE)
http_ntlm("10.0.0.6", 40002, "10.0.0.80", b64(chal_b), b64(auth_b))

wrpcap(sys.argv[1] if len(sys.argv) > 1 else "ntlm-hashes.pcap", pkts)
print("wrote", len(pkts), "packets; v1 len", len(v1_resp), "v2 len", len(v2_resp))
