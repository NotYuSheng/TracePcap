# Generates ntlm-unknown-proto.pcap (#1543): NTLM carried over TCP port 9999, as an in-house protocol
# might. tshark does not dissect it as NTLM, so only the raw sweep finds it. All values made up.
# NTLMSSP carried over a non-standard TCP port (9999), as an in-house protocol might. tshark won't
# dissect it as NTLM, so the ntlmssp pass misses it; the raw sweep must still find it.
from scapy.layers.ntlm import NTLM_CHALLENGE, NTLM_AUTHENTICATE
from scapy.all import Ether, IP, TCP, wrpcap, raw
U = 0xE2898215
chal = NTLM_CHALLENGE(ServerChallenge=bytes.fromhex("1122334455667788"), TargetName="CORP", NegotiateFlags=U)
v2 = bytes.fromhex("aabbccddeeff00112233445566778899") + bytes.fromhex("0101000000000000" + "0011223344556677" + "00000000" + "02000c0043004f00520050000000" + "00000000")
auth = NTLM_AUTHENTICATE(NtChallengeResponse=v2, UserName="carol", DomainName="CORP", Workstation="PC", NegotiateFlags=U)
c, s, sp = "10.0.0.5", "10.0.0.99", 41000
pk=[]
cs,ss=1,1
def seg(c2s, payload):
    global cs,ss
    if c2s:
        p=Ether()/IP(src=c,dst=s)/TCP(sport=sp,dport=9999,flags="PA",seq=cs,ack=ss)/payload; cs+=len(payload)
    else:
        p=Ether()/IP(src=s,dst=c)/TCP(sport=9999,dport=sp,flags="PA",seq=ss,ack=cs)/payload; ss+=len(payload)
    pk.append(p)
# A made-up framing around the raw NTLMSSP tokens.
seg(True, b"HELLO v1\n")
seg(False, b"CHALLENGE " + raw(chal))
seg(True, b"AUTH " + raw(auth))
seg(False, b"OK\n")
for i,p in enumerate(pk): p.time=1700000000+i*0.01
wrpcap(__import__("sys").argv[1] if len(__import__("sys").argv) > 1 else "ntlm-unknown-proto.pcap", pk)
print("v2 bytes", len(v2))
