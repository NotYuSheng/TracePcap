#!/bin/sh
# Regenerates mixed-link-types.pcapng (#1273): ftp.pcap as Ethernet beside the same packets with
# their Ethernet headers cut off (raw IP), merged into one pcapng with two interfaces of different
# link types. libpcap, and so Suricata, reads such a file as 0 packets.
# Run where Wireshark's tools are installed (the backend image has them):
#   docker run --rm --entrypoint sh -v "$PWD":/f -w /f tracepcap-dev-backend ./mixed-link-types.gen.sh
set -eu
editcap -C 14 -T rawip ftp.pcap /tmp/ftp-rawip.pcap
mergecap -F pcapng -w mixed-link-types.pcapng ftp.pcap /tmp/ftp-rawip.pcap
capinfos -I mixed-link-types.pcapng | grep -E 'Encapsulation =|Number of packets ='
