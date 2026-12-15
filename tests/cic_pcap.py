"""Synthetic classic-pcap writer for the CIC extractor and G3 tests. Not a test module.

Everything is built with struct: Ethernet (optionally 802.1Q tagged), Linux cooked v1 and v2
and raw IPv4 frames, microsecond or nanosecond magic, either byte order."""
import socket
import struct

ETH, SLL, RAW, SLL2 = 1, 113, 101, 276
SECOND = 1000000000


def ip4(text):
    return struct.unpack(">I", socket.inet_aton(text))[0]


def ipv4_tcp(src, dst, sport, dport, payload=0, win=64240, flags=0x10, ihl=5, doff=5,
             tot_len=None, carry=True, proto=6):
    """An IPv4 packet with a TCP header. `payload` bytes are appended when `carry`;
    `tot_len` overrides the IP total length (as a segment-offload capture would show)."""
    ip_opts = b"\x00" * ((ihl - 5) * 4) if ihl >= 5 else b""
    tcp_hdr_len = max(doff, 5) * 4
    body = b"\x00" * payload if carry else b""
    if proto == 6:
        l4 = struct.pack(">HHIIBBHHH", sport, dport, 1, 1, doff << 4, flags, win, 0, 0)
        l4 += b"\x00" * (tcp_hdr_len - 20)
    elif proto == 17:
        l4 = struct.pack(">HHHH", sport, dport, 8 + payload, 0)
    else:
        l4 = b"\x00" * 8
    total = 20 + len(ip_opts) + len(l4) + len(body)
    if tot_len is None:
        tot_len = total if carry else total + payload
    hdr = struct.pack(">BBHHHBBHII", (4 << 4) | (ihl & 15), 0, tot_len, 0, 0, 64, proto, 0,
                      ip4(src), ip4(dst))
    return hdr + ip_opts + l4 + body


def frame(ip_packet, link=ETH, vlans=(), ethertype=0x0800):
    if link == ETH:
        out = b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02"
        tags = list(vlans)
        if tags:
            out += struct.pack(">H", 0x8100 if len(tags) == 1 else 0x88A8)
            for i, vid in enumerate(tags):
                nxt = ethertype if i == len(tags) - 1 else 0x8100
                out += struct.pack(">HH", vid, nxt)
        else:
            out += struct.pack(">H", ethertype)
        return out + ip_packet
    if link == SLL:
        return struct.pack(">HHH8sH", 0, 1, 6, b"\x02\x00\x00\x00\x00\x01", ethertype) + ip_packet
    if link == SLL2:
        return struct.pack(">HHIHBB8s", ethertype, 0, 2, 1, 0, 6,
                           b"\x02\x00\x00\x00\x00\x01") + ip_packet
    return ip_packet


def pcap_bytes(records, link=ETH, nano=False, big=False, snaplen=262144):
    """records: [(ts_ns, frame_bytes)] -> the bytes of a classic pcap file."""
    bo = ">" if big else "<"
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    parts = [struct.pack(bo + "IHHiIII", magic, 2, 4, 0, 0, snaplen, link)]
    for ts_ns, data in records:
        sec, rem = divmod(ts_ns, SECOND)
        frac = rem if nano else rem // 1000
        parts.append(struct.pack(bo + "IIII", sec, frac, len(data), len(data)))
        parts.append(data)
    return b"".join(parts)
