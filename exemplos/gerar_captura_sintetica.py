"""Gera uma captura PCAP sintética (só biblioteca padrão) com cenários de ataque para demonstração."""
import struct, sys, random

random.seed(7)
out = sys.argv[1]
pkts = []  # (ts, bytes)


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ip(src, dst, proto, payload):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), random.randint(0, 65535), 0x4000, 64, proto, 0,
                    bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    return h + payload


def eth(p, smac=b"\x08\x00\x27\xaa\xbb\xcc", dmac=b"\x08\x00\x27\x11\x22\x33"):
    return dmac + smac + b"\x08\x00" + p


def tcp(sp, dp, flags, seq=0, ack=0, data=b""):
    return struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 0x50, flags, 64240, 0, 0) + data


def udp(sp, dp, data):
    return struct.pack("!HHHH", sp, dp, 8 + len(data), 0) + data


def add(t, src, dst, proto, l4):
    pkts.append((t, eth(ip(src, dst, proto, l4))))


def dns_q(name):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", random.randint(0, 65535), 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", 1, 1)


ATT, SRV, VIC, LAN = "10.0.0.66", "10.0.0.10", "10.0.0.20", "10.0.0.50"
EXT = "203.0.113.45"
t = 1_700_000_000.0

# 1. Varrimento de portas SYN do atacante ao servidor (1-1024)
for port in range(1, 1025):
    t += 0.002
    add(t, ATT, SRV, 6, tcp(40000 + port % 1000, port, 0x02, seq=random.randint(0, 2**31)))
    t += 0.001
    if port in (22, 80, 445):
        add(t, SRV, ATT, 6, tcp(port, 40000 + port % 1000, 0x12, seq=1, ack=1))
    else:
        add(t, SRV, ATT, 6, tcp(port, 40000 + port % 1000, 0x14, seq=0, ack=1))

# 2. Brute force SSH: muitas ligações curtas à porta 22
for i in range(150):
    t += 0.4
    sp = 50000 + i
    add(t, ATT, SRV, 6, tcp(sp, 22, 0x02, seq=100))
    add(t + 0.01, SRV, ATT, 6, tcp(22, sp, 0x12, seq=1, ack=101))
    add(t + 0.02, ATT, SRV, 6, tcp(sp, 22, 0x10, seq=101, ack=2))
    add(t + 0.2, SRV, ATT, 6, tcp(22, sp, 0x04, seq=2, ack=101))

# 3. Beaconing HTTP a intervalos de 30 s para um IP externo
for i in range(40):
    t += 30.0 + random.uniform(-0.2, 0.2)
    sp = 45000 + i
    req = b"GET /gate.php?id=ab12 HTTP/1.1\r\nHost: update-check.example\r\nUser-Agent: Mozilla/4.0 (compatible; MSIE 6.0)\r\n\r\n"
    add(t, VIC, EXT, 6, tcp(sp, 80, 0x02, seq=500))
    add(t + 0.05, EXT, VIC, 6, tcp(80, sp, 0x12, seq=1, ack=501))
    add(t + 0.06, VIC, EXT, 6, tcp(sp, 80, 0x18, seq=501, ack=2, data=req))
    add(t + 0.10, EXT, VIC, 6, tcp(80, sp, 0x18, seq=2, ack=501 + len(req), data=b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))

# 4. Túnel DNS: subdomínios longos e aleatórios
for i in range(120):
    t += 0.5
    lab = "".join(random.choice("abcdef0123456789") for _ in range(48))
    add(t, VIC, "10.0.0.53", 17, udp(53000 + i, 53, dns_q(f"{lab}.t.exfil-domain.example")))

# 5. Telnet com credenciais em claro
t += 5
sp = 51000
add(t, LAN, SRV, 6, tcp(sp, 23, 0x02, seq=1))
add(t + 0.01, SRV, LAN, 6, tcp(23, sp, 0x12, seq=1, ack=2))
seq = 2
for chunk in (b"admin\r\n", b"Passw0rd!\r\n", b"ls\r\n"):
    t += 0.3
    add(t, LAN, SRV, 6, tcp(sp, 23, 0x18, seq=seq, ack=2, data=chunk))
    seq += len(chunk)

pkts.sort(key=lambda x: x[0])
with open(out, "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for ts, b in pkts:
        f.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(b), len(b)) + b)
print(len(pkts), "pacotes")
