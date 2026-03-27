import logging
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from scapy.all import sniff
print("Scapy is working!")
from scapy.layers.inet import IP, TCP, UDP, ICMP
from datetime import datetime

# Common services
services = {
    80: "HTTP",
    443: "HTTPS",
    53: "DNS",
    21: "FTP",
    22: "SSH",
    25: "SMTP"
}

def get_service(port):
    return services.get(port, "Unknown")

def process_packet(packet):
    print("\n" + "="*50)
    print("📦 Packet Captured")
    print("⏰ Time:", datetime.now().strftime("%H:%M:%S"))

    if packet.haslayer(IP):
        ip = packet[IP]
        print(f"\n🌐 Source IP      : {ip.src}")
        print(f"🌐 Destination IP : {ip.dst}")

        # Protocol detection
        if ip.proto == 6:
            protocol = "TCP"
        elif ip.proto == 17:
            protocol = "UDP"
        elif ip.proto == 1:
            protocol = "ICMP"
        else:
            protocol = f"Other ({ip.proto})"

        print(f"📡 Protocol       : {protocol}")

    # TCP
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        print(f"\n🔌 Source Port     : {tcp.sport}")
        print(f"🔌 Destination Port: {tcp.dport}")

        service = get_service(tcp.dport) if tcp.dport in services else get_service(tcp.sport)
        print(f"🌍 Service         : {service}")

    # UDP
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        print(f"\n🔌 Source Port     : {udp.sport}")
        print(f"🔌 Destination Port: {udp.dport}")

        service = get_service(udp.dport) if udp.dport in services else get_service(udp.sport)
        print(f"🌍 Service         : {service}")

    # ICMP
    elif packet.haslayer(ICMP):
        print("\n📶 ICMP Packet (Ping)")

    # Save to file
    with open("log.txt", "a") as f:
        f.write(f"{datetime.now()} - {packet.summary()}\n")

print("🚀 Advanced Sniffer Started... Press CTRL+C to stop\n")

sniff(filter="ip", prn=process_packet, store=False)