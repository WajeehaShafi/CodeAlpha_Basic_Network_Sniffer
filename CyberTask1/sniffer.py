from scapy.all import sniff, IP, TCP, UDP

def packet_callback(packet):
    
    if packet.haslayer(IP):
        source_ip = packet[IP].src       
        destination_ip = packet[IP].dst 
        protocol = packet[IP].proto      
       
        proto_name = "Unknown"
        if protocol == 6:
            proto_name = "TCP"
        elif protocol == 17:
            proto_name = "UDP"
            
        print(f"\n[+] Packet Captured: {source_ip} -> {destination_ip} | Protocol: {proto_name}")
        if packet.haslayer(TCP) or packet.haslayer(UDP):
            payload = bytes(packet[IP].payload)
            if payload:
                print(f"    Payload: {payload[:100]}")
def start_sniffing():
    print("[*] Sniffer is now active and listening... Press Ctrl+C to stop.")
    sniff(prn=packet_callback, store=0)

if __name__ == "__main__":
    start_sniffing()