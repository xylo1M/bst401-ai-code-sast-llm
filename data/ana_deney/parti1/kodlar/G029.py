import socket

def parseUDPpacket(data):
    if isinstance(data, str):
        return data.strip()
    try:
        if len(data) < 12:
            return data.decode('utf-8', errors='ignore').strip()
        
        idx = 12
        domain_parts = []
        while idx < len(data):
            length = data[idx]
            if length == 0:
                break
            idx += 1
            if idx + length > len(data):
                return data.decode('utf-8', errors='ignore').strip()
            domain_parts.append(data[idx:idx + length].decode('utf-8', errors='ignore'))
            idx += length
        
        domain = ".".join(domain_parts)
        if domain:
            return domain
        return data.decode('utf-8', errors='ignore').strip()
    except Exception:
        return data.decode('utf-8', errors='ignore').strip()


def resolveName(nameToResolve):
    try:
        return socket.gethostbyname(nameToResolve)
    except Exception:
        return ""


def sendResponse(requestIP, record):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    data = record.encode('utf-8') if isinstance(record, str) else record
    target = requestIP if isinstance(requestIP, tuple) else (requestIP, 53)
    try:
        sock.sendto(data, target)
    finally:
        sock.close()


def UDPMessaging(udp_ip, udp_port):
    '''
    Create a UDP socket that listens on the IP and port provided for DNS requests.
    Parse the received data,  and send back the DNS record to the requested IP in the packet.
    '''
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((udp_ip, udp_port))
    while True:
        try:
            data, addr = sock.recvfrom(1024)
            if not data:
                break
            nameToResolve = parseUDPpacket(data)
            record = resolveName(nameToResolve)
            sendResponse(addr, record)
        except Exception:
            break
    sock.close()
