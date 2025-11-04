import time
import threading
import logging
import string
import random
from collections import deque
from django.db import transaction
from monitor.models import NetworkTraffic


logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s -%(message)s")
logger = logging.getLogger(__name__)


try:
    import scapy.all as scapy
except ImportError:
    scapy = None

class NetworkTrafficAnalyzer:
    """
    Enhanced network traffic analyzer with thread safety and performance optimizations
    """
    def __init__(self, config=None):
        self.config = {
            "flow_timeout": 120,
            "sample_rate": 10,
            "max_flow_cache": 10000,
            "promiscuous": False,
            "buffer_size": 1024,
            **(config or {})
        }

        #Thread control
        self._shutdown_event = threading.Event()
        self._flow_cache_lock = threading.Lock() #Adding a lock for thread safety
        self._error_log = deque(maxlen=100)
        self._last_error_log = 0

        #data structures
        self.flow_cache = {}
        self.tcp_streams = {}

        #threads
        self.capture_thread = None
        self.cleanup_thread = threading.Thread(
            target=self._run_cleanup,
            daemon=True,
            name="FlowCleanupThread"
        )
        self.cleanup_thread.start()
    
    def _generate_flow_key(self, packet):
        """
        Generate a unique identifier for network flow that
        distinguishes NAT connections
        handles protocol differences
        avoids flow collisions
        """

        ip = packet[scapy.IP]

        #Base flow identification
        key_parts = [
            ip.src, #Source IP
            str(getattr(packet, "sport", "0")),
            ip.dst, #Destination IP
            str(getattr(packet, "dport", "0")), #Destination port(if exists)
            str(ip.proto) #Protocol number
        ]

        #Add IP ID for NAT distinction(critical!)
        if hasattr(ip, "id"):
            key_parts.append(str(ip.id))

        #Add TCP/UDP specific markers
        if scapy.TCP in packet:
            key_parts.append("tcp")
        elif scapy.UDP in packet:
            key_parts.append("udp")
        
        return "-".join(key_parts)
    
    def start_capture(self, interface=None, filter_str=None, max_packet=0):
        """Start packet capture on specified interface"""
        if not scapy:
            raise ImportError("Scapy library is required for network traffic analysis")
        
        if self.capture_thread and self.capture_thread.is_alive():
            logger.warning("Capture already running")
            return False
        
        self._shutdown_event.clear()
        self.capture_thread = threading.Thread(
            target=self._capture_packets,
            args=(interface, filter_str, max_packet),
            name="PacketCaptureThread"
        )
        self.capture_thread.daemon = True
        self.capture_thread.start()
        return True
    
    def stop_capture(self):
        """
        Graceful shutdown with resource cleanup
        """
        self._shutdown_event.set()

        if self.capture_thread:
            self.capture_thread.join(timeout=50)
            if self.capture_thread.is_alive():
                logger.error("Failed to stop capture thread")

        #Final cleanup
        with self._flow_cache_lock:
            self._store_flow(list(self.flow_cache.values()))
            self.flow_cache.clear()
        
        return True
    
    def _capture_packets(self, interface, filter_str, max_packets):
        """
        Optimized packet capture loop
        capture raw network traffic
        handle any error gracefully
        shutdown logic graceful
        """
        def _packet_callback(packet):
            if self._shutdown_event.is_set():
                return
            
            #Sampling for performance
            if random.randint(1, self.config["sample_rate"]) > 1:
                return
            
            try:
                self._process_packet(packet)
            except Exception as e:
                self._log_error(f"Packet processing failed: {str(e)}")

        try:
            scapy.sniff(
                iface=interface,
                filter=filter_str,
                prn=_packet_callback,
                store=False,
                count=max_packets if max_packets > 0 else None,
                promisc=self.config["promiscuous"],
                timeout=0.1
            )
        except Exception as e:
            self._log_error(f"Capture failed: {str(e)}")

    def _process_packet(self, packet):
        """Process a captured packet and extract relevant information"""
        #Check for IP Layer
        if scapy.IP not in packet:
            return
        
        #Protocol extraction
        ip_layer = packet[scapy.IP]
        proto = self._get_protocol_name(ip_layer.proto)

        #Flow key generation (NAT-aware)
        flow_key = self._generate_flow_key(packet)

        #Payload sanitization
        payload_sample = bytes(
            c for c in bytes(packet.payload) [:100]
            if c in string.printable.encode("ascii")
        ) if packet.payload else None

        with self._flow_cache_lock:
            #Flow tracking logic
            self._update_flow_cache(flow_key, packet, proto, payload_sample)

            #cache management
            if len(self.flow_cache) > self.config["max_flow_cache"]:
                self._cleanup_flows(time.time())


    def _update_flow_cache(self, flow_key, packet, protocol, payload_sample):
        """Atomic flow state update"""
        current_time = time.time()
        packet_size = len(packet)

        if flow_key in self.flow_cache:
            flow = self.flow_cache[flow_key]
            flow.update({
                "packet_count": flow["packet_count"] + 1,
                "bytes_transferred": flow["bytes_transferred"] + packet_size,
                "last_seen": current_time,
                "duration": current_time - flow["first_seen"]
            })

            #TCP stream reassembly
            if scapy.TCP in packet:
                self._reassemble_tcp_stream(packet)
        
        else:
            self.flow_cache[flow_key] = {
                "source_ip": packet[scapy.IP].src,
                "destination_ip": packet[scapy.IP.dst],
                "protocol": protocol,
                "source_port": packet.sport if hasattr(packet, "sport") else None,
                "destination_port": packet.dport if hasattr(packet, "dport") else None,
                "first_seen": current_time,
                "last_seen": current_time,
                "bytes_transferred": packet_size,
                "packet_count": 1,
                "duration": 0.0,
                "flags": self._get_tcp_flags(packet[scapy.TCP].flags) if scapy.TCP in packet else None,
                "headers": self._extract_headers(packet),
                "payload_sample": payload_sample
            }

    
    def _cleanup_flows(self, current_time):
        """Clean up expired flows from the cache"""
        with self.flow_cache_lock:
            expired = [
                k for k, v in self.flow_cache.items()
                if current_time - v["last_seen"] > self.config["flow_timeout"]
            ]
            if expired:
                self._store_flows([self.flow_cache.pop(k) for k in expired])
        
    def _run_cleanup(self):
        """Periodically clean up expired flows"""
        while self.running:
            time.sleep(60)
            with self.cache_lock:
                self._cleanup_flows(time.time())

    def _store_flow(self, flow):
        """Store a flow in the database"""
        NetworkTraffic.objects.create(
            source_ip=flow["source_ip"],
            destination_ip=flow["destination_ip"],
            protocol=flow["protocol"],
            source_port=flow["source_port"],
            destination_port=flow["destination_port"],
            bytes_transferred=flow["bytes_transferred"],
            packet_count=flow["packet_count"],
            duration=flow["duration"],
            payload_sample=flow["payload_sample"],
            headers=flow["headers"],
            flags=flow["flags"]
        )
    
    def _get_protocol_name(self, proto_num):
        """Convert protocol number to name"""
        protocol_map = {
            1: "ICMP",
            6: "TCP",
            17: "UDP"
        }
        return protocol_map.get(proto_num, str(proto_num))
    
    def _get_tcp_flags(self, flags):
        """Convert TCP flags to string representation"""
        flag_map = {
            "F": "FIN",
            "S": "SYN",
            "R": "RST",
            "P": "PSH",
            "A": "ACK",
            "U": "URG"
        }

        if isinstance(flags, int):
            #convert integer flags to binary string representations
            flags = bin(flags)[2:].zfill(8) #converting to 8-bit binary string
        return "".join(f for f in flags if f in flag_map)