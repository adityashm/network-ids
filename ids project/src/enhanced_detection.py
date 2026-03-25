import time
import threading
from collections import defaultdict, deque
from datetime import datetime, timedelta
import logging
from typing import Dict, List, Tuple, Optional
import ipaddress
import statistics
import pyshark

logger = logging.getLogger(__name__)

class AdvancedThreatDetector:
    """Enhanced threat detection with multiple detection methods"""
    
    def __init__(self, config):
        self.config = config
        
        # Lock for thread-safe access to shared state
        self._lock = threading.Lock()
        
        # Detection state tracking
        self.port_scan_tracker = defaultdict(lambda: defaultdict(deque))
        self.connection_tracker = defaultdict(list)
        self.dns_requests = defaultdict(deque)
        self.http_requests = defaultdict(deque)
        self.failed_logins = defaultdict(deque)
        self.data_transfer_tracker = defaultdict(int)
        self.connection_states = defaultdict(dict)
        
        # Alert cooldown: maps alert_key -> expiry timestamp
        self._alert_cooldowns = {}
        self._alert_cooldown_seconds = 300  # 5-minute cooldown per alert key
        
        # Thresholds (configurable)
        self.thresholds = {
            'port_scan_ports': int(self.config.SYN_SCAN_THRESHOLD),  # Unique ports to trigger scan alert
            'port_scan_time': 60,       # Time window (seconds)
            'dns_requests': 50,         # DNS requests per minute
            'failed_logins': 5,         # Failed login attempts
            'data_exfil_mb': 100,       # Suspicious data transfer (MB)
            'connection_rate': 100,      # Connections per minute
            'syn_flood_rate': int(self.config.SYN_SCAN_THRESHOLD),      # SYN packets per minute
            'udp_flood_rate': 300,      # UDP packets per minute
        }
        
        # Attack patterns - FIXED: Properly closed string literals
        self.attack_signatures = {
            'sql_injection': [
                "' OR 1=1", "UNION SELECT", "DROP TABLE",
                "' AND 1=1", "/**/", "xp_cmdshell"
            ],
            'xss': [
                "<script>", "javascript:", "onerror=",
                "onload=", "<iframe", "document.cookie"
            ],
            'directory_traversal': [
                "../", "..\\", "%2e%2e%2f", "%2e%2e\\",
                "/etc/passwd", "\\windows\\system32"
            ]
        }
        self.cleanup_thread = threading.Thread(target=self._cleanup_old_data, daemon=True)
        self.cleanup_thread.start()

    def _check_cooldown(self, alert_key: str, current_time: float) -> bool:
        """Return True if this alert key is still in cooldown (should be suppressed)."""
        expiry = self._alert_cooldowns.get(alert_key)
        if expiry and current_time < expiry:
            return True
        return False

    def _set_cooldown(self, alert_key: str, current_time: float):
        """Set cooldown for an alert key."""
        self._alert_cooldowns[alert_key] = current_time + self._alert_cooldown_seconds

    def analyze_packet(self, packet) -> List[Dict]:
        """Comprehensive packet analysis returning list of alerts"""
        alerts = []
        current_time = time.time()
        
        try:
            if 'IP' not in packet:
                return alerts
            
            # Ensure IP layer and its attributes are accessible
            if not hasattr(packet, 'ip') or not hasattr(packet.ip, 'src') or not hasattr(packet.ip, 'dst'):
                logger.warning(f"Packet missing IP layer or source/destination IP: {packet}")
                return alerts

            src_ip = packet.ip.src
            dst_ip = packet.ip.dst
            
            # Skip internal monitoring traffic
            if self._is_monitoring_traffic(src_ip, dst_ip):
                return alerts
            
            with self._lock:
                # 1. Port Scan Detection (Enhanced)
                port_scan_alert = self._detect_port_scan(packet, current_time)
                if port_scan_alert:
                    alerts.append(port_scan_alert)
                
                # 2. DDoS Detection
                ddos_alert = self._detect_ddos(packet, current_time)
                if ddos_alert:
                    alerts.append(ddos_alert)
                
                # 3. Brute Force Detection
                if 'TCP' in packet:
                    brute_force_alert = self._detect_brute_force(packet, current_time)
                    if brute_force_alert:
                        alerts.append(brute_force_alert)
                
                # 4. Data Exfiltration Detection
                data_exfil_alert = self._detect_data_exfiltration(packet, current_time)
                if data_exfil_alert:
                    alerts.append(data_exfil_alert)
                
                # 5. DNS Tunneling Detection
                if self._is_dns_packet(packet):
                    dns_alert = self._detect_dns_tunneling(packet, current_time)
                    if dns_alert:
                        alerts.append(dns_alert)
                
                # 6. HTTP Attack Detection
                if self._is_http_packet(packet):
                    http_alert = self._detect_http_attacks(packet, current_time)
                    if http_alert:
                        alerts.append(http_alert)
                
                # 7. Anomalous Connection Patterns
                connection_alert = self._detect_anomalous_connections(packet, current_time)
                if connection_alert:
                    alerts.append(connection_alert)
                
                # 8. Protocol Anomalies
                protocol_alert = self._detect_protocol_anomalies(packet, current_time)
                if protocol_alert:
                    alerts.append(protocol_alert)
                
        except AttributeError as e:
            logger.error(f"AttributeError in packet analysis (likely missing packet field): {e}. Packet: {packet}")
        except Exception as e:
            logger.error(f"Unexpected error in packet analysis: {e}. Packet: {packet}")
        
        return alerts

    def _detect_port_scan(self, packet, current_time) -> Optional[Dict]:
        """Enhanced port scan detection with multiple techniques"""
        if 'TCP' not in packet or not hasattr(packet, 'ip') or \
           not hasattr(packet.ip, 'src') or not hasattr(packet.ip, 'dst') or \
           not hasattr(packet.tcp, 'dstport'):
            return None
        
        src_ip = packet.ip.src
        dst_ip = packet.ip.dst
        dst_port = int(packet.tcp.dstport)
        tcp_flags = self._get_tcp_flags(packet.tcp)
        
        # Track different types of scans
        scan_key = f"{src_ip}->{dst_ip}"
        
        # SYN Scan Detection
        if tcp_flags.get('SYN') and not tcp_flags.get('ACK'):
            self.port_scan_tracker[scan_key]['syn_ports'].append((dst_port, current_time))
        
        # FIN Scan Detection  
        elif tcp_flags.get('FIN') and not tcp_flags.get('SYN'):
            self.port_scan_tracker[scan_key]['fin_ports'].append((dst_port, current_time))
        
        # NULL Scan Detection
        elif not any(tcp_flags.values()):
            self.port_scan_tracker[scan_key]['null_ports'].append((dst_port, current_time))
        
        # XMAS Scan Detection
        elif tcp_flags.get('FIN') and tcp_flags.get('PSH') and tcp_flags.get('URG'):
            self.port_scan_tracker[scan_key]['xmas_ports'].append((dst_port, current_time))
        
        # Clean old entries
        for scan_type in ['syn_ports', 'fin_ports', 'null_ports', 'xmas_ports']:
            ports_data = self.port_scan_tracker[scan_key][scan_type]
            while ports_data and current_time - ports_data[0][1] > self.thresholds['port_scan_time']:
                ports_data.popleft()
        
        # Check for scan threshold violation
        total_unique_ports = set()
        scan_types_detected = []
        
        for scan_type in ['syn_ports', 'fin_ports', 'null_ports', 'xmas_ports']:
            ports_data = self.port_scan_tracker[scan_key][scan_type]
            if len(ports_data) > 0:
                scan_types_detected.append(scan_type.replace('_ports', ''))
                total_unique_ports.update([port for port, _ in ports_data])
        
        if len(total_unique_ports) > self.thresholds['port_scan_ports']:
            alert_key = f"port_scan_{scan_key}"
            if self._check_cooldown(alert_key, current_time):
                return None
            self._set_cooldown(alert_key, current_time)
            # Reset tracker after alerting to prevent continuous re-firing
            del self.port_scan_tracker[scan_key]
            return {
                'type': 'port_scan',
                'severity': 'high',
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'message': f"Port scan detected: {', '.join(scan_types_detected)} scan(s) against {len(total_unique_ports)} ports",
                'details': {
                    'scan_types': scan_types_detected,
                    'unique_ports': len(total_unique_ports),
                    'time_window': self.thresholds['port_scan_time']
                }
            }
        
        return None

    def _detect_ddos(self, packet, current_time) -> Optional[Dict]:
        """Detect various types of DDoS attacks"""
        if not hasattr(packet, 'ip') or not hasattr(packet.ip, 'src') or not hasattr(packet.ip, 'dst'):
            return None

        src_ip = packet.ip.src
        dst_ip = packet.ip.dst
        
        # SYN Flood Detection
        if 'TCP' in packet:
            if not hasattr(packet, 'tcp'): # Added check for tcp layer
                return None
            tcp_flags = self._get_tcp_flags(packet.tcp)
            if tcp_flags.get('SYN') and not tcp_flags.get('ACK'):
                key = f"syn_flood_{dst_ip}"
                self.connection_tracker[key].append(current_time)
                
                # Clean old entries
                self.connection_tracker[key] = [
                    t for t in self.connection_tracker[key] 
                    if current_time - t <= 60
                ]
                
                if len(self.connection_tracker[key]) > self.thresholds['syn_flood_rate']:
                    alert_key = f"syn_flood_{dst_ip}"
                    if self._check_cooldown(alert_key, current_time):
                        return None
                    self._set_cooldown(alert_key, current_time)
                    self.connection_tracker[key].clear()
                    return {
                        'type': 'syn_flood',
                        'severity': 'critical',
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'message': f"SYN flood attack detected: {len(self.connection_tracker[key])} SYN packets in 60 seconds",
                        'details': {
                            'packet_count': len(self.connection_tracker[key]),
                            'threshold': self.thresholds['syn_flood_rate']
                        }
                    }
        
        # UDP Flood Detection
        elif 'UDP' in packet:
            if not hasattr(packet, 'udp'): # Added check for udp layer
                return None
            key = f"udp_flood_{dst_ip}"
            self.connection_tracker[key].append(current_time)
            
            # Clean old entries
            self.connection_tracker[key] = [
                t for t in self.connection_tracker[key] 
                if current_time - t <= 60
            ]
            
            if len(self.connection_tracker[key]) > self.thresholds['udp_flood_rate']:
                alert_key = f"udp_flood_{dst_ip}"
                if self._check_cooldown(alert_key, current_time):
                    return None
                self._set_cooldown(alert_key, current_time)
                self.connection_tracker[key].clear()
                return {
                    'type': 'udp_flood',
                    'severity': 'critical',
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'message': f"UDP flood attack detected: {len(self.connection_tracker[key])} UDP packets in 60 seconds",
                    'details': {
                        'packet_count': len(self.connection_tracker[key]),
                        'threshold': self.thresholds['udp_flood_rate']
                        }
                    }
        
        return None

    def _detect_brute_force(self, packet, current_time) -> Optional[Dict]:
        """Detect brute force attacks on various services"""
        if 'TCP' not in packet:
            return None
        
        src_ip = packet.ip.src
        dst_ip = packet.ip.dst
        dst_port = int(packet.tcp.dstport)
        
        # Common service ports for brute force
        brute_force_ports = {22: 'SSH', 21: 'FTP', 23: 'Telnet', 3389: 'RDP', 443: 'HTTPS', 80: 'HTTP'}
        
        if dst_port not in brute_force_ports:
            return None
        
        service = brute_force_ports[dst_port]
        tcp_flags = self._get_tcp_flags(packet.tcp)
        
        # Look for connection attempts (SYN packets)
        if tcp_flags.get('SYN') and not tcp_flags.get('ACK'):
            key = f"brute_force_{src_ip}_{dst_ip}_{dst_port}"
            self.failed_logins[key].append(current_time)
            
            # Clean old entries
            while (self.failed_logins[key] and 
                   current_time - self.failed_logins[key][0] > 300):  # 5 minutes
                self.failed_logins[key].popleft()
            
            if len(self.failed_logins[key]) > self.thresholds['failed_logins']:
                alert_key = f"brute_force_{src_ip}_{dst_ip}_{dst_port}"
                if self._check_cooldown(alert_key, current_time):
                    return None
                self._set_cooldown(alert_key, current_time)
                self.failed_logins[key].clear()
                return {
                    'type': 'brute_force',
                    'severity': 'high',
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'message': f"Brute force attack detected against {service} service",
                    'details': {
                        'service': service,
                        'port': dst_port,
                        'attempts': len(self.failed_logins[key]),
                        'threshold': self.thresholds['failed_logins']
                    }
                }
        
        return None

    def _detect_data_exfiltration(self, packet, current_time) -> Optional[Dict]:
        """Detect suspicious data transfers that might indicate exfiltration"""
        src_ip = packet.ip.src
        dst_ip = packet.ip.dst
        
        # Track data transfer volumes
        if hasattr(packet, 'length'):
            packet_size = int(packet.length)
            
            # Track outbound data (assuming internal network ranges)
            if self._is_internal_ip(src_ip) and not self._is_internal_ip(dst_ip):
                key = f"exfil_{src_ip}_{dst_ip}"
                self.data_transfer_tracker[key] += packet_size
                
                # Check if threshold exceeded (convert to MB)
                if self.data_transfer_tracker[key] > (self.thresholds['data_exfil_mb'] * 1024 * 1024):
                    alert_key = f"exfil_{src_ip}_{dst_ip}"
                    if self._check_cooldown(alert_key, current_time):
                        return None
                    self._set_cooldown(alert_key, current_time)
                    mb_transferred = self.data_transfer_tracker[key] / (1024 * 1024)
                    # Reset counter after alerting to prevent continuous re-firing
                    self.data_transfer_tracker[key] = 0
                    return {
                        'type': 'data_exfiltration',
                        'severity': 'critical',
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'message': f"Suspicious data exfiltration detected: {mb_transferred:.2f}MB transferred",
                        'details': {
                            'bytes_transferred': self.data_transfer_tracker[key],
                            'mb_transferred': mb_transferred,
                            'threshold_mb': self.thresholds['data_exfil_mb']
                        }
                    }
        
        return None

    def _detect_dns_tunneling(self, packet, current_time) -> Optional[Dict]:
        """Detect DNS tunneling attempts"""
        if not hasattr(packet, 'dns'):
            return None
        
        src_ip = packet.ip.src
        
        # Track DNS request frequency
        self.dns_requests[src_ip].append(current_time)
        
        # Clean old entries
        while (self.dns_requests[src_ip] and 
               current_time - self.dns_requests[src_ip][0] > 60):
            self.dns_requests[src_ip].popleft()
        
        # Check for excessive DNS requests
        if len(self.dns_requests[src_ip]) > self.thresholds['dns_requests']:
            alert_key = f"dns_tunnel_{src_ip}"
            if self._check_cooldown(alert_key, current_time):
                return None
            self._set_cooldown(alert_key, current_time)
            self.dns_requests[src_ip].clear()
            return {
                'type': 'dns_tunneling',
                'severity': 'medium',
                'src_ip': src_ip,
                'dst_ip': packet.ip.dst,
                'message': f"Potential DNS tunneling: {len(self.dns_requests[src_ip])} DNS requests in 60 seconds",
                'details': {
                    'dns_requests': len(self.dns_requests[src_ip]),
                    'threshold': self.thresholds['dns_requests']
                }
            }
        
        return None

    def _detect_http_attacks(self, packet, current_time) -> Optional[Dict]:
        """Detect HTTP-based attacks using payload inspection"""
        if not hasattr(packet, 'http'):
            return None
        
        src_ip = packet.ip.src
        dst_ip = packet.ip.dst
        
        try:
            # Get HTTP payload
            if hasattr(packet.http, 'request_uri'):
                uri = packet.http.request_uri
                
                # Check for attack signatures
                for attack_type, signatures in self.attack_signatures.items():
                    for signature in signatures:
                        if signature.lower() in uri.lower():
                            return {
                                'type': f'http_{attack_type}',
                                'severity': 'high',
                                'src_ip': src_ip,
                                'dst_ip': dst_ip,
                                'message': f"HTTP {attack_type.replace('_', ' ').title()} attack detected",
                                'details': {
                                    'attack_type': attack_type,
                                    'signature': signature,
                                    'uri': uri[:100]  # Truncate for security
                                }
                            }
            
            # Check HTTP headers for anomalies
            if hasattr(packet.http, 'user_agent'):
                user_agent = packet.http.user_agent.lower()
                suspicious_agents = ['sqlmap', 'nikto', 'nmap', 'masscan', 'burp']
                
                for agent in suspicious_agents:
                    if agent in user_agent:
                        return {
                            'type': 'http_scanning',
                            'severity': 'medium',
                            'src_ip': src_ip,
                            'dst_ip': dst_ip,
                            'message': f"Suspicious HTTP scanning tool detected: {agent}",
                            'details': {
                                'tool': agent,
                                'user_agent': user_agent[:100]
                            }
                        }
                        
        except Exception as e:
            logger.debug(f"Error analyzing HTTP packet: {e}")
        
        return None

    def _detect_anomalous_connections(self, packet, current_time) -> Optional[Dict]:
        """Detect anomalous connection patterns"""
        if 'TCP' not in packet:
            return None
        
        src_ip = packet.ip.src
        dst_ip = packet.ip.dst
        
        # Track connection attempts
        key = f"connections_{src_ip}"
        tcp_flags = self._get_tcp_flags(packet.tcp)
        
        if tcp_flags.get('SYN') and not tcp_flags.get('ACK'):
            self.connection_tracker[key].append(current_time)
            
            # Clean old entries
            self.connection_tracker[key] = [
                t for t in self.connection_tracker[key] 
                if current_time - t <= 60
            ]
            
            # Check for connection flooding
            if len(self.connection_tracker[key]) > self.thresholds['connection_rate']:
                alert_key = f"conn_flood_{src_ip}"
                if self._check_cooldown(alert_key, current_time):
                    return None
                self._set_cooldown(alert_key, current_time)
                self.connection_tracker[key].clear()
                return {
                    'type': 'connection_flooding',
                    'severity': 'medium',
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'message': f"Anomalous connection rate: {len(self.connection_tracker[key])} connections in 60 seconds",
                    'details': {
                        'connection_count': len(self.connection_tracker[key]),
                        'threshold': self.thresholds['connection_rate']
                    }
                }
        
        return None

    def _detect_protocol_anomalies(self, packet, current_time) -> Optional[Dict]:
        """Detect protocol-level anomalies"""
        src_ip = packet.ip.src
        dst_ip = packet.ip.dst
        
        # Check for IP fragmentation attacks
        if hasattr(packet.ip, 'flags') and hasattr(packet.ip, 'frag_offset'):
            try:
                flags = int(packet.ip.flags, 16)
                frag_offset = int(packet.ip.frag_offset)
                
                # Detect suspicious fragmentation:
                # Tiny fragment with more fragments flag (potential fragmentation attack)
                # MF=1 with offset=0 is normal (first fragment), so only flag small fragments
                # with non-zero offset which could indicate overlap attacks
                if flags & 0x1 and frag_offset > 0:
                    try:
                        pkt_len = int(packet.ip.len)
                    except (AttributeError, ValueError):
                        pkt_len = 0
                    # Only alert on suspiciously small fragments (potential overlap attack)
                    if pkt_len > 0 and pkt_len < 60:
                        return {
                            'type': 'ip_fragmentation_attack',
                            'severity': 'medium',
                            'src_ip': src_ip,
                            'dst_ip': dst_ip,
                            'message': "Suspicious IP fragmentation pattern detected",
                            'details': {
                                'flags': flags,
                                'fragment_offset': frag_offset
                            }
                        }
            except (AttributeError, ValueError) as e:
                logger.debug(f"Error analyzing IP fragmentation: {e}")
        
        return None

    def _get_tcp_flags(self, tcp_layer):
        """Extract TCP flags from packet"""
        flags = {}
        try:
            if hasattr(tcp_layer, 'flags_syn'):
                flags['SYN'] = tcp_layer.flags_syn == '1'
            if hasattr(tcp_layer, 'flags_ack'):
                flags['ACK'] = tcp_layer.flags_ack == '1'
            if hasattr(tcp_layer, 'flags_fin'):
                flags['FIN'] = tcp_layer.flags_fin == '1'
            if hasattr(tcp_layer, 'flags_rst'):
                flags['RST'] = tcp_layer.flags_rst == '1'
            if hasattr(tcp_layer, 'flags_psh'):
                flags['PSH'] = tcp_layer.flags_psh == '1'
            if hasattr(tcp_layer, 'flags_urg'):
                flags['URG'] = tcp_layer.flags_urg == '1'
        except Exception as e:
            logger.debug(f"Error extracting TCP flags: {e}")
        
        return flags

    def _is_dns_packet(self, packet) -> bool:
        """Check if packet is DNS"""
        if 'UDP' in packet and hasattr(packet.udp, 'dstport'):
            return int(packet.udp.dstport) == 53 or int(packet.udp.srcport) == 53
        return False

    def _is_http_packet(self, packet) -> bool:
        """Check if packet is HTTP"""
        if 'TCP' in packet and hasattr(packet.tcp, 'dstport'):
            http_ports = [80, 8080, 8000, 8888]
            return int(packet.tcp.dstport) in http_ports or int(packet.tcp.srcport) in http_ports
        return False

    def _is_internal_ip(self, ip: str) -> bool:
        """Check if IP is in private/internal network range"""
        try:
            ip_obj = ipaddress.ip_address(ip)
            return ip_obj.is_private
        except ValueError:
            return False

    def _is_monitoring_traffic(self, src_ip: str, dst_ip: str) -> bool:
        """Skip monitoring/management traffic to reduce noise"""
        monitoring_ips = ['127.0.0.1', '::1']
        return src_ip in monitoring_ips or dst_ip in monitoring_ips

    def _cleanup_old_data(self):
        """Cleanup old tracking data periodically"""
        while True:
            try:
                time.sleep(300)  # Clean every 5 minutes
                current_time = time.time()
                
                with self._lock:
                    # Clean port scan data
                    for scan_key in list(self.port_scan_tracker.keys()):
                        for scan_type in ['syn_ports', 'fin_ports', 'null_ports', 'xmas_ports']:
                            ports_data = self.port_scan_tracker[scan_key][scan_type]
                            while ports_data and current_time - ports_data[0][1] > 300:
                                ports_data.popleft()
                    
                    # Clean connection tracker
                    for key in list(self.connection_tracker.keys()):
                        self.connection_tracker[key] = [
                            t for t in self.connection_tracker[key] 
                            if current_time - t <= 300
                        ]
                        if not self.connection_tracker[key]:
                            del self.connection_tracker[key]
                    
                    # Clean DNS requests
                    for ip in list(self.dns_requests.keys()):
                        while (self.dns_requests[ip] and 
                               current_time - self.dns_requests[ip][0] > 300):
                            self.dns_requests[ip].popleft()
                        if not self.dns_requests[ip]:
                            del self.dns_requests[ip]
                    
                    # Clean failed logins
                    for key in list(self.failed_logins.keys()):
                        while (self.failed_logins[key] and 
                               current_time - self.failed_logins[key][0] > 600):  # 10 minutes
                            self.failed_logins[key].popleft()
                        if not self.failed_logins[key]:
                            del self.failed_logins[key]
                    
                    # Reset data transfer tracker periodically
                    if len(self.data_transfer_tracker) > 1000:
                        self.data_transfer_tracker.clear()
                    
                    # Expire old alert cooldowns
                    expired = [k for k, v in self._alert_cooldowns.items() if current_time >= v]
                    for k in expired:
                        del self._alert_cooldowns[k]
                
                logger.debug("Cleanup completed")
                
            except Exception as e:
                logger.error(f"Error in cleanup thread: {e}")