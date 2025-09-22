
"""
PCAP to R Converter - Optimized for RStudio Import
Converts PCAP files to formats easily imported into R/RStudio
"""

import dpkt
import socket
import pandas as pd
import numpy as np
import sqlite3
import argparse
import logging
from datetime import datetime
from collections import defaultdict
from typing import Dict, List, Any, Tuple, Optional
import os
import json
from pathlib import Path

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class PcapToRConverter:
    """
    Converts PCAP files to R-friendly formats with comprehensive network analysis features
    """
    
    def __init__(self):
        self.flow_tracker = defaultdict(lambda: {
            'packets': 0, 'bytes': 0, 'start_time': None, 'end_time': None,
            'src_ports': set(), 'dst_ports': set()
        })
        self.protocol_stats = defaultdict(int)
        
    def ip_to_str(self, ip_bytes: bytes) -> str:
        """Convert IP address bytes to string"""
        try:
            return socket.inet_ntoa(ip_bytes)
        except:
            return "invalid_ip"
    
    def process_pcap(self, pcap_file: str, max_packets: Optional[int] = None) -> Dict[str, pd.DataFrame]:
        """
        Process PCAP file and extract comprehensive network data
        
        Returns:
            Dictionary of pandas DataFrames optimized for R analysis
        """
        logger.info(f"Processing PCAP file: {pcap_file}")
        
        # Data containers with single type column
        packet_data = []
        connection_data = []
        
        try:
            with open(pcap_file, 'rb') as f:
                pcap_reader = dpkt.pcap.Reader(f)
                packet_count = 0
                start_timestamp = None
                
                for timestamp, buf in pcap_reader:
                    if start_timestamp is None:
                        start_timestamp = timestamp
                    
                    packet_info = self._extract_packet_info(timestamp, buf, packet_count, start_timestamp)
                    
                    if packet_info:
                        # Single unified packet record with type designation
                        packet_record = {
                            'packet_id': packet_count,
                            'timestamp': timestamp,
                            'time_from_start': timestamp - start_timestamp,
                            'data_type': packet_info['type'],  # Single type column
                            'frame_length': len(buf),
                            'src_ip': packet_info.get('src_ip', ''),
                            'dst_ip': packet_info.get('dst_ip', ''),
                            'src_port': packet_info.get('src_port', 0),
                            'dst_port': packet_info.get('dst_port', 0),
                            'protocol': packet_info.get('protocol', 'Unknown'),
                            'protocol_num': packet_info.get('protocol_num', 0),
                            'ttl': packet_info.get('ttl', 0),
                            'flags': packet_info.get('flags', ''),
                            'payload_size': packet_info.get('payload_size', 0),
                            'is_tcp': int(packet_info.get('protocol_num') == 6),
                            'is_udp': int(packet_info.get('protocol_num') == 17),
                            'is_icmp': int(packet_info.get('protocol_num') == 1),
                            'tcp_flags': packet_info.get('tcp_flags', ''),
                            'tcp_seq': packet_info.get('tcp_seq', 0),
                            'tcp_ack': packet_info.get('tcp_ack', 0),
                            'tcp_window': packet_info.get('tcp_window', 0),
                            'dns_query': packet_info.get('dns_query', ''),
                            'dns_type': packet_info.get('dns_type', ''),
                            'http_method': packet_info.get('http_method', ''),
                            'http_host': packet_info.get('http_host', ''),
                            'http_status': packet_info.get('http_status', 0),
                            # Network categorization
                            'src_is_private': int(self._is_private_ip(packet_info.get('src_ip', ''))),
                            'dst_is_private': int(self._is_private_ip(packet_info.get('dst_ip', ''))),
                            'direction': self._determine_direction(packet_info.get('src_ip', ''), packet_info.get('dst_ip', '')),
                            'size_category': self._categorize_size(len(buf)),
                            'time_of_day': self._get_time_category(timestamp),
                            # Statistical features
                            'entropy_src_ip': self._calculate_ip_entropy(packet_info.get('src_ip', '')),
                            'entropy_dst_ip': self._calculate_ip_entropy(packet_info.get('dst_ip', '')),
                            'port_category': self._categorize_port(packet_info.get('dst_port', 0)),
                            'is_weekend': int(datetime.fromtimestamp(timestamp).weekday() >= 5),
                            'hour_of_day': datetime.fromtimestamp(timestamp).hour
                        }
                        
                        packet_data.append(packet_record)
                        
                        # Track connections for flow analysis
                        if packet_info.get('src_ip') and packet_info.get('dst_ip'):
                            self._update_connection_tracking(packet_info, timestamp, len(buf))
                    
                    packet_count += 1
                    if packet_count % 10000 == 0:
                        logger.info(f"Processed {packet_count} packets...")
                    
                    if max_packets and packet_count >= max_packets:
                        break
        
        except Exception as e:
            logger.error(f"Error processing PCAP: {e}")
            return {}
        
        logger.info(f"Finished processing {packet_count} packets")
        
        # Create connection summary data
        for flow_key, flow_data in self.flow_tracker.items():
            src_ip, dst_ip = flow_key
            connection_record = {
                'connection_id': f"{src_ip}_{dst_ip}",
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'packet_count': flow_data['packets'],
                'total_bytes': flow_data['bytes'],
                'duration': flow_data['end_time'] - flow_data['start_time'] if flow_data['end_time'] and flow_data['start_time'] else 0,
                'start_time': flow_data['start_time'] or 0,
                'end_time': flow_data['end_time'] or 0,
                'unique_src_ports': len(flow_data['src_ports']),
                'unique_dst_ports': len(flow_data['dst_ports']),
                'bytes_per_second': (flow_data['bytes'] / (flow_data['end_time'] - flow_data['start_time'])) if (flow_data['end_time'] and flow_data['start_time'] and flow_data['end_time'] > flow_data['start_time']) else 0,
                'packets_per_second': (flow_data['packets'] / (flow_data['end_time'] - flow_data['start_time'])) if (flow_data['end_time'] and flow_data['start_time'] and flow_data['end_time'] > flow_data['start_time']) else 0,
                'avg_packet_size': flow_data['bytes'] / flow_data['packets'] if flow_data['packets'] > 0 else 0,
                'connection_type': self._classify_connection(src_ip, dst_ip, flow_data)
            }
            connection_data.append(connection_record)
        
        # Convert to DataFrames
        dataframes = {
            'packets': pd.DataFrame(packet_data),
            'connections': pd.DataFrame(connection_data),
            'summary_stats': self._create_summary_stats(packet_data, connection_data, start_timestamp, packet_count)
        }
        
        # Add time-series aggregations
        if packet_data:
            dataframes['time_series'] = self._create_time_series(packet_data)
            dataframes['protocol_summary'] = self._create_protocol_summary(packet_data)
        
        return dataframes
    
    def _extract_packet_info(self, timestamp: float, buf: bytes, packet_num: int, start_time: float) -> Optional[Dict]:
        """Extract comprehensive packet information"""
        try:
            eth = dpkt.ethernet.Ethernet(buf)
            if not isinstance(eth.data, dpkt.ip.IP):
                return {'type': 'Non-IP'}
            
            ip = eth.data
            base_info = {
                'type': 'IP',
                'src_ip': self.ip_to_str(ip.src),
                'dst_ip': self.ip_to_str(ip.dst),
                'protocol_num': ip.p,
                'protocol': self._get_protocol_name(ip.p),
                'ttl': ip.ttl,
                'payload_size': len(ip.data) if hasattr(ip, 'data') else 0
            }
            
            # TCP specific information
            if ip.p == 6 and isinstance(ip.data, dpkt.tcp.TCP):
                tcp = ip.data
                base_info.update({
                    'type': 'TCP',
                    'src_port': tcp.sport,
                    'dst_port': tcp.dport,
                    'tcp_seq': tcp.seq,
                    'tcp_ack': tcp.ack,
                    'tcp_window': tcp.win,
                    'tcp_flags': self._format_tcp_flags(tcp.flags),
                    'flags': f"SYN:{int(bool(tcp.flags & dpkt.tcp.TH_SYN))},ACK:{int(bool(tcp.flags & dpkt.tcp.TH_ACK))},FIN:{int(bool(tcp.flags & dpkt.tcp.TH_FIN))}"
                })
                
                # Check for HTTP
                if tcp.dport in [80, 8080] or tcp.sport in [80, 8080]:
                    http_info = self._parse_http(tcp.data)
                    if http_info:
                        base_info.update({
                            'type': 'HTTP',
                            'http_method': http_info.get('method', ''),
                            'http_host': http_info.get('host', ''),
                            'http_status': http_info.get('status', 0)
                        })
            
            # UDP specific information
            elif ip.p == 17 and isinstance(ip.data, dpkt.udp.UDP):
                udp = ip.data
                base_info.update({
                    'type': 'UDP',
                    'src_port': udp.sport,
                    'dst_port': udp.dport
                })
                
                # Check for DNS
                if udp.dport == 53 or udp.sport == 53:
                    dns_info = self._parse_dns(udp.data)
                    if dns_info:
                        base_info.update({
                            'type': 'DNS',
                            'dns_query': dns_info.get('query', ''),
                            'dns_type': dns_info.get('type', '')
                        })
            
            # ICMP specific information
            elif ip.p == 1 and isinstance(ip.data, dpkt.icmp.ICMP):
                icmp = ip.data
                base_info.update({
                    'type': 'ICMP',
                    'src_port': 0,
                    'dst_port': 0,
                    'flags': f"Type:{icmp.type},Code:{icmp.code}"
                })
            
            return base_info
            
        except Exception as e:
            logger.debug(f"Error extracting packet info: {e}")
            return {'type': 'Error'}
    
    def _get_protocol_name(self, protocol_num: int) -> str:
        """Get protocol name from number"""
        protocols = {1: 'ICMP', 6: 'TCP', 17: 'UDP', 2: 'IGMP', 89: 'OSPF'}
        return protocols.get(protocol_num, f'Protocol_{protocol_num}')
    
    def _format_tcp_flags(self, flags: int) -> str:
        """Format TCP flags as readable string"""
        flag_names = []
        if flags & dpkt.tcp.TH_SYN: flag_names.append('SYN')
        if flags & dpkt.tcp.TH_ACK: flag_names.append('ACK')
        if flags & dpkt.tcp.TH_FIN: flag_names.append('FIN')
        if flags & dpkt.tcp.TH_RST: flag_names.append('RST')
        if flags & dpkt.tcp.TH_PUSH: flag_names.append('PSH')
        if flags & dpkt.tcp.TH_URG: flag_names.append('URG')
        return ','.join(flag_names)
    
    def _parse_http(self, data: bytes) -> Optional[Dict]:
        """Parse HTTP data"""
        try:
            text = data.decode('utf-8', errors='ignore')
            lines = text.split('\r\n')
            if not lines:
                return None
            
            first_line = lines[0]
            if first_line.startswith(('GET ', 'POST ', 'PUT ', 'DELETE ', 'HEAD ')):
                method = first_line.split()[0]
                host = ''
                for line in lines[1:]:
                    if line.lower().startswith('host:'):
                        host = line.split(':', 1)[1].strip()
                        break
                return {'method': method, 'host': host}
            
            elif first_line.startswith('HTTP/'):
                parts = first_line.split()
                if len(parts) >= 2:
                    return {'status': int(parts[1]) if parts[1].isdigit() else 0}
        except:
            pass
        return None
    
    def _parse_dns(self, data: bytes) -> Optional[Dict]:
        """Parse DNS data"""
        try:
            if len(data) < 12:
                return None
            dns = dpkt.dns.DNS(data)
            if dns.qd:
                return {
                    'query': dns.qd[0].name,
                    'type': dns.qd[0].type
                }
        except:
            pass
        return None
    
    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP is private"""
        if not ip or ip == 'invalid_ip':
            return False
        return (ip.startswith('192.168.') or ip.startswith('10.') or 
                ip.startswith('172.16.') or ip.startswith('127.'))
    
    def _determine_direction(self, src_ip: str, dst_ip: str) -> str:
        """Determine traffic direction"""
        src_private = self._is_private_ip(src_ip)
        dst_private = self._is_private_ip(dst_ip)
        
        if src_private and not dst_private:
            return 'outbound'
        elif not src_private and dst_private:
            return 'inbound'
        elif src_private and dst_private:
            return 'internal'
        else:
            return 'external'
    
    def _categorize_size(self, size: int) -> str:
        """Categorize packet size"""
        if size <= 64:
            return 'tiny'
        elif size <= 256:
            return 'small'
        elif size <= 1024:
            return 'medium'
        elif size <= 1500:
            return 'large'
        else:
            return 'jumbo'
    
    def _get_time_category(self, timestamp: float) -> str:
        """Get time of day category"""
        hour = datetime.fromtimestamp(timestamp).hour
        if 6 <= hour < 12:
            return 'morning'
        elif 12 <= hour < 18:
            return 'afternoon'
        elif 18 <= hour < 22:
            return 'evening'
        else:
            return 'night'
    
    def _calculate_ip_entropy(self, ip: str) -> float:
        """Calculate simple entropy measure for IP"""
        if not ip or ip == 'invalid_ip':
            return 0.0
        octets = ip.split('.')
        if len(octets) != 4:
            return 0.0
        try:
            values = [int(octet) for octet in octets]
            return np.std(values) / 255.0  # Normalized standard deviation
        except:
            return 0.0
    
    def _categorize_port(self, port: int) -> str:
        """Categorize port numbers"""
        if port == 0:
            return 'none'
        elif port < 1024:
            return 'well_known'
        elif port < 49152:
            return 'registered'
        else:
            return 'dynamic'
    
    def _update_connection_tracking(self, packet_info: Dict, timestamp: float, size: int):
        """Update connection tracking information"""
        src_ip = packet_info.get('src_ip')
        dst_ip = packet_info.get('dst_ip')
        if not src_ip or not dst_ip:
            return
        
        # Use bidirectional flow key
        flow_key = tuple(sorted([src_ip, dst_ip]))
        flow = self.flow_tracker[flow_key]
        
        flow['packets'] += 1
        flow['bytes'] += size
        
        if flow['start_time'] is None or timestamp < flow['start_time']:
            flow['start_time'] = timestamp
        if flow['end_time'] is None or timestamp > flow['end_time']:
            flow['end_time'] = timestamp
        
        src_port = packet_info.get('src_port', 0)
        dst_port = packet_info.get('dst_port', 0)
        if src_port:
            flow['src_ports'].add(src_port)
        if dst_port:
            flow['dst_ports'].add(dst_port)
    
    def _classify_connection(self, src_ip: str, dst_ip: str, flow_data: Dict) -> str:
        """Classify connection type"""
        duration = flow_data.get('duration', 0)
        packets = flow_data.get('packets', 0)
        
        if duration < 1:
            return 'brief'
        elif duration < 60:
            return 'short'
        elif duration < 3600:
            return 'medium'
        else:
            return 'long'
    
    def _create_summary_stats(self, packet_data: List, connection_data: List, start_time: float, total_packets: int) -> pd.DataFrame:
        """Create summary statistics"""
        if not packet_data:
            return pd.DataFrame()
        
        packets_df = pd.DataFrame(packet_data)
        
        stats = {
            'total_packets': total_packets,
            'total_connections': len(connection_data),
            'capture_duration_seconds': packets_df['time_from_start'].max() if not packets_df.empty else 0,
            'avg_packet_size': packets_df['frame_length'].mean() if not packets_df.empty else 0,
            'std_packet_size': packets_df['frame_length'].std() if not packets_df.empty else 0,
            'total_bytes': packets_df['frame_length'].sum() if not packets_df.empty else 0,
            'unique_src_ips': packets_df['src_ip'].nunique() if not packets_df.empty else 0,
            'unique_dst_ips': packets_df['dst_ip'].nunique() if not packets_df.empty else 0,
            'tcp_packets': packets_df['is_tcp'].sum() if not packets_df.empty else 0,
            'udp_packets': packets_df['is_udp'].sum() if not packets_df.empty else 0,
            'icmp_packets': packets_df['is_icmp'].sum() if not packets_df.empty else 0,
            'private_src_packets': packets_df['src_is_private'].sum() if not packets_df.empty else 0,
            'private_dst_packets': packets_df['dst_is_private'].sum() if not packets_df.empty else 0,
            'inbound_packets': (packets_df['direction'] == 'inbound').sum() if not packets_df.empty else 0,
            'outbound_packets': (packets_df['direction'] == 'outbound').sum() if not packets_df.empty else 0,
            'internal_packets': (packets_df['direction'] == 'internal').sum() if not packets_df.empty else 0
        }
        
        return pd.DataFrame([stats])
    
    def _create_time_series(self, packet_data: List) -> pd.DataFrame:
        """Create time series aggregation"""
        if not packet_data:
            return pd.DataFrame()
        
        df = pd.DataFrame(packet_data)
        df['time_bin'] = (df['time_from_start'] // 60).astype(int)  # 1-minute bins
        
        time_series = df.groupby('time_bin').agg({
            'packet_id': 'count',
            'frame_length': ['sum', 'mean'],
            'is_tcp': 'sum',
            'is_udp': 'sum',
            'is_icmp': 'sum'
        }).round(2)
        
        time_series.columns = ['packet_count', 'total_bytes', 'avg_packet_size', 'tcp_count', 'udp_count', 'icmp_count']
        time_series['minute'] = time_series.index
        time_series['bytes_per_second'] = time_series['total_bytes'] / 60
        time_series['packets_per_second'] = time_series['packet_count'] / 60
        
        return time_series.reset_index(drop=True)
    
    def _create_protocol_summary(self, packet_data: List) -> pd.DataFrame:
        """Create protocol summary"""
        if not packet_data:
            return pd.DataFrame()
        
        df = pd.DataFrame(packet_data)
        
        protocol_summary = df.groupby('data_type').agg({
            'packet_id': 'count',
            'frame_length': ['sum', 'mean', 'std'],
            'src_ip': 'nunique',
            'dst_ip': 'nunique'
        }).round(2)
        
        protocol_summary.columns = ['packet_count', 'total_bytes', 'avg_size', 'std_size', 'unique_src_ips', 'unique_dst_ips']
        protocol_summary['protocol'] = protocol_summary.index
        protocol_summary['percentage'] = (protocol_summary['packet_count'] / len(df) * 100).round(2)
        
        return protocol_summary.reset_index(drop=True)

class RExporter:
    """Export data in R-friendly formats"""
    
    @staticmethod
    def to_rdata(dataframes: Dict[str, pd.DataFrame], output_file: str):
        """Export to RData file (requires rpy2)"""
        try:
            import rpy2.robjects as robjects
            from rpy2.robjects import pandas2ri
            from rpy2.robjects.packages import importr
            
            pandas2ri.activate()
            base = importr('base')
            
            # Convert each DataFrame to R
            for name, df in dataframes.items():
                r_df = pandas2ri.py2rpy(df)
                robjects.globalenv[name] = r_df
            
            # Save to RData file
            base.save(*list(dataframes.keys()), file=output_file)
            logger.info(f"Exported to RData file: {output_file}")
            
        except ImportError:
            logger.error("rpy2 not installed. Cannot export to RData format.")
            logger.info("Install with: pip install rpy2")
    
    @staticmethod
    def to_csv_bundle(dataframes: Dict[str, pd.DataFrame], output_prefix: str):
        """Export to multiple CSV files with R import script"""
        csv_files = []
        
        for name, df in dataframes.items():
            # Clean column names for R compatibility
            df.columns = [col.replace(' ', '_').replace('-', '_').replace('.', '_') for col in df.columns]
            
            csv_file = f"{output_prefix}_{name}.csv"
            df.to_csv(csv_file, index=False, na_rep='NA')
            csv_files.append((name, csv_file))
            logger.info(f"Exported {name}: {csv_file} ({len(df)} rows)")
        
        # Create R import script
        r_script = RExporter._create_r_import_script(csv_files, output_prefix)
        script_file = f"{output_prefix}_import.R"
        
        with open(script_file, 'w') as f:
            f.write(r_script)
        
        logger.info(f"Created R import script: {script_file}")
        return csv_files, script_file
    
    @staticmethod
    def to_sqlite_with_r_script(dataframes: Dict[str, pd.DataFrame], output_file: str):
        """Export to SQLite with R import script"""
        # Export to SQLite
        with sqlite3.connect(output_file) as conn:
            for name, df in dataframes.items():
                df.to_sql(name, conn, if_exists='replace', index=False)
                logger.info(f"Saved {name} to SQLite ({len(df)} rows)")
        
        # Create R script for SQLite import
        r_script = f"""
# R Script to Import PCAP Analysis Data from SQLite
# Generated automatically by PCAP to R Converter

library(DBI)
library(RSQLite)
library(dplyr)
library(ggplot2)

# Connect to database
con <- dbConnect(RSQLite::SQLite(), "{output_file}")

# List available tables
cat("Available tables:", paste(dbListTables(con), collapse=", "), "\\n")

# Import all tables
"""
        
        for name in dataframes.keys():
            r_script += f"""{name} <- dbReadTable(con, "{name}")
cat("Imported {name}:", nrow({name}), "rows\\n")
"""
        
        r_script += """
# Close connection
dbDisconnect(con)

# Quick summary
cat("\\n=== DATA SUMMARY ===\\n")
if(exists("packets")) {
  cat("Total packets:", nrow(packets), "\\n")
  cat("Unique protocols:", length(unique(packets$data_type)), "\\n")
  cat("Capture duration:", max(packets$time_from_start), "seconds\\n")
}

if(exists("connections")) {
  cat("Total connections:", nrow(connections), "\\n")
  cat("Average connection duration:", mean(connections$duration, na.rm=TRUE), "seconds\\n")
}

# Example visualizations
if(exists("packets") && nrow(packets) > 0) {
  # Protocol distribution
  p1 <- ggplot(packets, aes(x=data_type)) + 
    geom_bar(fill="steelblue") +
    labs(title="Protocol Distribution", x="Protocol", y="Count") +
    theme_minimal()
  
  print(p1)
  
  # Traffic over time
  if("time_series" %in% ls()) {
    p2 <- ggplot(time_series, aes(x=minute, y=packets_per_second)) +
      geom_line(color="red") +
      labs(title="Traffic Over Time", x="Minutes", y="Packets/Second") +
      theme_minimal()
    
    print(p2)
  }
}

cat("\\nData loaded successfully! Objects available:\\n")
print(ls())
"""
        
        script_file = output_file.replace('.sqlite', '_analysis.R')
        with open(script_file, 'w') as f:
            f.write(r_script)
        
        logger.info(f"Created R analysis script: {script_file}")
        return script_file
    
    @staticmethod
    def _create_r_import_script(csv_files: List[Tuple[str, str]], prefix: str) -> str:
        """Create R script to import CSV files"""
        script = f"""# R Script to Import PCAP Analysis Data
# Generated automatically by PCAP to R Converter

library(dplyr)
library(ggplot2)
library(readr)

cat("Importing PCAP analysis data...\\n")

"""
        
        for name, filename in csv_files:
            script += f"""# Import {name}
{name} <- read_csv("{filename}", na = "NA")
cat("Imported {name}:", nrow({name}), "rows\\n")

"""
        
        script += """
# Quick data summary
cat("\\n=== DATA SUMMARY ===\\n")
if(exists("packets")) {
  cat("Total packets:", nrow(packets), "\\n")
  cat("Unique protocols:", length(unique(packets$data_type)), "\\n")
  cat("Protocol breakdown:\\n")
  print(table(packets$data_type))
}

if(exists("connections")) {
  cat("\\nTotal connections:", nrow(connections), "\\n")
  cat("Connection types:\\n")
  print(table(connections$connection_type))
}

if(exists("summary_stats")) {
  cat("\\nCapture Summary:\\n")
  print(summary_stats)
}

# Example analysis
if(exists("packets")) {
  # Protocol distribution plot
  protocol_plot <- ggplot(packets, aes(x=data_type, fill=data_type)) + 
    geom_bar() +
    labs(title="Network Protocol Distribution", 
         x="Protocol Type", 
         y="Number of Packets") +
    theme_minimal() +
    theme(axis.text.x = element_text(angle=45, hjust=1))
  
  print(protocol_plot)
  
  # Traffic direction analysis
  if("direction" %in% colnames(packets)) {
    direction_plot <- ggplot(packets, aes(x=direction, fill=direction)) +
      geom_bar() +
      labs(title="Traffic Direction Analysis",
           x="Direction",
           y="Number of Packets") +
      theme_minimal()
    
    print(direction_plot)
  }
}

cat("\\nData import complete! Available datasets:\\n")
print(ls())
cat("\\nUse View(dataset_name) to explore the data in RStudio\\n")
"""
        
        return script

def main():
    """Main command line interface"""
    parser = argparse.ArgumentParser(
        description='Convert PCAP files to R-friendly formats',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Convert to CSV bundle with R script
  python pcap_to_r.py capture.pcap --format csv --output network_analysis
  
  # Convert to SQLite with R analysis script  
  python pcap_to_r.py capture.pcap --format sqlite --output analysis.db
  
  # Process limited packets for testing
  python pcap_to_r.py large_capture.pcap --max-packets 50000 --output test_data
        """
    )
    
    parser.add_argument('pcap_file', help='Input PCAP file path')
    parser.add_argument('--output', '-o', required=True, help='Output file/prefix')
    parser.add_argument('--format', '-f', choices=['csv', 'sqlite', 'rdata'], 
                       default='csv', help='Output format (default: csv)')
    parser.add_argument('--max-packets', '-m', type=int, 
                       help='Maximum number of packets to process')
    parser.add_argument('--verbose', '-v', action='store_true',
                       help='Enable verbose logging')
    
    args = parser.parse_args()
    
    # Configure logging
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Check input file
    if not os.path.exists(args.pcap_file):
        logger.error(f"PCAP file not found: {args.pcap_file}")
        return 1
    
    # Process PCAP file
    converter = PcapToRConverter()
    
    try:
        dataframes = converter.process_pcap(args.pcap_file, args.max_packets)
        
        if not dataframes:
            logger.error("No data extracted from PCAP file")
            return 1
        
        # Export data
        exporter = RExporter()
        
        if args.format == 'csv':
            csv_files, r_script = exporter.to_csv_bundle(dataframes, args.output)
            print(f"\nSuccess! Exported {len(csv_files)} CSV files:")
            for name, filename in csv_files:
                print(f"  - {filename}")
            print(f"\nR import script: {r_script}")
            print(f"\nTo use in RStudio:")
            print(f"  1. Open RStudio")
            print(f"  2. Set working directory to: {os.getcwd()}")
            print(f"  3. Run: source('{r_script}')")
        
        elif args.format == 'sqlite':
            r_script = exporter.to_sqlite_with_r_script(dataframes, args.output)
            print(f"\nSuccess! Exported to SQLite: {args.output}")
            print(f"R analysis script: {r_script}")
            print(f"\nTo use in RStudio:")
            print(f"  1. Open RStudio")
            print(f"  2. Set working directory to: {os.getcwd()}")
            print(f"  3. Run: source('{r_script}')")
        
        elif args.format == 'rdata':
            exporter.to_rdata(dataframes, args.output)
            print(f"\nSuccess! Exported to RData: {args.output}")
            print(f"\nTo use in RStudio:")
            print(f"  1. Open RStudio")
            print(f"  2. Run: load('{args.output}')")
            print(f"  3. Available datasets: {', '.join(dataframes.keys())}")
        
        # Print summary
        print(f"\n=== PROCESSING SUMMARY ===")
        for name, df in dataframes.items():
            print(f"{name}: {len(df)} records")
        
        return 0
        
    except Exception as e:
        logger.error(f"Error during processing: {e}")
        return 1

if __name__ == "__main__":
    exit(main())