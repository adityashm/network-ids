# src/extract_flows.py

import pyshark
import pandas as pd
import numpy as np
from collections import defaultdict
import argparse
import os
import time

# Define the features to be extracted, matching the CIC-IDS2017 dataset
FEATURE_COLUMNS = [
    'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
    'Total Length of Fwd Packets', 'Total Length of Bwd Packets',
    'Fwd Packet Length Max', 'Fwd Packet Length Min', 'Fwd Packet Length Mean', 'Fwd Packet Length Std',
    'Bwd Packet Length Max', 'Bwd Packet Length Min', 'Bwd Packet Length Mean', 'Bwd Packet Length Std',
    'Flow Bytes/s', 'Flow Packets/s', 'Flow IAT Mean', 'Flow IAT Std', 'Flow IAT Max', 'Flow IAT Min',
    'Fwd IAT Total', 'Fwd IAT Mean', 'Fwd IAT Std', 'Fwd IAT Max', 'Fwd IAT Min',
    'Bwd IAT Total', 'Bwd IAT Mean', 'Bwd IAT Std', 'Bwd IAT Max', 'Bwd IAT Min',
    'Fwd PSH Flags', 'Bwd PSH Flags', 'Fwd URG Flags', 'Bwd URG Flags',
    'Fwd Header Length', 'Bwd Header Length', 'Fwd Packets/s', 'Bwd Packets/s',
    'Min Packet Length', 'Max Packet Length', 'Packet Length Mean', 'Packet Length Std', 'Packet Length Variance',
    'FIN Flag Count', 'SYN Flag Count', 'RST Flag Count', 'PSH Flag Count', 'ACK Flag Count', 'URG Flag Count',
    'CWE Flag Count', 'ECE Flag Count', 'Down/Up Ratio', 'Average Packet Size',
    'Avg Fwd Segment Size', 'Avg Bwd Segment Size', 'Fwd Header Length.1',
    'Fwd Avg Bytes/Bulk', 'Fwd Avg Packets/Bulk', 'Fwd Avg Bulk Rate',
    'Bwd Avg Bytes/Bulk', 'Bwd Avg Packets/Bulk', 'Bwd Avg Bulk Rate',
    'Subflow Fwd Packets', 'Subflow Fwd Bytes', 'Subflow Bwd Packets', 'Subflow Bwd Bytes',
    'Init_Win_bytes_forward', 'Init_Win_bytes_backward', 'act_data_pkt_fwd',
    'min_seg_size_forward', 'Active Mean', 'Active Std', 'Active Max', 'Active Min',
    'Idle Mean', 'Idle Std', 'Idle Max', 'Idle Min'
]

def get_flow_id(packet):
    """Creates a unique flow identifier from packet details."""
    try:
        return tuple(sorted(((packet.ip.src, packet.tcp.srcport), (packet.ip.dst, packet.tcp.dstport))))
    except AttributeError:
        try:
            return tuple(sorted(((packet.ip.src, packet.udp.srcport), (packet.ip.dst, packet.udp.dstport))))
        except AttributeError:
            # Fallback for non-TCP/UDP packets — use consistent structure
            return tuple(sorted(((packet.ip.src, '0'), (packet.ip.dst, '0'))))

def extract_features(flow_packets):
    """
    Extracts features from a list of packets belonging to a single flow.
    """
    if not flow_packets:
        return None

    # --- Time-based features ---
    flow_start_time = float(flow_packets[0].sniff_timestamp)
    flow_end_time = float(flow_packets[-1].sniff_timestamp)
    flow_duration = (flow_end_time - flow_start_time) * 1e6  # in microseconds

    # --- Packet directions ---
    src_ip = flow_packets[0].ip.src
    fwd_packets = [p for p in flow_packets if p.ip.src == src_ip]
    bwd_packets = [p for p in flow_packets if p.ip.src != src_ip]

    # --- Packet counts and lengths ---
    total_fwd_packets = len(fwd_packets)
    total_bwd_packets = len(bwd_packets)
    total_len_fwd_packets = sum(int(p.length) for p in fwd_packets)
    total_len_bwd_packets = sum(int(p.length) for p in bwd_packets)

    fwd_pkt_lengths = [int(p.length) for p in fwd_packets] if fwd_packets else []
    bwd_pkt_lengths = [int(p.length) for p in bwd_packets] if bwd_packets else []
    all_pkt_lengths = fwd_pkt_lengths + bwd_pkt_lengths

    # --- Header Lengths ---
    # Note: pyshark provides header length in bytes.
    # For TCP: ip.hdr_len + tcp.hdr_len. For UDP: ip.hdr_len + 8
    fwd_header_length = 0
    for p in fwd_packets:
        if 'TCP' in p:
            fwd_header_length += int(p.ip.hdr_len) + int(p.tcp.hdr_len)
        elif 'UDP' in p:
            fwd_header_length += int(p.ip.hdr_len) + 8

    bwd_header_length = 0
    for p in bwd_packets:
        if 'TCP' in p:
            bwd_header_length += int(p.ip.hdr_len) + int(p.tcp.hdr_len)
        elif 'UDP' in p:
            bwd_header_length += int(p.ip.hdr_len) + 8

    # --- Inter-Arrival Time (IAT) ---
    flow_iat = np.diff([float(p.sniff_timestamp) for p in flow_packets]) * 1e6 if len(flow_packets) > 1 else np.array([0])
    fwd_iat = np.diff([float(p.sniff_timestamp) for p in fwd_packets]) * 1e6 if len(fwd_packets) > 1 else np.array([0])
    bwd_iat = np.diff([float(p.sniff_timestamp) for p in bwd_packets]) * 1e6 if len(bwd_packets) > 1 else np.array([0])
    
    # --- Active/Idle Time Calculation ---
    IDLE_THRESHOLD = 1_000_000  # 1 second in microseconds
    active_times = []
    idle_times = []
    if len(flow_iat) > 0:
        session_active_time = 0
        for iat in flow_iat:
            if iat > IDLE_THRESHOLD:
                if session_active_time > 0:
                    active_times.append(session_active_time)
                idle_times.append(iat)
                session_active_time = 0
            else:
                session_active_time += iat
        if session_active_time > 0:
            active_times.append(session_active_time)

    # --- TCP Flags ---
    # Efficiently count all flags in a single pass
    fin_flag_count, syn_flag_count, rst_flag_count, psh_flag_count = 0, 0, 0, 0
    ack_flag_count, urg_flag_count, cwe_flag_count, ece_flag_count = 0, 0, 0, 0
    fwd_psh_flags, bwd_psh_flags, fwd_urg_flags, bwd_urg_flags = 0, 0, 0, 0
    init_win_bytes_forward, init_win_bytes_backward = 0, 0
    act_data_pkt_fwd = 0
    min_seg_size_forward = fwd_header_length # Often equivalent to Fwd Header Length


    for p in flow_packets:
        is_fwd = p.ip.src == src_ip
        if 'TCP' in p:
            flags = p.tcp
            if str(getattr(flags, 'flags_fin', '0')) == '1': fin_flag_count += 1
            if str(getattr(flags, 'flags_syn', '0')) == '1': syn_flag_count += 1
            if str(getattr(flags, 'flags_reset', '0')) == '1': rst_flag_count += 1
            if str(getattr(flags, 'flags_push', '0')) == '1':
                psh_flag_count += 1
                if is_fwd: fwd_psh_flags += 1
                else: bwd_psh_flags += 1
            if str(getattr(flags, 'flags_ack', '0')) == '1': ack_flag_count += 1
            if str(getattr(flags, 'flags_urg', '0')) == '1':
                urg_flag_count += 1
                if is_fwd: fwd_urg_flags += 1
                else: bwd_urg_flags += 1
            if hasattr(flags, 'flags_cwr') and str(getattr(flags, 'flags_cwr', '0')) == '1': cwe_flag_count += 1
            if str(getattr(flags, 'flags_ece', '0')) == '1': ece_flag_count += 1
            
            # Capture initial window sizes
            if is_fwd and init_win_bytes_forward == 0 and hasattr(flags, 'window_size_value'):
                init_win_bytes_forward = int(getattr(flags, 'window_size_value', 0))
            elif not is_fwd and init_win_bytes_backward == 0 and hasattr(flags, 'window_size_value'):
                init_win_bytes_backward = int(getattr(flags, 'window_size_value', 0))

            # Count packets with payload
            if is_fwd and hasattr(p.tcp, 'len') and int(getattr(p.tcp, 'len', 0)) > 0:
                act_data_pkt_fwd += 1
        
        elif 'UDP' in p:
            if is_fwd and hasattr(p.udp, 'length') and int(getattr(p.udp, 'length', 0)) > 0:
                act_data_pkt_fwd += 1

    # --- Construct feature dictionary ---
    # This is a simplified feature set. A full implementation would calculate all 78 features.
    features = {
        'Flow Duration': flow_duration,
        'Total Fwd Packets': total_fwd_packets,
        'Total Backward Packets': total_bwd_packets,
        'Total Length of Fwd Packets': total_len_fwd_packets,
        'Total Length of Bwd Packets': total_len_bwd_packets,
        'Fwd Packet Length Max': np.max(fwd_pkt_lengths) if fwd_pkt_lengths else 0,
        'Fwd Packet Length Min': np.min(fwd_pkt_lengths) if fwd_pkt_lengths else 0,
        'Fwd Packet Length Mean': np.mean(fwd_pkt_lengths) if fwd_pkt_lengths else 0,
        'Fwd Packet Length Std': np.std(fwd_pkt_lengths) if fwd_pkt_lengths else 0,
        'Bwd Packet Length Max': np.max(bwd_pkt_lengths) if bwd_pkt_lengths else 0,
        'Bwd Packet Length Min': np.min(bwd_pkt_lengths) if bwd_pkt_lengths else 0,
        'Bwd Packet Length Mean': np.mean(bwd_pkt_lengths) if bwd_pkt_lengths else 0,
        'Bwd Packet Length Std': np.std(bwd_pkt_lengths) if bwd_pkt_lengths else 0,
        'Flow Bytes/s': (total_len_fwd_packets + total_len_bwd_packets) / (flow_duration / 1e6) if flow_duration > 0 else 0,
        'Flow Packets/s': (total_fwd_packets + total_bwd_packets) / (flow_duration / 1e6) if flow_duration > 0 else 0,
        'Flow IAT Mean': np.mean(flow_iat),
        'Flow IAT Std': np.std(flow_iat),
        'Flow IAT Max': np.max(flow_iat),
        'Flow IAT Min': np.min(flow_iat),
        'Fwd IAT Total': np.sum(fwd_iat),
        'Fwd IAT Mean': np.mean(fwd_iat),
        'Fwd IAT Std': np.std(fwd_iat),
        'Fwd IAT Max': np.max(fwd_iat),
        'Fwd IAT Min': np.min(fwd_iat),
        'Bwd IAT Total': np.sum(bwd_iat),
        'Bwd IAT Mean': np.mean(bwd_iat),
        'Bwd IAT Std': np.std(bwd_iat),
        'Bwd IAT Max': np.max(bwd_iat),
        'Bwd IAT Min': np.min(bwd_iat),
        'Fwd PSH Flags': fwd_psh_flags,
        'Bwd PSH Flags': bwd_psh_flags, # Placeholder
        'Fwd URG Flags': fwd_urg_flags,
        'Bwd URG Flags': bwd_urg_flags, # Placeholder
        'Fwd Header Length': fwd_header_length,
        'Bwd Header Length': bwd_header_length,
        'Fwd Packets/s': total_fwd_packets / (flow_duration / 1e6) if flow_duration > 0 else 0,
        'Bwd Packets/s': total_bwd_packets / (flow_duration / 1e6) if flow_duration > 0 else 0,
        'Min Packet Length': np.min(all_pkt_lengths) if all_pkt_lengths else 0,
        'Max Packet Length': np.max(all_pkt_lengths) if all_pkt_lengths else 0,
        'Packet Length Mean': np.mean(all_pkt_lengths) if all_pkt_lengths else 0,
        'Packet Length Std': np.std(all_pkt_lengths) if all_pkt_lengths else 0,
        'Packet Length Variance': np.var(all_pkt_lengths) if all_pkt_lengths else 0,
        'FIN Flag Count': fin_flag_count,
        'SYN Flag Count': syn_flag_count,
        'RST Flag Count': rst_flag_count,
        'PSH Flag Count': psh_flag_count,
        'ACK Flag Count': ack_flag_count,
        'URG Flag Count': urg_flag_count,
        'CWE Flag Count': cwe_flag_count,
        'ECE Flag Count': ece_flag_count,
        'Down/Up Ratio': total_bwd_packets / total_fwd_packets if total_fwd_packets > 0 else 0,
        'Average Packet Size': np.mean(all_pkt_lengths) if all_pkt_lengths else 0,
        'Avg Fwd Segment Size': np.mean(fwd_pkt_lengths) if fwd_pkt_lengths else 0,
        'Avg Bwd Segment Size': np.mean(bwd_pkt_lengths) if bwd_pkt_lengths else 0,
        'Fwd Header Length.1': fwd_header_length, # Duplicate feature as in original dataset
        'Init_Win_bytes_forward': init_win_bytes_forward,
        'Init_Win_bytes_backward': init_win_bytes_backward,
        'act_data_pkt_fwd': act_data_pkt_fwd,
        'min_seg_size_forward': min_seg_size_forward,
        'Active Mean': np.mean(active_times) if active_times else 0,
        'Active Std': np.std(active_times) if active_times else 0,
        'Active Max': np.max(active_times) if active_times else 0,
        'Active Min': np.min(active_times) if active_times else 0,
        'Idle Mean': np.mean(idle_times) if idle_times else flow_duration,
        'Idle Std': np.std(idle_times) if idle_times else 0,
        'Idle Max': np.max(idle_times) if idle_times else flow_duration,
        'Idle Min': np.min(idle_times) if idle_times else flow_duration,
    }

    # Fill in any missing features with 0
    # This ensures the final DataFrame has all the columns the model expects
    full_features = {col: features.get(col, 0) for col in FEATURE_COLUMNS}
    
    return full_features


def main(pcap_path, output_csv):
    """
    Main function to process a PCAP file and extract flow features.
    """
    print(f"--- Starting PCAP Feature Extraction for {pcap_path} ---")
    
    flows = defaultdict(list)
    
    try:
        # Use a display filter to only capture IP packets
        capture = pyshark.FileCapture(pcap_path, display_filter='ip')
        
        print("Reading packets and grouping into flows...")
        # Iterate through packets and group them by flow
        for packet in capture:
            if 'IP' in packet:
                flow_id = get_flow_id(packet)
                flows[flow_id].append(packet)
        capture.close()

    except Exception as e:
        print(f"An error occurred while reading the PCAP file: {e}")
        return

    print(f"Found {len(flows)} unique flows.")
    
    # --- Feature Extraction ---
    feature_list = []
    flow_count = 0
    start_time = time.time()
    
    for flow_id, packets in flows.items():
        flow_count += 1
        if flow_count % 100 == 0:
            elapsed_time = time.time() - start_time
            print(f"Processing flow {flow_count}/{len(flows)}... ({elapsed_time:.2f}s elapsed)")
            
        features = extract_features(packets)
        if features:
            feature_list.append(features)

    # --- Create and Save DataFrame ---
    if not feature_list:
        print("No valid flows found to extract features from.")
        return
        
    df = pd.DataFrame(feature_list)
    
    # Reorder columns to match the training data
    df = df[FEATURE_COLUMNS]
    
    # Ensure output directory exists
    output_dir = os.path.dirname(output_csv)
    if not os.path.exists(output_dir):
        os.makedirs(output_dir)
        
    print(f"\nSaving extracted features to: {output_csv}")
    df.to_csv(output_csv, index=False)
    print("--- Feature Extraction Complete ---")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Extract network flow features from a PCAP file.")
    parser.add_argument("pcap_file", help="Path to the input PCAP file.")
    parser.add_argument("output_csv", help="Path to save the output CSV file.")
    args = parser.parse_args()
    
    main(args.pcap_file, args.output_csv)