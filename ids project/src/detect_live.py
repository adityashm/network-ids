# src/detect_live.py

import pyshark
import joblib
import pandas as pd
import numpy as np
from collections import defaultdict
import time
import os
import sys

# --- Robust Pathing Setup ---
# Get the absolute path of the directory where this script is located
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
# Add the script's directory to Python's path to help find local modules
if SCRIPT_DIR not in sys.path:
    sys.path.append(SCRIPT_DIR)

# Import the local module now that the path is set
from extract_flows import extract_features, get_flow_id, FEATURE_COLUMNS

# --- Configuration ---
# Build an absolute path to the model file for reliability
MODEL_PATH = os.path.join(SCRIPT_DIR, '..', 'models', 'ids_model.joblib')
# Set a timeout for flows to be considered complete (in seconds)
FLOW_TIMEOUT = 60 

def load_model(path):
    """Loads the trained model from a file."""
    print(f"Loading model from {path}...")
    if not os.path.exists(path):
        print("ERROR: Model file not found!")
        print("Please run train.py first to train and save the model.")
        return None
    try:
        model = joblib.load(path)
        print("Model loaded successfully.")
        return model
    except Exception as e:
        print(f"Error loading model: {e}")
        return None

def main():
    """
    Main function to run live traffic detection.
    """
    print("--- Mini IDS Live Detection ---")
    
    # Load the trained model using the absolute path
    model = load_model(MODEL_PATH)
    if model is None:
        return

    # Dictionary to store active flows
    active_flows = defaultdict(list)
    # Dictionary to store the last seen timestamp for each flow
    flow_timestamps = {}

    # Start live capture on the correct interface for your system.
    # Changed from 'eth0' to 'Wi-Fi' based on your error log.
    interface_name = 'Wi-Fi'
    try:
        # Note: You might need to run this script with sudo or as Administrator
        capture = pyshark.LiveCapture(interface=interface_name, display_filter='ip')
        print(f"Starting live capture on interface '{interface_name}'...")
        print("Press Ctrl+C to stop.")
    except Exception as e:
        print(f"Error starting capture: {e}")
        print("Please check your network interface name and ensure you have necessary permissions (e.g., run with sudo).")
        return

    try:
        # Continuously process packets from the live capture
        for packet in capture.sniff_continuously():
            current_time = time.time()
            
            if 'IP' not in packet:
                continue

            # Add packet to its corresponding flow
            flow_id = get_flow_id(packet)
            active_flows[flow_id].append(packet)
            flow_timestamps[flow_id] = current_time

            # --- Flow Timeout Check ---
            # Check for and process timed-out flows
            timed_out_flows = []
            for f_id, last_seen in list(flow_timestamps.items()):
                if current_time - last_seen > FLOW_TIMEOUT:
                    timed_out_flows.append(f_id)
            
            if timed_out_flows:
                print(f"\nProcessing {len(timed_out_flows)} timed-out flows...")
                for f_id in timed_out_flows:
                    flow_packets = active_flows.pop(f_id)
                    del flow_timestamps[f_id]
                    
                    # Extract features from the completed flow
                    features = extract_features(flow_packets)
                    
                    if features:
                        # Create a DataFrame for the model
                        df = pd.DataFrame([features])
                        # Ensure columns are in the correct order
                        df = df[FEATURE_COLUMNS]
                        df.replace([np.inf, -np.inf], np.nan, inplace=True)
                        df.fillna(0, inplace=True)

                        # Predict using the loaded model
                        prediction = model.predict(df)
                        
                        # Print an alert if malicious traffic is detected
                        if prediction[0] == 1:
                            src_ip = flow_packets[0].ip.src
                            dst_ip = flow_packets[0].ip.dst
                            print("="*50)
                            print(f"🚨 ALERT: Malicious Traffic Detected! 🚨")
                            print(f"  Flow ID: {src_ip} -> {dst_ip}")
                            print(f"  Prediction: ATTACK")
                            print("="*50)

    except KeyboardInterrupt:
        print("\nStopping capture...")
    except Exception as e:
        print(f"An error occurred during capture: {e}")
    finally:
        capture.close()
        print("Capture stopped. Exiting.")


if __name__ == "__main__":
    main()
