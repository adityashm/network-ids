# src/app.py - Secure Production Version

from dotenv import load_dotenv
load_dotenv()

from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO, emit
import threading
import time
import os
import sys
import pyshark
import joblib
import pandas as pd
from collections import defaultdict, deque
import google.generativeai as genai
import asyncio
from werkzeug.utils import secure_filename
import logging
from datetime import datetime, timedelta
import secrets
from threading import Lock
from typing import Optional, Dict, Any
import configparser
from enhanced_detection import AdvancedThreatDetector

# --- Configuration Class ---
class IDSConfig:
    def __init__(self, config_file: str = 'config.ini'):
        self.config = configparser.ConfigParser()
        self.config_file = config_file
        self.load_config()
    
    def load_config(self):
        """Load configuration from file or environment variables"""
        # Default configuration
        defaults = {
            'GEMINI_API_KEY': os.getenv('GEMINI_API_KEY', ''),
            'SECRET_KEY': os.getenv('SECRET_KEY', ''),
            'MODEL_PATH': 'models/ids_model.joblib',
            'FLOW_TIMEOUT': '60',
            'INTERFACE_NAME': os.getenv('NETWORK_INTERFACE', 'Wi-Fi'),
            'TSHARK_PATH': self._get_tshark_path(),
            'SCAN_DETECTION_WINDOW': '10',
            'SYN_SCAN_THRESHOLD': '10',
            'DEBUG_MODE': os.getenv('DEBUG_MODE', 'False'),
            'MAX_UPLOAD_SIZE': '100',  # MB
            'CLEANUP_INTERVAL': '300',  # 5 minutes
            'CORS_ALLOWED_ORIGINS': os.getenv(
                'CORS_ALLOWED_ORIGINS',
                'http://127.0.0.1:5000,http://localhost:5000'
            ),
            'HOST': os.getenv('HOST', '127.0.0.1'),
            'PORT': os.getenv('PORT', '5000'),
            'ALLOWED_UPLOAD_EXTENSIONS': os.getenv(
                'ALLOWED_UPLOAD_EXTENSIONS',
                'pcap,pcapng,csv'
            ),
        }
        
        if os.path.exists(self.config_file):
            self.config.read(self.config_file)
        
        # Use environment variables or defaults
        for key, default in defaults.items():
            setattr(self, key, os.getenv(key, default))
        
        # Type conversions
        self.FLOW_TIMEOUT = int(self.FLOW_TIMEOUT)
        self.SCAN_DETECTION_WINDOW = int(self.SCAN_DETECTION_WINDOW)
        self.SYN_SCAN_THRESHOLD = int(self.SYN_SCAN_THRESHOLD)
        self.MAX_UPLOAD_SIZE = int(self.MAX_UPLOAD_SIZE)
        self.CLEANUP_INTERVAL = int(self.CLEANUP_INTERVAL)
        self.DEBUG_MODE = self._to_bool(self.DEBUG_MODE)
        self.PORT = int(self.PORT)
        self.CORS_ALLOWED_ORIGINS = self._parse_comma_list(self.CORS_ALLOWED_ORIGINS)
        self.ALLOWED_UPLOAD_EXTENSIONS = {
            ext.strip().lower().lstrip('.')
            for ext in self._parse_comma_list(self.ALLOWED_UPLOAD_EXTENSIONS)
            if ext.strip()
        }

        # Avoid unsafe placeholder secrets in runtime config.
        self.GENERATED_SECRET_KEY = False
        if not self.SECRET_KEY or self.SECRET_KEY.strip().lower() in {
            'your_generated_secret_key_here',
            'change_me'
        }:
            self.SECRET_KEY = secrets.token_hex(32)
            self.GENERATED_SECRET_KEY = True

    def _to_bool(self, value: Any) -> bool:
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in {'1', 'true', 'yes', 'on'}

    def _parse_comma_list(self, value: Any) -> list:
        return [item.strip() for item in str(value).split(',') if item.strip()]
    
    def _get_tshark_path(self) -> str:
        """Auto-detect tshark path based on OS"""
        if os.name == 'nt':  # Windows
            possible_paths = [
                r'C:\Program Files\Wireshark\tshark.exe',
                r'C:\Program Files (x86)\Wireshark\tshark.exe'
            ]
        else:  # Unix-like
            possible_paths = ['/usr/bin/tshark', '/usr/local/bin/tshark']
        
        for path in possible_paths:
            if os.path.exists(path):
                return path
        return 'tshark'  # Hope it's in PATH

# --- Setup Logging ---
def setup_logging():
    """Configure logging for the application"""
    log_format = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    logging.basicConfig(
        level=logging.INFO,
        format=log_format,
        handlers=[
            logging.FileHandler('ids_application.log'),
            logging.StreamHandler(sys.stdout)
        ]
    )
    return logging.getLogger(__name__)

# --- Initialize Configuration and Logging ---
config = IDSConfig()
logger = setup_logging()

if config.GENERATED_SECRET_KEY:
    logger.warning(
        "SECRET_KEY was not set (or was a placeholder). "
        "A temporary key was generated for this process."
    )

# --- Robust Pathing and Module Import ---
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.append(SCRIPT_DIR)

try:
    from extract_flows import extract_features, get_flow_id, FEATURE_COLUMNS
    from src_train import preprocess_data as preprocess_csv_data
except ImportError as e:
    logger.error(f"Failed to import required modules: {e}")
    sys.exit(1)

# --- Robust Pathing for PyInstaller ---
if getattr(sys, 'frozen', False):
    base_path = sys._MEIPASS
else:
    base_path = os.path.join(SCRIPT_DIR, '..')

# --- Secure Gemini API Configuration ---
gemini_model = None
if config.GEMINI_API_KEY:
    try:
        genai.configure(api_key=config.GEMINI_API_KEY)
        gemini_model = genai.GenerativeModel('gemini-1.5-flash')
        logger.info("Gemini API configured successfully")
    except Exception as e:
        logger.error(f"Error configuring Gemini API: {e}")
else:
    logger.warning("Gemini API key not provided - AI explanations will be unavailable")

# --- Flask App Initialization ---
app = Flask(__name__, template_folder='templates')
app.config['SECRET_KEY'] = config.SECRET_KEY
app.config['UPLOAD_FOLDER'] = os.path.join(base_path, 'data', 'uploads')
app.config['MAX_CONTENT_LENGTH'] = config.MAX_UPLOAD_SIZE * 1024 * 1024  # MB to bytes
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = not config.DEBUG_MODE

socketio = SocketIO(
    app,
    async_mode='threading',
    cors_allowed_origins=config.CORS_ALLOWED_ORIGINS
)

# --- Thread-Safe Global Variables ---
capture_thread = None
stop_capture = False
model = None
model_lock = Lock()

# --- Security Helper Functions ---
def validate_ip_address(ip: str) -> bool:
    """Validate IP address format"""
    try:
        parts = ip.split('.')
        return len(parts) == 4 and all(0 <= int(part) <= 255 for part in parts)
    except (ValueError, AttributeError):
        return False

def sanitize_alert_data(data: Dict[str, Any]) -> Dict[str, Any]:
    """Sanitize alert data to prevent injection attacks"""
    sanitized = {}
    for key, value in data.items():
        if isinstance(value, str):
            sanitized[key] = value.replace('<', '&lt;').replace('>', '&gt;')
        else:
            sanitized[key] = value
    return sanitized    

def is_allowed_upload(filename: str) -> bool:
    """Validate upload extensions against configured allow-list."""
    _, ext = os.path.splitext(filename)
    return ext.lower().lstrip('.') in config.ALLOWED_UPLOAD_EXTENSIONS

# --- Model Management ---
def load_model(path: str) -> bool:
    """Thread-safe model loading"""
    global model
    
    model_path = os.path.join(base_path, path)
    logger.info(f"Loading model from {model_path}...")
    
    if not os.path.exists(model_path):
        logger.error("Model file not found!")
        return False
    
    try:
        with model_lock:
            model = joblib.load(model_path)
        logger.info("Model loaded successfully")
        return True
    except Exception as e:
        logger.error(f"Error loading model: {e}")
        return False

# --- File Processing Functions ---
def process_pcap_file(filepath: str) -> Optional[pd.DataFrame]:
    """Process PCAP file with enhanced error handling"""
    logger.info(f"Processing PCAP file: {filepath}")
    flows = defaultdict(list)
    
    try:
        capture = pyshark.FileCapture(
            filepath, 
            display_filter='ip', 
            tshark_path=config.TSHARK_PATH
        )
        
        packet_count = 0
        for packet in capture:
            if 'IP' in packet:
                flow_id = get_flow_id(packet)
                flows[flow_id].append(packet)
                packet_count += 1
                
                # Prevent memory issues with very large files
                if packet_count > 100000:
                    logger.warning("Large file detected, limiting processing")
                    break
        
        capture.close()
        logger.info(f"Processed {packet_count} packets into {len(flows)} flows")
        
    except Exception as e:
        logger.error(f"Error reading PCAP file: {e}")
        return None
    
    if not flows:
        logger.warning("No flows found in PCAP file")
        return pd.DataFrame()
    
    feature_list = []
    for flow_packets in flows.values():
        if flow_packets:
            try:
                features = extract_features(flow_packets)
                if features:
                    feature_list.append(features)
            except Exception as e:
                logger.warning(f"Error extracting features from flow: {e}")
                continue
    
    if not feature_list:
        return pd.DataFrame()
    
    df = pd.DataFrame(feature_list)
    df = df[FEATURE_COLUMNS]  # Ensure column order
    return df



# Add this helper function to standardize alert format
def standardize_alert_format(alert_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Standardize alert format to ensure consistent structure
    """
    standardized = {
        "id": alert_data.get('id', f"alert-{int(time.time() * 1000)}"),
        "timestamp": alert_data.get('timestamp', datetime.now().isoformat()),
        "type": alert_data.get('type', 'unknown'),
        "src_ip": alert_data.get('src_ip', 'unknown'),
        "dst_ip": alert_data.get('dst_ip', 'unknown'),
        "msg": ""  # Ensure msg key always exists
    }
    
    # Try to find message content in various possible keys
    message_keys = ['msg', 'message', 'description', 'alert_msg', 'text', 'details']
    for key in message_keys:
        if key in alert_data and alert_data[key]:
            standardized['msg'] = str(alert_data[key])
            break
    
    # If no message found, create a generic one
    if not standardized['msg']:
        standardized['msg'] = f"Alert detected: {standardized['type']}"
    
    # Copy any additional fields
    for key, value in alert_data.items():
        if key not in standardized:
            standardized[key] = value
    
    return standardized

def process_alerts_safely(alerts, packet):
    """
    Process alerts with proper error handling and standardization
    """
    for alert in alerts:
        try:
            # Ensure alert has basic structure
            if not isinstance(alert, dict):
                logger.warning(f"Invalid alert format: {type(alert)}")
                continue
            
            # Add packet information if missing
            if 'src_ip' not in alert and hasattr(packet, 'ip'):
                alert['src_ip'] = packet.ip.src
            if 'dst_ip' not in alert and hasattr(packet, 'ip'):
                alert['dst_ip'] = packet.ip.dst
            
            # Standardize alert format
            standardized_alert = standardize_alert_format(alert)
            
            # Sanitize for security
            sanitized_alert = sanitize_alert_data(standardized_alert)
            
            # Log and emit
            logger.warning(f"ALERT: {sanitized_alert['msg']}")
            socketio.emit('alert', sanitized_alert)
            
        except Exception as e:
            logger.error(f"Error processing individual alert: {e}")
            logger.debug(f"Problem alert data: {alert}")
            
            # Send a fallback alert
            try:
                fallback_alert = {
                    "id": f"error-{int(time.time() * 1000)}",
                    "msg": "Alert processing error occurred",
                    "type": "system_error",
                    "src_ip": getattr(packet.ip, 'src', 'unknown') if hasattr(packet, 'ip') else 'unknown',
                    "dst_ip": getattr(packet.ip, 'dst', 'unknown') if hasattr(packet, 'ip') else 'unknown',
                    "timestamp": datetime.now().isoformat()
                }
                socketio.emit('alert', fallback_alert)
            except:
                pass  # Don't let fallback errors break the main loop

# --- Enhanced Live Detection Task ---
def live_detection_task():
    """Enhanced background thread for packet capture and analysis"""
    global stop_capture, model
    
    logger.info("Starting live detection task")
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    active_flows = defaultdict(list)
    flow_timestamps = {}
    
    advanced_detector = AdvancedThreatDetector(config)

    try:
        capture = pyshark.LiveCapture(
            interface=config.INTERFACE_NAME, 
            display_filter='ip', 
            tshark_path=config.TSHARK_PATH
        )
        
        socketio.emit('status', {
            'msg': f'Live capture started on interface: {config.INTERFACE_NAME}'
        })
        
        for packet in capture.sniff_continuously():
            try:
                if stop_capture:
                    break
                
                current_time = time.time()
                
                if 'IP' not in packet:
                    continue
                
                src_ip = packet.ip.src
                dst_ip = packet.ip.dst
                
                # Validate IP addresses
                if not (validate_ip_address(src_ip) and validate_ip_address(dst_ip)):
                    continue
                
                try:
                    alerts = advanced_detector.analyze_packet(packet)
                    if alerts:
                        process_alerts_safely(alerts, packet)
                except Exception as e:
                    logger.error(f"Error in advanced threat detection: {e}")
                    continue

                # --- ML-based Flow Detection ---
                flow_id = get_flow_id(packet)
                active_flows[flow_id].append(packet)
                flow_timestamps[flow_id] = current_time
                
                # Process timed-out flows
                timed_out_flows = [
                    f_id for f_id, last_seen in list(flow_timestamps.items()) 
                    if current_time - last_seen > config.FLOW_TIMEOUT
                ]

                for f_id in timed_out_flows:
                    flow_packets = active_flows.pop(f_id, [])
                    flow_timestamps.pop(f_id, None)
                    
                    if not flow_packets:
                        continue
                    
                    try:
                        features = extract_features(flow_packets)
                        if features and model:
                            df = pd.DataFrame([features])
                            df = df[FEATURE_COLUMNS]
                            df.fillna(0, inplace=True)
                            
                            with model_lock:
                                prediction = model.predict(df)
                            
                            if prediction[0] == 1:
                                flow_src_ip = flow_packets[0].ip.src
                                
                                alert_data = {
                                    "id": f"alert-{int(time.time() * 1000)}",
                                    "src_ip": flow_src_ip,
                                    "dst_ip": flow_packets[0].ip.dst,
                                    "msg": f"ML Detected Malicious Flow! Source: {flow_src_ip}",
                                    "type": "ml_detection",
                                    "timestamp": datetime.now().isoformat()
                                }
                                
                                sanitized_alert = sanitize_alert_data(alert_data)
                                logger.warning(f"ALERT: {sanitized_alert['msg']}")
                                socketio.emit('alert', sanitized_alert)
                    
                    except Exception as e:
                        logger.error(f"Error in ML flow analysis: {e}")
                        continue

            except Exception as e:
                logger.error(f"Error in packet processing: {e}")
                continue

    except Exception as e:
        logger.error(f"Capture Error: {e}")
        socketio.emit('status', {'msg': f"Capture Error: {str(e)}"})
    
    finally:
        if 'capture' in locals():
            try:
                capture.close()
            except:
                pass
        
        logger.info("Live detection task stopped")
        socketio.emit('status', {'msg': 'Capture stopped.'})

# --- Flask Routes ---
@app.route('/')
def index():
    """Serve the main dashboard"""
    return render_template('index.html')

@app.route('/health')
def health_check():
    """Health check endpoint"""
    status = {
        'status': 'healthy',
        'model_loaded': model is not None,
        'gemini_available': gemini_model is not None,
        'timestamp': datetime.now().isoformat()
    }
    return jsonify(status)

@app.route('/analyze', methods=['POST'])
def analyze_file():
    """Enhanced file upload and analysis with better error handling"""
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400

    if not model:
        return jsonify({"error": "ML model not loaded"}), 500

    upload_path = None

    try:
        filename = secure_filename(file.filename)
        if not filename:
            return jsonify({"error": "Invalid filename"}), 400
        if not is_allowed_upload(filename):
            allowed = ', '.join(sorted(config.ALLOWED_UPLOAD_EXTENSIONS))
            return jsonify({"error": f"Unsupported file type. Allowed: {allowed}"}), 400
        
        upload_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(upload_path)
        
        logger.info(f"Processing uploaded file: {filename}")

        df = None
        if filename.lower().endswith(('.pcap', '.pcapng')):
            df = process_pcap_file(upload_path)
        elif filename.lower().endswith('.csv'):
            try:
                df_raw = pd.read_csv(upload_path)
                df = preprocess_csv_data(df_raw.copy())
            except Exception as e:
                logger.error(f"Error processing CSV file: {e}")
                return jsonify({"error": f"CSV processing error: {str(e)}"}), 400
        else:
            return jsonify({"error": "Unsupported file type. Use .pcap, .pcapng, or .csv"}), 400

        if df is None or df.empty:
            return jsonify({
                "alerts": [], 
                "summary": "No processable data found in file."
            })

        # Prepare data for ML model
        X = df.drop('Label', axis=1, errors='ignore')
        X.replace([np.inf, -np.inf], np.nan, inplace=True)
        X.fillna(0, inplace=True)
        
        with model_lock:
            missing_cols = set(model.feature_names_in_) - set(X.columns)
            for col in missing_cols:
                X[col] = 0
            X = X[model.feature_names_in_]
            
            predictions = model.predict(X)

        attack_indices = [i for i, p in enumerate(predictions) if p == 1]
        
        alerts = []
        if attack_indices:
            file_type = "flow" if filename.lower().endswith(('.pcap', '.pcapng')) else "row"
            for i in attack_indices:
                alerts.append(f"Attack detected in {file_type} #{i+1}")

        summary = f"Analysis complete. Found {len(alerts)} potential threats in {len(df)} records."
        
        logger.info(f"File analysis complete: {summary}")
        return jsonify({"alerts": alerts, "summary": summary})

    except Exception as e:
        logger.error(f"Error in file analysis: {e}")
        return jsonify({"error": f"Analysis failed: {str(e)}"}), 500
    finally:
        if upload_path and os.path.exists(upload_path):
            try:
                os.remove(upload_path)
            except Exception as cleanup_error:
                logger.warning(f"Failed to remove upload file {upload_path}: {cleanup_error}")

# --- Enhanced SocketIO Events ---
@socketio.on('connect')
def handle_connect():
    logger.info('Client connected')
    emit('status', {'msg': 'Connected to IDS server.'})

@socketio.on('start_capture')
def handle_start_capture():
    global capture_thread, stop_capture
    
    if capture_thread is None or not capture_thread.is_alive():
        if not model:
            emit('status', {'msg': 'Cannot start capture: ML model not loaded.'})
            return
            
        stop_capture = False
        
        capture_thread = threading.Thread(target=live_detection_task, daemon=True)
        capture_thread.start()
        logger.info("Capture thread started")
        emit('status', {'msg': 'Live capture started successfully.'})
    else:
        emit('status', {'msg': 'Capture is already running.'})

@socketio.on('stop_capture')
def handle_stop_capture():
    global stop_capture
    stop_capture = True
    logger.info("Stop signal sent to capture thread")
    emit('status', {'msg': 'Stopping capture...'}) 

@socketio.on('explain_alert')
def handle_explain_alert(data):
    if not gemini_model:
        emit('explanation', {
            'id': data.get('id'), 
            'text': 'AI explanations are not available (Gemini API not configured).'
        })
        return
    
    try:
        src_ip = data.get('src_ip', 'unknown')
        dst_ip = data.get('dst_ip', 'unknown')
        alert_id = data.get('id', 'unknown')
        alert_type = data.get('type', 'unknown')
        
        # Validate IP addresses
        if not (validate_ip_address(src_ip) and validate_ip_address(dst_ip)):
            emit('explanation', {
                'id': alert_id, 
                'text': 'Invalid IP addresses in alert data.'
            })
            return
        
        prompt = (
            f"As a cybersecurity analyst, explain this network security alert: "
            f"Type: {alert_type}, Source: {src_ip}, Destination: {dst_ip}. "
            f"Describe the potential threat and recommended actions in simple terms. "
            f"Keep response under 150 words."
        )
        
        logger.info(f"Generating AI explanation for alert {alert_id}")
        response = gemini_model.generate_content(prompt)
        
        emit('explanation', {
            'id': alert_id, 
            'text': response.text
        })
        
    except Exception as e:
        logger.error(f"Error generating AI explanation: {e}")
        emit('explanation', {
            'id': data.get('id', 'unknown'), 
            'text': f"Error generating explanation: {str(e)}"
        })

# --- Application Startup ---
if __name__ == '__main__':
    # Create necessary directories
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    
    # Load the ML model
    if not load_model(config.MODEL_PATH):
        logger.error("Failed to load ML model - exiting")
        sys.exit(1)
    
    logger.info(f"Starting IDS application in {'debug' if config.DEBUG_MODE else 'production'} mode")
    
    # Start the application
    socketio.run(
        app, 
        debug=config.DEBUG_MODE,
        host=config.HOST,
        port=config.PORT,
        allow_unsafe_werkzeug=config.DEBUG_MODE
    )