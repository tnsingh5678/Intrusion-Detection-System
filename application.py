from flask_socketio import SocketIO, emit
from flask import Flask, render_template, request
from time import sleep
from threading import Thread, Event
import traceback
import json
import ipaddress
from urllib.request import urlopen
import warnings

# Scapy for packet sniffing
from scapy.sendrecv import sniff

# Custom classes for flow processing
from flow.Flow import Flow
from flow.PacketInfo import PacketInfo

# Data handling and ML libraries
import numpy as np
import pandas as pd
import pickle
import csv
import joblib
import dill
from tensorflow import keras
from lime import lime_tabular

# Plotting library
import plotly
import plotly.graph_objs
import eventlet
eventlet.monkey_patch()

# Ignore warnings for cleaner output
warnings.filterwarnings("ignore")

# def ipInfo(addr=''):
#     """Fetches country information for a given IP address."""
#     try:
#         # Avoid making API calls for private IP addresses
#         if ipaddress.ip_address(addr).is_private:
#             return 'LAN'
#         url = 'https://ipinfo.io/' + addr + '/json'
#         res = urlopen(url)
#         data = json.load(res)
#         return data.get('country')
#     except Exception:
#         return None

# __author__ = 'hoang'

# app = Flask(__name__)
# app.config['SECRET_KEY'] = 'secret!'
# app.config['DEBUG'] = True

def ipInfo(addr=''):
    try:
        if ipaddress.ip_address(addr).is_private:
            return 'LAN'
        url = 'https://ipinfo.io/' + addr + '/json'
        res = urlopen(url)
        data = json.load(res)
        return data.get('country')
    except Exception:
        return None

app = Flask(__name__)
app.config['SECRET_KEY'] = 'secret!'
app.config['DEBUG'] = True


socketio = SocketIO(app, async_mode='eventlet', logger=True, engineio_logger=True, cors_allowed_origins="*")

# Threading for background sniffing task
thread = Thread()
thread_stop_event = Event()

# CSV log file setup
f = open("output_logs.csv", 'w', newline='') # Use newline='' for csv writer
w = csv.writer(f)
f2 = open("input_logs.csv", 'w', newline='')
w2 = csv.writer(f2)

# Define column names for DataFrame and feature lists
cols = [
    'FlowID', 'FlowDuration', 'BwdPacketLenMax', 'BwdPacketLenMin', 'BwdPacketLenMean', 'BwdPacketLenStd', 'FlowIATMean',
    'FlowIATStd', 'FlowIATMax', 'FlowIATMin', 'FwdIATTotal', 'FwdIATMean', 'FwdIATStd', 'FwdIATMax', 'FwdIATMin',
    'BwdIATTotal', 'BwdIATMean', 'BwdIATStd', 'BwdIATMax', 'BwdIATMin', 'FwdPSHFlags', 'FwdPackets_s', 'MaxPacketLen',
    'PacketLenMean', 'PacketLenStd', 'PacketLenVar', 'FINFlagCount', 'SYNFlagCount', 'PSHFlagCount', 'ACKFlagCount',
    'URGFlagCount', 'AvgPacketSize', 'AvgBwdSegmentSize', 'InitWinBytesFwd', 'InitWinBytesBwd', 'ActiveMin',
    'IdleMean', 'IdleStd', 'IdleMax', 'IdleMin', 'Src', 'SrcPort', 'Dest', 'DestPort', 'Protocol',
    'FlowStartTime', 'FlowLastSeen', 'PName', 'PID', 'Classification', 'Probability', 'Risk'
]

ae_features = np.array([
    'FlowDuration', 'BwdPacketLengthMax', 'BwdPacketLengthMin', 'BwdPacketLengthMean', 'BwdPacketLengthStd',
    'FlowIATMean', 'FlowIATStd', 'FlowIATMax', 'FlowIATMin', 'FwdIATTotal', 'FwdIATMean', 'FwdIATStd',
    'FwdIATMax', 'FwdIATMin', 'BwdIATTotal', 'BwdIATMean', 'BwdIATStd', 'BwdIATMax', 'BwdIATMin', 'FwdPSHFlags',
    'FwdPackets/s', 'PacketLengthMax', 'PacketLengthMean', 'PacketLengthStd', 'PacketLengthVariance', 'FINFlagCount',
    'SYNFlagCount', 'PSHFlagCount', 'ACKFlagCount', 'URGFlagCount', 'AveragePacketSize', 'BwdSegmentSizeAvg',
    'FWDInitWinBytes', 'BwdInitWinBytes', 'ActiveMin', 'IdleMean', 'IdleStd', 'IdleMax', 'IdleMin'
])

# Global variables for state management
flow_count = 0
flow_df = pd.DataFrame(columns=cols)
src_ip_dict = {}
current_flows = {}
FlowTimeout = 600

# Load ML models and scalers
print("Loading machine learning models...")
ae_scaler = joblib.load("models/preprocess_pipeline_AE_39ft.save")
ae_model = keras.models.load_model('models/autoencoder_39ft.hdf5', compile=False)
with open('models/model.pkl', 'rb') as f_model:
    classifier = pickle.load(f_model)
with open('models/explainer', 'rb') as f_explainer:
    explainer = dill.load(f_explainer)
predict_fn_rf = lambda x: classifier.predict_proba(x).astype(float)
print("Models loaded successfully.")

# def classify(features):
#     global flow_count, flow_df, src_ip_dict
    
#     print(f"Classifying flow #{flow_count + 1}...")

#     # Separate numerical features from flow metadata
#     record = features.copy()
#     feature_string = [str(i) for i in features[39:]]
#     features_numeric = [np.nan if x in [np.inf, -np.inf] else float(x) for x in features[:39]]

#     # Handle NaN values early
#     if np.isnan(features_numeric).any():
#         print("Flow contains NaN or Inf values. Skipping classification.")
#         return

#     # Update source IP counts for the chart
#     src_ip = feature_string[0]
#     src_ip_dict[src_ip] = src_ip_dict.get(src_ip, 0) + 1

#     # Enrich IP addresses with country flags
#     enriched_ips = []
#     for ip in [feature_string[0], feature_string[2]]: # Source and Destination IPs
#         country = ipInfo(ip)
#         if country == 'LAN':
#             img = ' <img src="static/images/lan.gif" height="11px" style="margin-bottom: 0px" title="LAN">'
#         elif country:
#             img = f' <img src="static/images/blank.gif" class="flag flag-{country.lower()}" title="{country}">'
#         else:
#             img = ' <img src="static/images/blank.gif" class="flag flag-unknown" title="UNKNOWN">'
#         enriched_ips.append(ip + img)
    
#     feature_string[0] = enriched_ips[0]
#     feature_string[2] = enriched_ips[1]

#     # Make prediction
#     result = classifier.predict([features_numeric])
#     proba = predict_fn_rf([features_numeric])
#     proba_val = proba[0].max()
#     proba_risk = sum(list(proba[0, 1:]))

#     # --- FIX 1: Corrected the if/elif logic for risk assessment ---
#     # The original code used multiple `if` statements, which caused the risk to be incorrectly overwritten.
#     if proba_risk > 0.8:
#         risk = ["<p style=\"color:red;\">Very High</p>"]
#     elif proba_risk > 0.6:
#         risk = ["<p style=\"color:orangered;\">High</p>"]
#     elif proba_risk > 0.4:
#         risk = ["<p style=\"color:orange;\">Medium</p>"]
#     elif proba_risk > 0.2:
#         risk = ["<p style=\"color:green;\">Low</p>"]
#     else:
#         risk = ["<p style=\"color:limegreen;\">Minimal</p>"]

#     classification = [str(result[0])]
    
#     if classification[0] != 'Benign':
#         print(f"Malicious flow detected: {feature_string} -> {classification} with probability {proba_val:.2f}")

#     # Log to CSV files and update DataFrame
#     flow_count += 1
#     w.writerow([f'Flow #{flow_count}'])
#     w.writerow(['Flow info:'] + feature_string)
#     w.writerow(['Flow features:'] + features_numeric)
#     w.writerow(['Prediction:'] + classification + [f'{proba_val:.2f}'])
#     w.writerow(['-' * 100])
    
#     w2.writerow([f'Flow #{flow_count}'])
#     w2.writerow(['Flow info:'] + features_numeric)
#     w2.writerow(['-' * 100])

#     flow_df.loc[len(flow_df)] = [flow_count] + record + classification + [proba_val] + risk

#     # --- FIX 2: More efficient data preparation for the chart ---
#     # Instead of creating a DataFrame and converting to JSON, build the list of dicts directly.
#     ip_list = [{'SourceIP': k, 'count': v} for k, v in src_ip_dict.items()]
    
#     # Prepare data payload for the front end
#     result_payload = [flow_count] + feature_string + classification + [f"{proba_val:.2f}"] + risk
    
#     # Emit the result to the connected clients
#     socketio.emit('newresult', {'result': result_payload, "ips": ip_list}, namespace='/test')
#     print(f"Emitted flow #{flow_count} to front end.")
def classify(features):
    global flow_count, flow_df, src_ip_dict
    
    print(f"Classifying flow #{flow_count + 1}...")
    record = features.copy()
    feature_string = [str(i) for i in features[39:]]
    features_numeric = [np.nan if x in [np.inf, -np.inf] else float(x) for x in features[:39]]

    if np.isnan(features_numeric).any():
        print("Flow contains NaN or Inf values. Skipping classification.")
        return

    src_ip = feature_string[0]
    src_ip_dict[src_ip] = src_ip_dict.get(src_ip, 0) + 1
    enriched_ips = []
    for ip in [feature_string[0], feature_string[2]]:
        country = ipInfo(ip)
        if country == 'LAN':
            img = ' <img src="static/images/lan.gif" height="11px" style="margin-bottom: 0px" title="LAN">'
        elif country:
            img = f' <img src="static/images/blank.gif" class="flag flag-{country.lower()}" title="{country}">'
        else:
            img = ' <img src="static/images/blank.gif" class="flag flag-unknown" title="UNKNOWN">'
        enriched_ips.append(ip + img)
    
    feature_string[0] = enriched_ips[0]
    feature_string[2] = enriched_ips[1]

    result = classifier.predict([features_numeric])
    proba = predict_fn_rf([features_numeric])
    proba_val = proba[0].max()
    proba_risk = sum(list(proba[0, 1:]))

    # Using the simplified string assignment
    if proba_risk > 0.8: risk = "<p style=\"color:red;\">Very High</p>"
    elif proba_risk > 0.6: risk = "<p style=\"color:orangered;\">High</p>"
    elif proba_risk > 0.4: risk = "<p style=\"color:orange;\">Medium</p>"
    elif proba_risk > 0.2: risk = "<p style=\"color:green;\">Low</p>"
    else: risk = "<p style=\"color:limegreen;\">Minimal</p>"

    classification = str(result[0])
    
    flow_count += 1
    # Note: the risk variable for the dataframe needs to be a list/array-like
    flow_df.loc[len(flow_df)] = [flow_count] + record + [classification] + [proba_val] + [risk]

    ip_list = [{'SourceIP': k, 'count': v} for k, v in src_ip_dict.items()]
    result_payload = [flow_count] + feature_string + [classification] + [f"{proba_val:.2f}"] + [risk]
    socketio.emit('newresult', {'result': result_payload, "ips": ip_list}, namespace='/test')
    print(f"Emitted flow #{flow_count} to front end.")

def newPacket(p):
    """Callback function for scapy's sniff(). Processes each captured packet."""
    try:
        # This check ensures we are only processing IP packets with a TCP/UDP layer
        if not p.haslayer('IP') or not (p.haslayer('TCP') or p.haslayer('UDP')):
            return

        print(".", end="", flush=True) # Print a dot for each packet received to show activity

        packet = PacketInfo()
        # ... (all packet.set* calls are assumed correct) ...
        packet.setDest(p)
        packet.setSrc(p)
        packet.setSrcPort(p)
        packet.setDestPort(p)
        packet.setProtocol(p)
        packet.setTimestamp(p)
        packet.setPSHFlag(p)
        packet.setFINFlag(p)
        packet.setSYNFlag(p)
        packet.setACKFlag(p)
        packet.setURGFlag(p)
        packet.setRSTFlag(p)
        packet.setPayloadBytes(p)
        packet.setHeaderBytes(p)
        packet.setPacketSize(p)
        packet.setWinBytes(p)
        packet.setFwdID()
        packet.setBwdID()

        flow_key = None
        direction = None

        if packet.getFwdID() in current_flows:
            flow_key = packet.getFwdID()
            direction = 'fwd'
        elif packet.getBwdID() in current_flows:
            flow_key = packet.getBwdID()
            direction = 'bwd'
        else:
            # Create a new flow
            flow = Flow(packet)
            current_flows[packet.getFwdID()] = flow
            return

        # Update existing flow
        flow = current_flows[flow_key]
        
        # Check for timeout or termination flags
        is_terminated = False
        if (packet.getTimestamp() - flow.getFlowLastSeen()) > FlowTimeout:
            print(f"\nFlow {flow_key} timed out.")
            is_terminated = True
        elif packet.getFINFlag() or packet.getRSTFlag():
            print(f"\nFlow {flow_key} terminated by FIN/RST flag.")
            flow.new(packet, direction) # Add the final packet before classifying
            is_terminated = True
        
        if is_terminated:
            classify(flow.terminated())
            del current_flows[flow_key]
        else:
            flow.new(packet, direction)

    except Exception as e:
        print(f"\nError processing packet: {e}")
        traceback.print_exc()

def snif_and_detect():
    """The main sniffing loop running in a background thread."""
    # --- FIX 3: Removed the redundant and blocking `while` loop ---
    # `sniff()` is a blocking call that loops internally. Wrapping it in another
    # loop prevents the program from ever exiting or handling cleanup gracefully.
    print("\n--- Begin Sniffing --- (This may require administrator/root privileges)")
    # Using `store=0` is more memory efficient for live capture
    sniff(prn=newPacket, store=0, stop_filter=lambda p: thread_stop_event.is_set())

    # This part will run only when sniffing stops
    print("\n--- Sniffing stopped. Classifying remaining flows... ---")
    for f in list(current_flows.values()):
        classify(f.terminated())

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/flow-detail')
def flow_detail():
    flow_id = request.args.get('flow_id', default=-1, type=int)
    if flow_id == -1:
        return "Error: No flow_id specified.", 400

    try:
        flow = flow_df.loc[flow_df['FlowID'] == flow_id]
        if flow.empty:
            return f"Error: Flow with ID {flow_id} not found.", 404

        X = [flow.values[0, 1:40].astype(float)]
        risk = flow['Risk'].values[0]

        # LIME explanation
        exp = explainer.explain_instance(np.array(X[0]), predict_fn_rf, num_features=6, top_labels=1)
        
        # Autoencoder error analysis
        X_transformed = ae_scaler.transform(X)
        reconstruct = ae_model.predict(X_transformed)
        err = (reconstruct - X_transformed)[0]
        abs_err = np.abs(err)

        # Get top 5 features with highest error
        ind_n_abs_largest = np.argsort(abs_err)[-5:]
        col_n_largest = ae_features[ind_n_abs_largest]
        err_n_largest = err[ind_n_abs_largest]

        # --- FIX 4: Corrected the Plotly data preparation ---
        # The original code had incorrect indexing (`[0]`) which would fail.
        # This now correctly uses the arrays of feature names and error values.
        plot_div = plotly.offline.plot({
            "data": [
                plotly.graph_objs.Bar(x=col_n_largest.tolist(), y=err_n_largest.tolist())
            ],
            "layout": plotly.graph_objs.Layout(title="Top 5 Features by Reconstruction Error")
        }, include_plotlyjs=False, output_type='div')

        # Transpose the DataFrame for better readability on the detail page
        flow_table = flow.drop(columns=['Risk']).transpose()

        return render_template(
            'detail.html',
            tables=[flow_table.to_html(classes='table table-bordered table-striped', header=False)],
            exp=exp.as_html(),
            ae_plot=plot_div,
            risk=f"Risk Assessment: {risk}"
        )
    except Exception as e:
        print(f"Error generating detail page for flow_id {flow_id}: {e}")
        traceback.print_exc()
        return "An error occurred while generating the flow details.", 500

@socketio.on('connect', namespace='/test')
def test_connect():
    global thread
    print('Client connected')
    if not thread.is_alive():
        print("Starting sniffing thread...")
        thread = socketio.start_background_task(snif_and_detect)

@socketio.on('disconnect', namespace='/test')
def test_disconnect():
    print('Client disconnected')

if __name__ == '__main__':
    socketio.run(app)