#!/usr/bin/env python3

""" Security Pi - Network Dashboard
 Description: a Flask web dashboard to display
              network scan results and alerts
"""

from flask import Flask, render_template_string
import datetime
import os

app = Flask(__name__)

# File paths for log files
SCAN_LOG = '/home/pi_admin/network_monitor/scan.log'
ALERT_LOG = '/home/pi_admin/network_monitor/alerts.log'

def read_log(filepath):
    # Read log file and return contents
    if os.path.exists(filepath):
        with open(filepath, 'r') as f:
            return f.readlines()
    return []

def get_alerts():
    # Return list of alerts from alerts log
    lines = read_log(ALERT_LOG)
    return [line.strip() for line in lines if '[ALERT]' in line]

def get_last_scan():
    # Return the most recent scan result, excluding separator lines
    lines = read_log(SCAN_LOG)
    last_scan = []
    for line in reversed(lines):
        if '=' * 10 in line and last_scan:
            break
        if '=' * 10 not in line and line.strip():
            last_scan.insert(0, line.strip())
    return last_scan

# HTML template for the dashboard
TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>Security Pi - Network Dashboard</title>
    <meta http-equiv="refresh" content="30">
    <style>
        body {
            font-family: monospace;
            background: #0f1f17;
            color: #e8f5ee;
            padding: 20px;
            max-width: 900px;
            margin: 0 auto;
        }
        h1 {
            color: #95DE64;
            border-bottom: 2px solid #248C54;
            padding-bottom: 10px;
        }
        h2 {
            color: #95DE64;
            margin-top: 30px;
        }
        .box {
            background: #1a2e22;
            border: 1px solid #248C54;
            padding: 15px;
            margin: 10px 0;
            border-radius: 4px;
        }
        .alert { color: #ff6b6b; }
        .clear { color: #95DE64; }
        .timestamp {
            color: #89618E;
            font-size: 0.9em;
        }
        p { color: #e8f5ee; }
    </style>
</head>
<body>
    <h1>Security Pi - Network Dashboard</h1>
    <p class="timestamp">Last updated: {{ timestamp }} | Auto-refreshes every 30 seconds</p>

    <h2>Latest Scan</h2>
    <div class="box">
        {% for line in last_scan %}
            <p>{{ line }}</p>
        {% endfor %}
    </div>

    <h2>Alerts {{ alert_count }}</h2>
    <div class="box">
        {% if alerts %}
            {% for alert in alerts %}
                <p class="alert">{{ alert }}</p>
            {% endfor %}
        {% else %}
            <p class="clear">No alerts detected.</p>
        {% endif %}
    </div>
</body>
</html>
'''

@app.route('/')
def dashboard():
    # Serve the dashboard page
    return render_template_string(TEMPLATE,
        timestamp=datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        last_scan=get_last_scan(),
        alerts=get_alerts(),
        alert_count=f"({len(get_alerts())})"
    )

if __name__ == '__main__':
    # Run Flask on all network interfaces so Mac can access it
    app.run(host='0.0.0.0', port=5000, debug=False)
