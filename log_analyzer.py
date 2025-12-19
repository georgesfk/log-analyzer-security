#!/usr/bin/env python3
"""
Log Analyzer Security Tool
A Python-based security log analyzer for detecting brute-force attacks.

This tool analyzes SSH and web server logs to identify potential security threats
like brute-force attacks on authentication systems.

Author: BLACKBOXAI
Version: 1.0.0
"""

import argparse
import csv
import re
import sys
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import colorama
import requests
import yaml

# Initialize colorama for cross-platform colored output
colorama.init(autoreset=True)

class LogAnalyzer:
    """
    Main class for log analysis and security threat detection.

    This class handles loading configuration, parsing logs, detecting patterns,
    and generating alerts based on configurable rules.
    """

    def __init__(self, config_path: str = 'config.yaml'):
        """
        Initialize the LogAnalyzer with configuration.

        Args:
            config_path: Path to the YAML configuration file
        """
        self.config = self.load_config(config_path)
        self.alerts = []
        self.stats = defaultdict(int)

    def load_config(self, config_path: str) -> Dict:
        """
        Load configuration from YAML file.

        Args:
            config_path: Path to the configuration file

        Returns:
            Dictionary containing configuration settings
        """
        try:
            with open(config_path, 'r') as f:
                return yaml.safe_load(f)
        except FileNotFoundError:
            print(f"❌ Configuration file '{config_path}' not found.")
            sys.exit(1)
        except yaml.YAMLError as e:
            print(f"❌ Error parsing configuration: {e}")
            sys.exit(1)

    def parse_log_line(self, line: str, log_type: str) -> Optional[Dict]:
        """
        Parse a single log line and extract relevant information.

        Args:
            line: Raw log line
            log_type: Type of log ('ssh' or 'web')

        Returns:
            Dictionary with parsed data or None if no match
        """
        rules = self.config.get('rules', {})

        if log_type == 'ssh':
            pattern = rules.get('ssh_bruteforce', {}).get('pattern', '')
            match = re.search(pattern, line)
            if match:
                ip = match.group(1)
                # Extract timestamp (simplified - in real logs, parse properly)
                timestamp_match = re.search(r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})', line)
                timestamp = timestamp_match.group(1) if timestamp_match else datetime.now().strftime('%b %d %H:%M:%S')
                return {
                    'ip': ip,
                    'timestamp': timestamp,
                    'type': 'ssh_bruteforce',
                    'user': re.search(r'for (\w+)', line).group(1) if re.search(r'for (\w+)', line) else 'unknown'
                }

        elif log_type == 'web':
            pattern = rules.get('web_bruteforce', {}).get('pattern', '')
            match = re.search(pattern, line)
            if match:
                ip = match.group(1)
                timestamp_match = re.search(r'\[([^\]]+)\]', line)
                timestamp = timestamp_match.group(1) if timestamp_match else datetime.now().strftime('%d/%b/%Y:%H:%M:%S')
                return {
                    'ip': ip,
                    'timestamp': timestamp,
                    'type': 'web_bruteforce',
                    'target': '/wp-login.php'  # Simplified
                }

        return None

    def detect_bruteforce(self, log_data: List[Dict], log_type: str) -> List[Dict]:
        """
        Detect brute-force attacks based on configured thresholds.

        Args:
            log_data: List of parsed log entries
            log_type: Type of log being analyzed

        Returns:
            List of detected alerts
        """
        alerts = []
        rule = self.config['rules'].get(f'{log_type}_bruteforce', {})
        threshold = rule.get('threshold', 5)
        window_seconds = rule.get('window', 300)

        # Group attempts by IP
        ip_attempts = defaultdict(list)

        for entry in log_data:
            ip_attempts[entry['ip']].append(entry)

        for ip, attempts in ip_attempts.items():
            if len(attempts) >= threshold:
                # Check if attempts are within the time window
                timestamps = [datetime.strptime(att['timestamp'], '%b %d %H:%M:%S') for att in attempts]
                timestamps.sort()
                time_span = timestamps[-1] - timestamps[0]

                if time_span.total_seconds() <= window_seconds:
                    alert = {
                        'ip': ip,
                        'type': attempts[0]['type'],
                        'attempts': len(attempts),
                        'time_span': int(time_span.total_seconds()),
                        'first_attempt': timestamps[0].strftime('%H:%M:%S'),
                        'users': list(set(att.get('user', 'unknown') for att in attempts)) if log_type == 'ssh' else None,
                        'target': attempts[0].get('target') if log_type == 'web' else None
                    }
                    alerts.append(alert)

        return alerts

    def analyze_file(self, file_path: str, log_type: str = 'auto') -> List[Dict]:
        """
        Analyze a log file for security threats.

        Args:
            file_path: Path to the log file
            log_type: Type of log ('ssh', 'web', or 'auto')

        Returns:
            List of detected alerts
        """
        if log_type == 'auto':
            # Simple auto-detection based on filename
            if 'auth' in file_path.lower():
                log_type = 'ssh'
            elif 'access' in file_path.lower():
                log_type = 'web'
            else:
                print("⚠️  Could not auto-detect log type. Please specify --type.")
                return []

        try:
            with open(file_path, 'r') as f:
                lines = f.readlines()
        except FileNotFoundError:
            print(f"❌ Log file '{file_path}' not found.")
            return []

        parsed_data = []
        for line in lines:
            parsed = self.parse_log_line(line, log_type)
            if parsed:
                parsed_data.append(parsed)

        alerts = self.detect_bruteforce(parsed_data, log_type)
        self.alerts.extend(alerts)

        return alerts

    def export_alerts(self, format_type: str = 'csv', output_file: str = 'alerts/alerts.csv'):
        """
        Export detected alerts to a file.

        Args:
            format_type: Export format ('csv' or 'json')
            output_file: Output file path
        """
        if not self.alerts:
            print("ℹ️  No alerts to export.")
            return

        Path(output_file).parent.mkdir(parents=True, exist_ok=True)

        if format_type == 'csv':
            with open(output_file, 'w', newline='') as csvfile:
                fieldnames = ['ip', 'type', 'attempts', 'time_span', 'first_attempt', 'users', 'target']
                writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                writer.writeheader()
                for alert in self.alerts:
                    writer.writerow(alert)
        elif format_type == 'json':
            import json
            with open(output_file.replace('.csv', '.json'), 'w') as jsonfile:
                json.dump(self.alerts, jsonfile, indent=2)

        print(f"✅ Alerts exported to {output_file}")

    def send_slack_notification(self, webhook_url: str, alerts: List[Dict]):
        """
        Send alerts to Slack via webhook.

        Args:
            webhook_url: Slack webhook URL
            alerts: List of alerts to send
        """
        if not alerts:
            return

        message = {
            "text": f"🚨 Security Alert: {len(alerts)} brute-force attempts detected",
            "attachments": [
                {
                    "color": "danger",
                    "fields": [
                        {"title": "IP", "value": alert['ip'], "short": True},
                        {"title": "Type", "value": alert['type'], "short": True},
                        {"title": "Attempts", "value": str(alert['attempts']), "short": True}
                    ]
                } for alert in alerts[:5]  # Limit to 5 alerts
            ]
        }

        try:
            response = requests.post(webhook_url, json=message)
            if response.status_code == 200:
                print("✅ Slack notification sent.")
            else:
                print(f"❌ Failed to send Slack notification: {response.status_code}")
        except Exception as e:
            print(f"❌ Error sending Slack notification: {e}")

    def print_alerts(self, alerts: List[Dict]):
        """
        Print alerts to console with colored output.

        Args:
            alerts: List of alerts to display
        """
        if not alerts:
            print("✅ No security threats detected.")
            return

        print(f"\n🚨 ALERTES DÉTECTÉES ({len(alerts)})\n")
        print("=" * 50)

        for i, alert in enumerate(alerts, 1):
            print(f"[{i}] IP : {alert['ip']}")
            if alert['type'] == 'ssh_bruteforce':
                print(f"    📍 SSH Bruteforce : {alert['attempts']} tentatives en {alert['time_span']}s")
                if alert.get('users'):
                    print(f"    👤 Utilisateurs testés : {', '.join(alert['users'])}")
                print(f"    ⏰ Première tentative : {alert['first_attempt']}")
                print(f"    🛡️  Recommandation : iptables -A INPUT -s {alert['ip']} -j DROP")
            elif alert['type'] == 'web_bruteforce':
                print(f"    🌐 Web Bruteforce : {alert['attempts']} tentatives en {alert['time_span']}s")
                if alert.get('target'):
                    print(f"    🎯 Cible : {alert['target']}")
            print()

    def run_realtime(self, file_path: str, log_type: str):
        """
        Run real-time monitoring of a log file.

        Args:
            file_path: Path to the log file to monitor
            log_type: Type of log
        """
        print(f"🔍 Monitoring {file_path} in real-time...")
        print("Press Ctrl+C to stop.")

        try:
            import subprocess
            process = subprocess.Popen(['tail', '-f', file_path], stdout=subprocess.PIPE, text=True)

            while True:
                line = process.stdout.readline()
                if line:
                    parsed = self.parse_log_line(line, log_type)
                    if parsed:
                        # Check for immediate alerts (simplified)
                        print(f"⚠️  Suspicious activity detected: {parsed['ip']} - {parsed['type']}")

        except KeyboardInterrupt:
            print("\n🛑 Real-time monitoring stopped.")
        except FileNotFoundError:
            print(f"❌ File '{file_path}' not found or 'tail' command not available.")

def main():
    """Main entry point for the CLI application."""
    parser = argparse.ArgumentParser(
        description="🔍 Log Analyzer Security - Detect brute-force attacks in logs",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python log_analyzer.py --file /var/log/auth.log --type ssh
  python log_analyzer.py --file examples/sample_access.log --type web --export csv
  python log_analyzer.py --file /var/log/auth.log --realtime --type ssh
"""
    )

    parser.add_argument('--file', '-f', required=True, help='Log file to analyze')
    parser.add_argument('--type', '-t', choices=['ssh', 'web', 'auto'], default='auto',
                       help='Type of log (default: auto-detect)')
    parser.add_argument('--config', '-c', default='config.yaml',
                       help='Configuration file (default: config.yaml)')
    parser.add_argument('--export', '-e', choices=['csv', 'json'],
                       help='Export alerts to file')
    parser.add_argument('--realtime', '-r', action='store_true',
                       help='Real-time monitoring mode')
    parser.add_argument('--simulate', '-s', action='store_true',
                       help='Simulation mode (no real actions)')
    parser.add_argument('--slack', help='Slack webhook URL for notifications')

    args = parser.parse_args()

    # Initialize analyzer
    analyzer = LogAnalyzer(args.config)

    if args.simulate:
        print("🎭 Simulation mode enabled - no real actions will be taken.")

    if args.realtime:
        analyzer.run_realtime(args.file, args.type)
    else:
        print(f"🔍 Analyzing {args.file}")
        rule = analyzer.config['rules'].get(f'{args.type}_bruteforce', {})
        print(f"⏱️  Window: {rule.get('window', 300)}s | Threshold: {rule.get('threshold', 5)} attempts")
        print("=" * 50)

        alerts = analyzer.analyze_file(args.file, args.type)
        analyzer.print_alerts(alerts)

        if args.export:
            analyzer.export_alerts(args.export)

        if args.slack and alerts:
            analyzer.send_slack_notification(args.slack, alerts)

if __name__ == '__main__':
    main()
