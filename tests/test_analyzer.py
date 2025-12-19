#!/usr/bin/env python3
"""
Unit tests for Log Analyzer Security Tool

This module contains comprehensive unit tests for the log analysis functionality,
ensuring the detection algorithms work correctly and handle edge cases properly.
"""

import unittest
import tempfile
import os
from unittest.mock import patch, MagicMock
from log_analyzer import LogAnalyzer


class TestLogAnalyzer(unittest.TestCase):
    """Test cases for the LogAnalyzer class."""

    def setUp(self):
        """Set up test fixtures before each test method."""
        # Create a temporary config file for testing
        self.config_content = """
rules:
  ssh_bruteforce:
    pattern: 'Failed password for .* from (\d+\.\d+\.\d+\.\d+)'
    threshold: 3
    window: 60
    action: 'alert'
  web_bruteforce:
    pattern: 'POST .*wp-login\.php.* (\d+\.\d+\.\d+\.\d+)'
    threshold: 2
    window: 30
    action: 'alert'
"""
        self.config_file = tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False)
        self.config_file.write(self.config_content)
        self.config_file.close()

        self.analyzer = LogAnalyzer(self.config_file.name)

    def tearDown(self):
        """Clean up test fixtures after each test method."""
        os.unlink(self.config_file.name)

    def test_load_config(self):
        """Test configuration loading from YAML file."""
        config = self.analyzer.load_config(self.config_file.name)
        self.assertIn('rules', config)
        self.assertIn('ssh_bruteforce', config['rules'])
        self.assertEqual(config['rules']['ssh_bruteforce']['threshold'], 3)

    def test_parse_ssh_log_line(self):
        """Test parsing of SSH authentication log lines."""
        line = "Jan 15 14:30:01 server sshd[12345]: Failed password for root from 192.168.1.105 port 22 ssh2"
        result = self.analyzer.parse_log_line(line, 'ssh')

        self.assertIsNotNone(result)
        self.assertEqual(result['ip'], '192.168.1.105')
        self.assertEqual(result['type'], 'ssh_bruteforce')
        self.assertEqual(result['user'], 'root')

    def test_parse_web_log_line(self):
        """Test parsing of web server log lines."""
        line = '203.0.113.42 - - [15/Jan/2024:14:30:15 +0000] "POST /wp-login.php HTTP/1.1" 200 4567'
        result = self.analyzer.parse_log_line(line, 'web')

        self.assertIsNotNone(result)
        self.assertEqual(result['ip'], '203.0.113.42')
        self.assertEqual(result['type'], 'web_bruteforce')
        self.assertEqual(result['target'], '/wp-login.php')

    def test_detect_ssh_bruteforce(self):
        """Test SSH brute-force detection."""
        log_data = [
            {'ip': '192.168.1.105', 'timestamp': 'Jan 15 14:30:01', 'type': 'ssh_bruteforce', 'user': 'root'},
            {'ip': '192.168.1.105', 'timestamp': 'Jan 15 14:30:15', 'type': 'ssh_bruteforce', 'user': 'admin'},
            {'ip': '192.168.1.105', 'timestamp': 'Jan 15 14:30:30', 'type': 'ssh_bruteforce', 'user': 'test'},
            {'ip': '192.168.1.105', 'timestamp': 'Jan 15 14:30:45', 'type': 'ssh_bruteforce', 'user': 'ubuntu'},
        ]

        alerts = self.analyzer.detect_bruteforce(log_data, 'ssh')

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]['ip'], '192.168.1.105')
        self.assertEqual(alerts[0]['attempts'], 4)
        self.assertIn('root', alerts[0]['users'])
        self.assertIn('admin', alerts[0]['users'])

    def test_detect_web_bruteforce(self):
        """Test web brute-force detection."""
        log_data = [
            {'ip': '203.0.113.42', 'timestamp': '15/Jan/2024:14:30:15', 'type': 'web_bruteforce', 'target': '/wp-login.php'},
            {'ip': '203.0.113.42', 'timestamp': '15/Jan/2024:14:30:30', 'type': 'web_bruteforce', 'target': '/wp-login.php'},
            {'ip': '203.0.113.42', 'timestamp': '15/Jan/2024:14:30:45', 'type': 'web_bruteforce', 'target': '/wp-login.php'},
        ]

        alerts = self.analyzer.detect_bruteforce(log_data, 'web')

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]['ip'], '203.0.113.42')
        self.assertEqual(alerts[0]['attempts'], 3)
        self.assertEqual(alerts[0]['target'], '/wp-login.php')

    def test_no_bruteforce_detected(self):
        """Test that no alerts are generated when threshold is not met."""
        log_data = [
            {'ip': '192.168.1.105', 'timestamp': 'Jan 15 14:30:01', 'type': 'ssh_bruteforce', 'user': 'root'},
            {'ip': '192.168.1.105', 'timestamp': 'Jan 15 14:30:15', 'type': 'ssh_bruteforce', 'user': 'admin'},
        ]

        alerts = self.analyzer.detect_bruteforce(log_data, 'ssh')
        self.assertEqual(len(alerts), 0)

    def test_analyze_file_auto_detection(self):
        """Test automatic log type detection."""
        # Create temporary SSH log file
        ssh_content = """Jan 15 14:30:01 server sshd[12345]: Failed password for root from 192.168.1.105 port 22 ssh2
Jan 15 14:30:15 server sshd[12346]: Failed password for admin from 192.168.1.105 port 22 ssh2
Jan 15 14:30:30 server sshd[12347]: Failed password for test from 192.168.1.105 port 22 ssh2
Jan 15 14:30:45 server sshd[12348]: Failed password for ubuntu from 192.168.1.105 port 22 ssh2"""

        with tempfile.NamedTemporaryFile(mode='w', suffix='_auth.log', delete=False) as f:
            f.write(ssh_content)
            temp_file = f.name

        try:
            alerts = self.analyzer.analyze_file(temp_file, 'auto')
            self.assertEqual(len(alerts), 1)
            self.assertEqual(alerts[0]['ip'], '192.168.1.105')
        finally:
            os.unlink(temp_file)

    def test_export_alerts_csv(self):
        """Test CSV export functionality."""
        # Add some test alerts
        self.analyzer.alerts = [
            {
                'ip': '192.168.1.105',
                'type': 'ssh_bruteforce',
                'attempts': 5,
                'time_span': 120,
                'first_attempt': '14:30:01',
                'users': ['root', 'admin'],
                'target': None
            }
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            output_file = os.path.join(temp_dir, 'test_alerts.csv')
            self.analyzer.export_alerts('csv', output_file)

            self.assertTrue(os.path.exists(output_file))

            # Verify CSV content
            with open(output_file, 'r') as f:
                content = f.read()
                self.assertIn('192.168.1.105', content)
                self.assertIn('ssh_bruteforce', content)
                self.assertIn('root,admin', content)

    @patch('requests.post')
    def test_slack_notification(self, mock_post):
        """Test Slack notification functionality."""
        mock_post.return_value.status_code = 200

        alerts = [
            {
                'ip': '192.168.1.105',
                'type': 'ssh_bruteforce',
                'attempts': 5,
                'time_span': 120,
                'first_attempt': '14:30:01',
                'users': ['root', 'admin'],
                'target': None
            }
        ]

        self.analyzer.send_slack_notification('https://hooks.slack.com/test', alerts)

        # Verify that requests.post was called
        mock_post.assert_called_once()
        call_args = mock_post.call_args
        self.assertEqual(call_args[0][0], 'https://hooks.slack.com/test')

        # Verify the payload structure
        payload = call_args[0][1]
        self.assertIn('text', payload)
        self.assertIn('🚨 Security Alert', payload['text'])

    def test_file_not_found(self):
        """Test handling of non-existent log files."""
        alerts = self.analyzer.analyze_file('/nonexistent/file.log')
        self.assertEqual(len(alerts), 0)

    def test_invalid_config(self):
        """Test handling of invalid configuration files."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
            f.write("invalid: yaml: content: [\n")  # Invalid YAML
            invalid_config = f.name

        try:
            with self.assertRaises(SystemExit):
                LogAnalyzer(invalid_config)
        finally:
            os.unlink(invalid_config)


if __name__ == '__main__':
    unittest.main()
