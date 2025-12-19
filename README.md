# 🔍 Log Analyzer Security

A professional Python-based security log analyzer for detecting brute-force attacks in SSH and web server logs. Perfect for cybersecurity portfolios and SOC analyst interviews.

## 📋 Features

### 🔍 **Multi-Log Analysis**
- **SSH Authentication Logs**: Detect failed login attempts from `/var/log/auth.log`
- **Web Server Logs**: Analyze Apache/Nginx access logs for brute-force on login endpoints
- **Auto-Detection**: Automatically identify log types based on filename

### 🚨 **Intelligent Detection**
- Configurable detection rules via YAML
- Time-window based analysis (e.g., 5 attempts in 5 minutes)
- IP-based grouping and correlation
- Support for multiple attack patterns

### 📊 **Alert System**
- **Console Output**: Color-coded alerts with emojis (✅/⚠️/🚨)
- **CSV Export**: Historical alert storage
- **Slack Integration**: Real-time notifications (optional)
- **Recommendations**: Automatic mitigation suggestions

### 💻 **Professional CLI**
```bash
python log_analyzer.py --help

Options:
  --file FILE              Log file to analyze
  --type {ssh,web,auto}    Log type (default: auto-detect)
  --realtime               Real-time monitoring with tail -f
  --export {csv,json}      Export format
  --config FILE            Custom config file
  --simulate               Simulation mode
  --slack URL              Slack webhook for notifications
```

## 🚀 Quick Start

### Installation
```bash
# Clone or download the project
cd log-analyzer-security

# Install dependencies
pip install -r requirements.txt

# Make script executable (optional)
chmod +x log_analyzer.py
```

### Basic Usage
```bash
# Analyze SSH logs
python log_analyzer.py --file /var/log/auth.log --type ssh

# Analyze web logs with export
python log_analyzer.py --file /var/log/apache2/access.log --type web --export csv

# Real-time monitoring
python log_analyzer.py --file /var/log/auth.log --realtime --type ssh
```

### Sample Output
```
🔍 Analyzing /var/log/auth.log
⏱️  Window: 300s | Threshold: 5 attempts
═══════════════════════════════════════════

🚨 ALERTES DÉTECTÉES (3)

[1] IP : 192.168.1.105
    📍 SSH Bruteforce : 12 tentatives en 120s
    👤 Utilisateurs testés : root, admin, test
    ⏰ Première tentative : 14:32:11
    🛡️  Recommandation : iptables -A INPUT -s 192.168.1.105 -j DROP

[2] IP : 203.0.113.42
    🌐 Web Bruteforce : 8 tentatives en 60s
    🎯 Cible : /wp-login.php
    📅 Date : 2024-01-15
```

## ⚙️ Configuration

Edit `config.yaml` to customize detection rules:

```yaml
rules:
  ssh_bruteforce:
    pattern: 'Failed password for .* from (\d+\.\d+\.\d+\.\d+)'
    threshold: 5      # Number of attempts
    window: 300       # Time window in seconds
    action: 'alert'   # alert, block, or ignore

  web_bruteforce:
    pattern: 'POST .*wp-login\.php.* (\d+\.\d+\.\d+\.\d+)'
    threshold: 3
    window: 60
    action: 'alert'
```

## 📁 Project Structure

```
log-analyzer-security/
│
├── log_analyzer.py       # Main application
├── config.yaml          # Detection rules & thresholds
├── requirements.txt     # Python dependencies
├── README.md           # This documentation
│
├── examples/
│   ├── sample_auth.log      # SSH log examples
│   └── sample_access.log    # Web log examples
│
├── alerts/
│   └── alerts.csv          # Alert history
│
└── tests/
    └── test_analyzer.py    # Unit tests
```

## 🧪 Testing

Run the included unit tests:
```bash
python -m pytest tests/
# or
python tests/test_analyzer.py
```

Test with sample logs:
```bash
python log_analyzer.py --file examples/sample_auth.log --type ssh
python log_analyzer.py --file examples/sample_access.log --type web
```

## 🔧 Advanced Features

### Real-Time Monitoring
Monitor logs in real-time using `tail -f`:
```bash
python log_analyzer.py --file /var/log/auth.log --realtime --type ssh
```

### Slack Notifications
Set up Slack webhooks for alerts:
```bash
python log_analyzer.py --file /var/log/auth.log --slack https://hooks.slack.com/... --type ssh
```

### Custom Configuration
Use different config files:
```bash
python log_analyzer.py --file logs/custom.log --config custom_config.yaml --type ssh
```

## 🎓 Educational Value

This project demonstrates:

### **Security Concepts**
- Brute-force attack patterns
- Log analysis techniques
- Threat detection algorithms
- Incident response procedures

### **Python Skills**
- Object-oriented programming
- Regular expressions
- CLI application development
- File I/O and data processing
- Error handling and logging

### **DevOps/Cybersecurity**
- Configuration management (YAML)
- Automated monitoring
- Alert systems and notifications
- Security tool development

## 💼 Interview Preparation

### Common SOC Analyst Questions

**Q: How would you detect a brute-force attack in logs?**
- Show the detection algorithm and regex patterns
- Explain threshold and time-window logic

**Q: What are the limitations of log-based detection?**
- Time delays, log rotation, encrypted traffic
- False positives from legitimate traffic

**Q: How to handle large log files?**
- Streaming processing, database storage
- Parallel processing for multiple files

**Q: Security considerations for the tool itself?**
- Input validation, secure config handling
- No sensitive data logging

## 🔄 Future Enhancements

- [ ] Web dashboard with Flask
- [ ] Database storage for historical analysis
- [ ] Machine learning for anomaly detection
- [ ] Multi-threading for large files
- [ ] Docker containerization
- [ ] REST API for integration

## 📄 License

This project is open-source and available under the MIT License.

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure all tests pass
5. Submit a pull request

## 📞 Support

For questions or issues:
- Check the configuration file
- Review sample logs for format compatibility
- Run tests to verify installation

---

**Built with ❤️ for cybersecurity education and professional development**
