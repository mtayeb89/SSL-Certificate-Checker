# SSL Certificate Checker 🔐
A Python tool to monitor SSL/TLS certificate expiration dates and security details to prevent outages and maintain security compliance. Get notified before your certificates expire!

## 🌟 Features

- **Certificate Expiration Monitoring**: Check SSL certificate expiration dates
- **Multiple Status Levels**: VALID, WARNING, CRITICAL, EXPIRED, ERROR
- **Configurable Thresholds**: Set custom warning and critical periods
- **Batch Checking**: Check multiple domains at once
- **Detailed Information**: Get issuer, subject, serial number, and more
- **Certificate Chain**: View complete certificate chain
- **Export Options**: JSON export and text reports
- **Zero Dependencies**: Built with Python standard library only
- **Easy Integration**: Simple API for automation and monitoring

## 📋 Table of Contents

- [Installation](#installation)
- [Quick Start](#quick-start)
- [Usage Examples](#usage-examples)
- [API Reference](#api-reference)
- [Configuration](#configuration)
- [Use Cases](#use-cases)
- [Best Practices](#best-practices)
- [Contributing](#contributing)
- [License](#license)

## 🚀 Installation

### From Source

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/ssl-certificate-checker.git
cd ssl-certificate-checker

# Copy to your project
cp ssl_certificate_checker.py /path/to/your/project/
```

### Direct Download

```bash
wget https://raw.githubusercontent.com/YOUR_USERNAME/ssl-certificate-checker/main/ssl_certificate_checker.py
```

### Requirements

- Python 3.6 or higher
- No external dependencies (uses standard library only)

## ⚡ Quick Start

```python
from ssl_certificate_checker import SSLCertificateChecker

# Initialize checker
checker = SSLCertificateChecker(warning_days=30, critical_days=7)

# Check a single certificate
result = checker.check_certificate('google.com')

# Display results
print(f"Status: {result['status']}")
print(f"Days remaining: {result['days_remaining']}")
print(f"Expiry date: {result['expiry_date']}")
```

## 📚 Usage Examples

### Basic Certificate Check

```python
from ssl_certificate_checker import SSLCertificateChecker

# Create checker instance
checker = SSLCertificateChecker()

# Check a domain
result = checker.check_certificate('github.com')

if result['status'] == 'VALID':
    print(f"✓ Certificate is valid for {result['days_remaining']} days")
elif result['status'] == 'WARNING':
    print(f"⚠ Certificate expires in {result['days_remaining']} days")
elif result['status'] == 'CRITICAL':
    print(f"🚨 Certificate expires in {result['days_remaining']} days!")
elif result['status'] == 'EXPIRED':
    print(f"❌ Certificate has expired!")
else:
    print(f"❌ Error: {result['error']}")
```

### Check Multiple Domains

```python
from ssl_certificate_checker import SSLCertificateChecker

checker = SSLCertificateChecker(warning_days=30, critical_days=7)

# Define domains to check
domains = [
    ('google.com', 443),
    ('github.com', 443),
    ('python.org', 443),
    ('stackoverflow.com', 443)
]

# Check all domains
results = checker.check_multiple_hosts(domains)

# Process results
for result in results:
    status_icon = {
        'VALID': '✓',
        'WARNING': '⚠',
        'CRITICAL': '🚨',
        'EXPIRED': '❌',
        'ERROR': '❌'
    }
    
    icon = status_icon.get(result['status'], '?')
    print(f"{icon} {result['hostname']}: {result['status']}")
    
    if result['status'] != 'ERROR':
        print(f"   Days remaining: {result['days_remaining']}")
```

### Generate Reports

```python
from ssl_certificate_checker import SSLCertificateChecker

checker = SSLCertificateChecker()

# Check domains
domains = [('google.com', 443), ('github.com', 443)]
results = checker.check_multiple_hosts(domains)

# Generate text report
report = checker.generate_report(results)
print(report)

# Export to JSON
checker.export_to_json(results, 'certificate_report.json')
print("Report saved to certificate_report.json")
```

### Automated Monitoring Script

```python
#!/usr/bin/env python3
"""
Daily SSL certificate monitoring script
Run this with cron for automated monitoring
"""

from ssl_certificate_checker import SSLCertificateChecker
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

def send_alert_email(subject, body, to_email):
    """Send email alert"""
    from_email = "monitoring@example.com"
    password = "your_password"
    
    msg = MIMEMultipart()
    msg['From'] = from_email
    msg['To'] = to_email
    msg['Subject'] = subject
    
    msg.attach(MIMEText(body, 'plain'))
    
    try:
        server = smtplib.SMTP('smtp.gmail.com', 587)
        server.starttls()
        server.login(from_email, password)
        server.send_message(msg)
        server.quit()
        print("Alert email sent successfully")
    except Exception as e:
        print(f"Failed to send email: {e}")

def monitor_certificates():
    """Monitor SSL certificates and send alerts"""
    checker = SSLCertificateChecker(warning_days=30, critical_days=7)
    
    # Your critical domains
    domains = [
        ('yourdomain.com', 443),
        ('api.yourdomain.com', 443),
        ('mail.yourdomain.com', 443)
    ]
    
    results = checker.check_multiple_hosts(domains)
    
    # Check for issues
    issues = []
    for result in results:
        if result['status'] in ['WARNING', 'CRITICAL', 'EXPIRED', 'ERROR']:
            issues.append(result)
    
    # Send alert if issues found
    if issues:
        report = checker.generate_report(issues)
        send_alert_email(
            subject="SSL Certificate Alert",
            body=report,
            to_email="admin@example.com"
        )
    
    # Always save report
    checker.export_to_json(results, f'ssl_report_{datetime.now().strftime("%Y%m%d")}.json')

if __name__ == '__main__':
    monitor_certificates()
```

### Integration with Flask

```python
from flask import Flask, jsonify
from ssl_certificate_checker import SSLCertificateChecker

app = Flask(__name__)
checker = SSLCertificateChecker()

@app.route('/check/<hostname>')
def check_certificate(hostname):
    """API endpoint to check SSL certificate"""
    result = checker.check_certificate(hostname)
    return jsonify(result)

@app.route('/check/batch', methods=['POST'])
def check_multiple():
    """Check multiple domains"""
    from flask import request
    
    domains = request.json.get('domains', [])
    hosts = [(d['hostname'], d.get('port', 443)) for d in domains]
    
    results = checker.check_multiple_hosts(hosts)
    return jsonify(results)

@app.route('/health')
def health_check():
    """Health check endpoint"""
    critical_domains = [
        ('yourdomain.com', 443)
    ]
    
    results = checker.check_multiple_hosts(critical_domains)
    
    # Check if any certificates are critical or expired
    has_issues = any(r['status'] in ['CRITICAL', 'EXPIRED'] for r in results)
    
    if has_issues:
        return jsonify({'status': 'unhealthy', 'results': results}), 503
    
    return jsonify({'status': 'healthy', 'results': results}), 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
```

### Command-Line Tool

```python
#!/usr/bin/env python3
"""
Command-line SSL certificate checker
Usage: python ssl_check.py google.com github.com python.org
"""

import sys
from ssl_certificate_checker import SSLCertificateChecker

def main():
    if len(sys.argv) < 2:
        print("Usage: python ssl_check.py <hostname1> <hostname2> ...")
        sys.exit(1)
    
    checker = SSLCertificateChecker(warning_days=30, critical_days=7)
    
    hostnames = sys.argv[1:]
    domains = [(host, 443) for host in hostnames]
    
    results = checker.check_multiple_hosts(domains)
    
    # Print results
    for result in results:
        print(f"\n{'='*60}")
        print(f"Host: {result['hostname']}:{result['port']}")
        print(f"Status: {result['status']}")
        
        if result['status'] != 'ERROR':
            print(f"Days Remaining: {result['days_remaining']}")
            print(f"Expiry Date: {result['expiry_date']}")
            print(f"Issuer: {result['issuer'].get('organizationName', 'N/A')}")
            print(f"Common Name: {result['common_name']}")
            if result['san']:
                print(f"SANs: {', '.join(result['san'])}")
        else:
            print(f"Error: {result['error']}")
    
    print(f"\n{'='*60}\n")
    
    # Exit with error code if any certificates are critical
    if any(r['status'] in ['CRITICAL', 'EXPIRED', 'ERROR'] for r in results):
        sys.exit(1)

if __name__ == '__main__':
    main()
```

## 📖 API Reference

### `SSLCertificateChecker`

#### Constructor

```python
SSLCertificateChecker(timeout=10, warning_days=30, critical_days=7)
```

**Parameters:**
- `timeout` (int): Connection timeout in seconds (default: 10)
- `warning_days` (int): Days before expiration to trigger warning (default: 30)
- `critical_days` (int): Days before expiration to trigger critical alert (default: 7)

#### Methods

##### `check_certificate(hostname, port=443)`

Check SSL certificate for a given hostname.

**Parameters:**
- `hostname` (str): Domain name or IP address
- `port` (int): Port number (default: 443)

**Returns:**
- `dict`: Certificate information

**Example:**
```python
result = checker.check_certificate('google.com', 443)
```

##### `check_multiple_hosts(hosts)`

Check SSL certificates for multiple hosts.

**Parameters:**
- `hosts` (list): List of tuples `[(hostname, port), ...]`

**Returns:**
- `list`: List of certificate check results

**Example:**
```python
hosts = [('google.com', 443), ('github.com', 443)]
results = checker.check_multiple_hosts(hosts)
```

##### `get_certificate_chain(hostname, port=443)`

Get the full certificate chain.

**Parameters:**
- `hostname` (str): Domain name
- `port` (int): Port number (default: 443)

**Returns:**
- `list`: Certificate chain information

##### `export_to_json(results, filename)`

Export results to JSON file.

**Parameters:**
- `results` (list): Check results
- `filename` (str): Output filename

##### `generate_report(results)`

Generate human-readable text report.

**Parameters:**
- `results` (list): Check results

**Returns:**
- `str`: Formatted report

### Return Value Structure

```python
{
    'hostname': 'google.com',
    'port': 443,
    'valid': True,
    'status': 'VALID',  # VALID, WARNING, CRITICAL, EXPIRED, ERROR
    'days_remaining': 45,
    'expiry_date': '2024-12-31',
    'expiry_datetime': '2024-12-31T23:59:59',
    'issue_date': '2024-01-01',
    'issue_datetime': '2024-01-01T00:00:00',
    'issuer': {
        'countryName': 'US',
        'organizationName': 'Google Trust Services',
        'commonName': 'GTS CA 1C3'
    },
    'subject': {
        'countryName': 'US',
        'stateOrProvinceName': 'California',
        'localityName': 'Mountain View',
        'organizationName': 'Google LLC',
        'commonName': '*.google.com'
    },
    'serial_number': '0A1B2C3D4E5F...',
    'version': 3,
    'san': ['*.google.com', 'google.com'],
    'common_name': '*.google.com'
}
```

## ⚙️ Configuration

### Custom Thresholds

```python
# Strict monitoring (15 days warning, 3 days critical)
checker = SSLCertificateChecker(
    warning_days=15,
    critical_days=3,
    timeout=5
)

# Relaxed monitoring (60 days warning, 14 days critical)
checker = SSLCertificateChecker(
    warning_days=60,
    critical_days=14,
    timeout=15
)
```

### Environment Variables

```python
import os

WARNING_DAYS = int(os.getenv('SSL_WARNING_DAYS', 30))
CRITICAL_DAYS = int(os.getenv('SSL_CRITICAL_DAYS', 7))
TIMEOUT = int(os.getenv('SSL_TIMEOUT', 10))

checker = SSLCertificateChecker(
    warning_days=WARNING_DAYS,
    critical_days=CRITICAL_DAYS,
    timeout=TIMEOUT
)
```

## 🎯 Use Cases

### 1. DevOps Monitoring

Integrate with monitoring systems (Prometheus, Grafana, Nagios):

```python
def prometheus_exporter():
    """Export metrics for Prometheus"""
    checker = SSLCertificateChecker()
    results = checker.check_multiple_hosts(YOUR_DOMAINS)
    
    for result in results:
        print(f'ssl_days_remaining{{host="{result["hostname"]}"}} {result["days_remaining"]}')
        print(f'ssl_valid{{host="{result["hostname"]}"}} {1 if result["valid"] else 0}')
```

### 2. Automated Testing

Include in CI/CD pipelines:

```python
def test_ssl_certificates():
    """Test SSL certificates in CI/CD"""
    checker = SSLCertificateChecker(critical_days=30)
    results = checker.check_multiple_hosts(PRODUCTION_DOMAINS)
    
    for result in results:
        assert result['status'] not in ['CRITICAL', 'EXPIRED'], \
            f"Certificate for {result['hostname']} needs renewal!"
```

### 3. Security Auditing

Regular security checks:

```python
def security_audit():
    """Audit SSL certificates"""
    checker = SSLCertificateChecker()
    results = checker.check_multiple_hosts(ALL_COMPANY_DOMAINS)
    
    # Generate comprehensive report
    report = checker.generate_report(results)
    
    # Send to security team
    send_security_report(report)
```

## ✅ Best Practices

### 1. Schedule Regular Checks

Use cron for automated monitoring:

```bash
# Check certificates daily at 9 AM
0 9 * * * /usr/bin/python3 /path/to/ssl_monitor.py
```

### 2. Monitor Multiple Domains

Always check all your domains:

```python
DOMAINS = [
    ('yourdomain.com', 443),
    ('www.yourdomain.com', 443),
    ('api.yourdomain.com', 443),
    ('admin.yourdomain.com', 443),
    ('mail.yourdomain.com', 443)
]
```

### 3. Set Appropriate Thresholds

- **Production systems**: 30-day warning, 7-day critical
- **Internal systems**: 60-day warning, 14-day critical
- **Critical services**: 45-day warning, 14-day critical

### 4. Implement Alerts

Always send notifications for critical status:

```python
if result['status'] in ['CRITICAL', 'EXPIRED']:
    send_alert_to_team(result)
```

### 5. Keep Logs

Maintain historical records:

```python
timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
checker.export_to_json(results, f'logs/ssl_check_{timestamp}.json')
```

## 🔒 Security Considerations

- Always use HTTPS in production
- Validate certificate chains
- Monitor for certificate changes
- Keep Python and OpenSSL updated
- Use firewall rules to protect monitoring endpoints

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

### Development Setup

```bash
git clone https://github.com/YOUR_USERNAME/ssl-certificate-checker.git
cd ssl-certificate-checker
python -m pytest tests/
```
y!**
