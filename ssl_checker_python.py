"""
SSL Certificate Checker
فاحص شهادات SSL

Monitor SSL/TLS certificate expiration dates and security details to prevent outages
and maintain security compliance.

مراقبة تواريخ انتهاء صلاحية شهادات SSL/TLS وتفاصيل الأمان لمنع الانقطاعات
والحفاظ على الامتثال الأمني.

Author: Your Name
GitHub: https://github.com/YOUR_USERNAME/ssl-certificate-checker
License: MIT
Version: 1.0.0
"""

import ssl
import socket
import datetime
from typing import Dict, Optional, List, Tuple
from urllib.parse import urlparse
import json


class SSLCertificateChecker:
    """
    Check SSL/TLS certificates for expiration and security issues.
    فحص شهادات SSL/TLS للتحقق من انتهاء الصلاحية ومشاكل الأمان.
    
    This class provides methods to connect to servers, retrieve SSL certificates,
    and analyze their validity, expiration dates, and security properties.
    
    توفر هذه الفئة طرقًا للاتصال بالخوادم واسترداد شهادات SSL وتحليل
    صلاحيتها وتواريخ انتهاء صلاحيتها وخصائص الأمان.
    
    Attributes:
        timeout (int): Connection timeout in seconds
                      مهلة الاتصال بالثواني
        warning_days (int): Days before expiration to trigger warning
                           الأيام قبل انتهاء الصلاحية لتشغيل التحذير
        critical_days (int): Days before expiration to trigger critical alert
                            الأيام قبل انتهاء الصلاحية لتشغيل تنبيه حرج
    
    Example:
        >>> checker = SSLCertificateChecker(warning_days=30, critical_days=7)
        >>> result = checker.check_certificate('google.com')
        >>> print(f"Valid until: {result['expiry_date']}")
        >>> print(f"Status: {result['status']}")
    """
    
    # Status constants | ثوابت الحالة
    STATUS_VALID = "VALID"
    STATUS_WARNING = "WARNING"
    STATUS_CRITICAL = "CRITICAL"
    STATUS_EXPIRED = "EXPIRED"
    STATUS_ERROR = "ERROR"
    
    def __init__(self, 
                 timeout: int = 10,
                 warning_days: int = 30,
                 critical_days: int = 7):
        """
        Initialize the SSL certificate checker.
        تهيئة فاحص شهادة SSL.
        
        Args:
            timeout (int): Connection timeout in seconds (default: 10)
                          مهلة الاتصال بالثواني (افتراضي: 10)
            warning_days (int): Days before expiration for warning (default: 30)
                               الأيام قبل انتهاء الصلاحية للتحذير (افتراضي: 30)
            critical_days (int): Days before expiration for critical alert (default: 7)
                                الأيام قبل انتهاء الصلاحية للتنبيه الحرج (افتراضي: 7)
        
        Raises:
            ValueError: If parameters are not positive integers
        """
        if timeout <= 0:
            raise ValueError("Timeout must be a positive integer")
        if warning_days <= 0 or critical_days <= 0:
            raise ValueError("Warning and critical days must be positive integers")
        if critical_days >= warning_days:
            raise ValueError("Critical days must be less than warning days")
        
        self.timeout = timeout
        self.warning_days = warning_days
        self.critical_days = critical_days
    
    def check_certificate(self, 
                         hostname: str, 
                         port: int = 443) -> Dict[str, any]:
        """
        Check SSL certificate for a given hostname and port.
        فحص شهادة SSL لاسم مضيف ومنفذ معينين.
        
        This method connects to the specified server, retrieves the SSL certificate,
        and analyzes its properties including expiration date, issuer, and validity.
        
        تتصل هذه الطريقة بالخادم المحدد وتسترد شهادة SSL وتحلل خصائصها
        بما في ذلك تاريخ انتهاء الصلاحية والمُصدر والصلاحية.
        
        Args:
            hostname (str): Domain name or IP address (e.g., 'google.com')
                           اسم النطاق أو عنوان IP (مثل 'google.com')
            port (int): Port number (default: 443)
                       رقم المنفذ (افتراضي: 443)
        
        Returns:
            dict: Certificate information with the following keys:
                  معلومات الشهادة بالمفاتيح التالية:
                  
                  - hostname (str): The checked hostname
                  - port (int): The checked port
                  - valid (bool): Whether certificate is currently valid
                  - status (str): Status code (VALID, WARNING, CRITICAL, EXPIRED, ERROR)
                  - days_remaining (int): Days until expiration (negative if expired)
                  - expiry_date (str): Certificate expiration date (YYYY-MM-DD)
                  - issue_date (str): Certificate issue date (YYYY-MM-DD)
                  - issuer (dict): Certificate issuer information
                  - subject (dict): Certificate subject information
                  - serial_number (str): Certificate serial number
                  - version (int): Certificate version
                  - error (str): Error message if check failed
        
        Example:
            >>> checker = SSLCertificateChecker()
            >>> result = checker.check_certificate('google.com')
            >>> if result['status'] == 'VALID':
            ...     print(f"Certificate valid for {result['days_remaining']} days")
        """
        # Clean hostname (remove protocol if present)
        # تنظيف اسم المضيف (إزالة البروتوكول إذا كان موجودًا)
        hostname = self._clean_hostname(hostname)
        
        try:
            # Create SSL context
            # إنشاء سياق SSL
            context = ssl.create_default_context()
            
            # Connect to the server
            # الاتصال بالخادم
            with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    # Get certificate
                    # الحصول على الشهادة
                    cert = ssock.getpeercert()
                    
                    # Parse certificate information
                    # تحليل معلومات الشهادة
                    return self._parse_certificate(cert, hostname, port)
        
        except ssl.SSLError as e:
            return self._create_error_response(hostname, port, f"SSL Error: {str(e)}")
        except socket.timeout:
            return self._create_error_response(hostname, port, "Connection timeout")
        except socket.gaierror:
            return self._create_error_response(hostname, port, "Invalid hostname or DNS resolution failed")
        except ConnectionRefusedError:
            return self._create_error_response(hostname, port, "Connection refused")
        except Exception as e:
            return self._create_error_response(hostname, port, f"Unexpected error: {str(e)}")
    
    def check_multiple_hosts(self, 
                            hosts: List[Tuple[str, int]]) -> List[Dict[str, any]]:
        """
        Check SSL certificates for multiple hosts.
        فحص شهادات SSL لمضيفين متعددين.
        
        Args:
            hosts (list): List of tuples (hostname, port)
                         قائمة من المجموعات (اسم المضيف، المنفذ)
                         Example: [('google.com', 443), ('github.com', 443)]
        
        Returns:
            list: List of certificate check results
                  قائمة بنتائج فحص الشهادات
        
        Example:
            >>> checker = SSLCertificateChecker()
            >>> hosts = [('google.com', 443), ('github.com', 443)]
            >>> results = checker.check_multiple_hosts(hosts)
            >>> for result in results:
            ...     print(f"{result['hostname']}: {result['status']}")
        """
        results = []
        for hostname, port in hosts:
            result = self.check_certificate(hostname, port)
            results.append(result)
        return results
    
    def get_certificate_chain(self, 
                             hostname: str, 
                             port: int = 443) -> List[Dict[str, str]]:
        """
        Get the full certificate chain for a host.
        الحصول على سلسلة الشهادات الكاملة للمضيف.
        
        Args:
            hostname (str): Domain name or IP address
            port (int): Port number (default: 443)
        
        Returns:
            list: List of certificates in the chain
                  قائمة الشهادات في السلسلة
        
        Example:
            >>> checker = SSLCertificateChecker()
            >>> chain = checker.get_certificate_chain('google.com')
            >>> print(f"Chain length: {len(chain)}")
        """
        hostname = self._clean_hostname(hostname)
        
        try:
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    # Get certificate chain
                    der_certs = ssock.getpeercert(binary_form=False)
                    
                    chain = []
                    cert_info = {
                        'subject': dict(x[0] for x in der_certs['subject']),
                        'issuer': dict(x[0] for x in der_certs['issuer']),
                        'version': der_certs['version'],
                        'serial_number': der_certs['serialNumber']
                    }
                    chain.append(cert_info)
                    
                    return chain
        except Exception as e:
            return [{"error": str(e)}]
    
    def _parse_certificate(self, 
                          cert: Dict, 
                          hostname: str, 
                          port: int) -> Dict[str, any]:
        """
        Parse certificate information and calculate status.
        تحليل معلومات الشهادة وحساب الحالة.
        
        Args:
            cert (dict): Certificate data from SSL socket
            hostname (str): Hostname being checked
            port (int): Port being checked
        
        Returns:
            dict: Parsed certificate information
        """
        # Parse dates
        # تحليل التواريخ
        expiry_date = datetime.datetime.strptime(
            cert['notAfter'], 
            '%b %d %H:%M:%S %Y %Z'
        )
        issue_date = datetime.datetime.strptime(
            cert['notBefore'], 
            '%b %d %H:%M:%S %Y %Z'
        )
        
        # Calculate days remaining
        # حساب الأيام المتبقية
        now = datetime.datetime.now()
        days_remaining = (expiry_date - now).days
        
        # Determine status
        # تحديد الحالة
        if days_remaining < 0:
            status = self.STATUS_EXPIRED
            valid = False
        elif days_remaining <= self.critical_days:
            status = self.STATUS_CRITICAL
            valid = True
        elif days_remaining <= self.warning_days:
            status = self.STATUS_WARNING
            valid = True
        else:
            status = self.STATUS_VALID
            valid = True
        
        # Extract issuer and subject information
        # استخراج معلومات المُصدر والموضوع
        issuer = dict(x[0] for x in cert.get('issuer', []))
        subject = dict(x[0] for x in cert.get('subject', []))
        
        return {
            'hostname': hostname,
            'port': port,
            'valid': valid,
            'status': status,
            'days_remaining': days_remaining,
            'expiry_date': expiry_date.strftime('%Y-%m-%d'),
            'expiry_datetime': expiry_date.isoformat(),
            'issue_date': issue_date.strftime('%Y-%m-%d'),
            'issue_datetime': issue_date.isoformat(),
            'issuer': issuer,
            'subject': subject,
            'serial_number': cert.get('serialNumber', 'N/A'),
            'version': cert.get('version', 'N/A'),
            'san': self._extract_san(cert),
            'common_name': subject.get('commonName', 'N/A')
        }
    
    def _extract_san(self, cert: Dict) -> List[str]:
        """
        Extract Subject Alternative Names (SAN) from certificate.
        استخراج أسماء البديل للموضوع (SAN) من الشهادة.
        
        Args:
            cert (dict): Certificate data
        
        Returns:
            list: List of SAN entries
        """
        san_list = []
        if 'subjectAltName' in cert:
            for type_name, value in cert['subjectAltName']:
                if type_name == 'DNS':
                    san_list.append(value)
        return san_list
    
    def _clean_hostname(self, hostname: str) -> str:
        """
        Clean hostname by removing protocol and path.
        تنظيف اسم المضيف بإزالة البروتوكول والمسار.
        
        Args:
            hostname (str): Raw hostname input
        
        Returns:
            str: Cleaned hostname
        """
        # Remove protocol if present
        # إزالة البروتوكول إذا كان موجودًا
        if '://' in hostname:
            parsed = urlparse(hostname)
            hostname = parsed.netloc or parsed.path
        
        # Remove port if present
        # إزالة المنفذ إذا كان موجودًا
        if ':' in hostname:
            hostname = hostname.split(':')[0]
        
        # Remove trailing slash
        # إزالة الشرطة المائلة النهائية
        hostname = hostname.rstrip('/')
        
        return hostname
    
    def _create_error_response(self, 
                               hostname: str, 
                               port: int, 
                               error_message: str) -> Dict[str, any]:
        """
        Create a standardized error response.
        إنشاء استجابة خطأ موحدة.
        
        Args:
            hostname (str): Hostname that failed
            port (int): Port that failed
            error_message (str): Error description
        
        Returns:
            dict: Error response
        """
        return {
            'hostname': hostname,
            'port': port,
            'valid': False,
            'status': self.STATUS_ERROR,
            'error': error_message,
            'days_remaining': None,
            'expiry_date': None
        }
    
    def export_to_json(self, 
                       results: List[Dict[str, any]], 
                       filename: str) -> None:
        """
        Export check results to JSON file.
        تصدير نتائج الفحص إلى ملف JSON.
        
        Args:
            results (list): List of check results
            filename (str): Output filename
        
        Example:
            >>> checker = SSLCertificateChecker()
            >>> results = checker.check_multiple_hosts([('google.com', 443)])
            >>> checker.export_to_json(results, 'ssl_report.json')
        """
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
    
    def generate_report(self, results: List[Dict[str, any]]) -> str:
        """
        Generate a human-readable text report.
        إنشاء تقرير نصي قابل للقراءة البشرية.
        
        Args:
            results (list): List of check results
        
        Returns:
            str: Formatted report text
        
        Example:
            >>> checker = SSLCertificateChecker()
            >>> results = checker.check_multiple_hosts([('google.com', 443)])
            >>> report = checker.generate_report(results)
            >>> print(report)
        """
        report_lines = []
        report_lines.append("=" * 70)
        report_lines.append("SSL Certificate Check Report")
        report_lines.append("تقرير فحص شهادات SSL")
        report_lines.append("=" * 70)
        report_lines.append(f"Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report_lines.append("")
        
        # Summary statistics
        # إحصائيات ملخصة
        total = len(results)
        valid = sum(1 for r in results if r['status'] == self.STATUS_VALID)
        warning = sum(1 for r in results if r['status'] == self.STATUS_WARNING)
        critical = sum(1 for r in results if r['status'] == self.STATUS_CRITICAL)
        expired = sum(1 for r in results if r['status'] == self.STATUS_EXPIRED)
        errors = sum(1 for r in results if r['status'] == self.STATUS_ERROR)
        
        report_lines.append("Summary | الملخص:")
        report_lines.append(f"  Total Hosts: {total} | إجمالي المضيفين: {total}")
        report_lines.append(f"  Valid: {valid} | صالح: {valid}")
        report_lines.append(f"  Warning: {warning} | تحذير: {warning}")
        report_lines.append(f"  Critical: {critical} | حرج: {critical}")
        report_lines.append(f"  Expired: {expired} | منتهي الصلاحية: {expired}")
        report_lines.append(f"  Errors: {errors} | أخطاء: {errors}")
        report_lines.append("")
        report_lines.append("-" * 70)
        report_lines.append("")
        
        # Detailed results
        # النتائج التفصيلية
        for result in results:
            report_lines.append(f"Host: {result['hostname']}:{result['port']}")
            report_lines.append(f"Status: {result['status']}")
            
            if result['status'] != self.STATUS_ERROR:
                report_lines.append(f"Days Remaining: {result['days_remaining']}")
                report_lines.append(f"Expiry Date: {result['expiry_date']}")
                report_lines.append(f"Issuer: {result['issuer'].get('organizationName', 'N/A')}")
                report_lines.append(f"Common Name: {result['common_name']}")
            else:
                report_lines.append(f"Error: {result['error']}")
            
            report_lines.append("")
        
        report_lines.append("=" * 70)
        
        return "\n".join(report_lines)


def demo():
    """
    Demonstration of the SSL certificate checker.
    عرض توضيحي لفاحص شهادات SSL.
    """
    print("=" * 70)
    print("SSL Certificate Checker Demo")
    print("عرض توضيحي لفاحص شهادات SSL")
    print("=" * 70)
    print()
    
    # Initialize checker
    # تهيئة الفاحص
    checker = SSLCertificateChecker(warning_days=30, critical_days=7)
    
    # Test domains
    # نطاقات الاختبار
    test_domains = [
        ('google.com', 443),
        ('github.com', 443),
        ('python.org', 443)
    ]
    
    print(f"Checking {len(test_domains)} domains...")
    print(f"فحص {len(test_domains)} نطاقات...")
    print()
    
    # Check certificates
    # فحص الشهادات
    results = []
    for hostname, port in test_domains:
        print(f"Checking {hostname}:{port}...")
        print(f"فحص {hostname}:{port}...")
        
        result = checker.check_certificate(hostname, port)
        results.append(result)
        
        if result['status'] != checker.STATUS_ERROR:
            print(f"  ✓ Status: {result['status']}")
            print(f"  ✓ الحالة: {result['status']}")
            print(f"  Days remaining: {result['days_remaining']}")
            print(f"  الأيام المتبقية: {result['days_remaining']}")
            print(f"  Expiry date: {result['expiry_date']}")
            print(f"  تاريخ انتهاء الصلاحية: {result['expiry_date']}")
            print(f"  Issuer: {result['issuer'].get('organizationName', 'N/A')}")
            print(f"  المُصدر: {result['issuer'].get('organizationName', 'N/A')}")
        else:
            print(f"  ✗ Error: {result['error']}")
            print(f"  ✗ خطأ: {result['error']}")
        
        print()
    
    # Generate report
    # إنشاء تقرير
    print("=" * 70)
    print("Generating report...")
    print("إنشاء تقرير...")
    print()
    
    report = checker.generate_report(results)
    print(report)
    
    # Export to JSON
    # التصدير إلى JSON
    try:
        checker.export_to_json(results, 'ssl_check_results.json')
        print()
        print("Results exported to ssl_check_results.json")
        print("تم تصدير النتائج إلى ssl_check_results.json")
    except Exception as e:
        print(f"Failed to export: {e}")
        print(f"فشل التصدير: {e}")


if __name__ == "__main__":
    # Run the demo when script is executed directly
    # تشغيل العرض التوضيحي عند تنفيذ البرنامج مباشرة
    demo()
