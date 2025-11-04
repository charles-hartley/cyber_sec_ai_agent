from django.test import TestCase

# Create your tests here.
from django.test import TestCase, Client
from django.urls import reverse
from django.utils import timezone
from .models import LogEntry, NetworkTraffic, Transaction, Device, NetworkScan
from datetime import timedelta
import json

class MonitoringDashboardTest(TestCase):
    def setUp(self):
        # Create test data
        self.now = timezone.now()
        self.client = Client()
        
        # Create log entries
        self.info_log = LogEntry.objects.create(
            timestamp=self.now,
            source="test-server",
            log_level="INFO",
            message="Test log message",
            additional_data={"key": "value"}
        )
        self.error_log = LogEntry.objects.create(
            timestamp=self.now - timedelta(hours=2),
            source="test-server",
            log_level="ERROR",
            message="Test error message"
        )
        
        # Create network traffic
        self.traffic = NetworkTraffic.objects.create(
            timestamp=self.now,
            source_ip="192.168.1.1",
            source_port=12345,
            destination_ip="10.0.0.1",
            destination_port=80,
            protocol="HTTP",
            bytes_transferred=1024,
            packet_count=5,
            headers={"User-Agent": "TestAgent"}
        )
        
        # Create transaction
        self.transaction = Transaction.objects.create(
            timestamp=self.now,
            user_id="test-user",
            transaction_type="API",
            resource_accessed="/api/test",
            action_performed="GET",
            request_method="GET",
            response_code=200,
            response_time=0.5,
            request_body={"param": "value"}
        )
        
        # Create device
        self.device = Device.objects.create(
            ip_address="192.168.1.100",
            mac_address="00:1A:2B:3C:4D:5E",
            hostname="test-device",
            is_authorized=True
        )
        
        # Create network scan
        self.scan = NetworkScan.objects.create(
            target="192.168.1.0/24",
            scan_type=NetworkScan.ScanType.QUICK,
            status=NetworkScan.Status.COMPLETED
        )

    def test_dashboard_view(self):
        response = self.client.get(reverse('monitoring_dashboard'))
        self.assertEqual(response.status_code, 200)
        
        # Check context data exists
        context = response.context
        self.assertIn('log_stats', context)
        self.assertIn('traffic_stats', context)
        self.assertIn('transaction_stats', context)
        self.assertIn('devices', context)
        self.assertIn('scans', context)
        
        # Verify data counts
        self.assertEqual(context['log_stats']['total'], 2)
        self.assertEqual(context['traffic_stats']['total_events'], 1)
        self.assertEqual(context['transaction_stats']['total'], 1)
        self.assertEqual(context['devices'].count(), 1)
        self.assertEqual(context['scans'].count(), 1)

    def test_log_entry_model(self):
        self.assertEqual(self.info_log.log_level, "INFO")
        self.assertEqual(self.error_log.log_level, "ERROR")
        self.assertEqual(self.info_log.additional_data, {"key": "value"})
        self.assertTrue(self.info_log.timestamp > self.error_log.timestamp)

    def test_network_traffic_model(self):
        self.assertEqual(self.traffic.protocol, "HTTP")
        self.assertEqual(self.traffic.bytes_transferred, 1024)
        self.assertEqual(self.traffic.headers["User-Agent"], "TestAgent")
        self.assertEqual(self.traffic.get_payload(), None)  # Test payload methods
        
        # Test payload encoding/decoding
        sample_data = b"test payload"
        self.traffic.set_payload(sample_data)
        self.traffic.save()
        self.assertEqual(self.traffic.get_payload(), sample_data)

    def test_transaction_model(self):
        self.assertEqual(self.transaction.response_code, 200)
        self.assertEqual(self.transaction.request_method, "GET")
        self.assertEqual(self.transaction.request_body, {"param": "value"})
        self.assertLess(self.transaction.response_time, 1.0)

    def test_device_model(self):
        self.assertEqual(self.device.hostname, "test-device")
        self.assertTrue(self.device.is_authorized)
        self.assertEqual(self.device.authorization_history, [])

    def test_network_scan_model(self):
        self.assertEqual(self.scan.status, NetworkScan.Status.COMPLETED)
        self.assertTrue(self.scan.is_completed())
        self.assertEqual(self.scan.scan_type, NetworkScan.ScanType.QUICK)

    def test_api_endpoints(self):
        # Test logs API
        response = self.client.get(reverse('logs_api'))
        self.assertEqual(response.status_code, 200)
        logs = json.loads(response.content)
        self.assertEqual(len(logs), 2)
        
        # Test traffic API
        response = self.client.get(reverse('traffic_api'))
        self.assertEqual(response.status_code, 200)
        traffic = json.loads(response.content)
        self.assertEqual(len(traffic), 1)
        
        # Test transactions API
        response = self.client.get(
            reverse('transactions_api'), 
            {'user_id': 'test-user'}
        )
        self.assertEqual(response.status_code, 200)
        transactions = json.loads(response.content)
        self.assertEqual(len(transactions), 1)