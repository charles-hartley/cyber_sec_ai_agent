from django.db import models
from django.utils import timezone
from django.core.validators import MinValueValidator, MaxValueValidator
from django.db.models.signals import post_save, pre_save
from django.dispatch import receiver
from django.apps import AppConfig
import uuid
import json
from base64 import b64encode, b64decode

# Create your models here.
class NetworkScan(models.Model):
    class ScanType(models.TextChoices):
        FULL = "FULL", "Full Scan"
        QUICK = "QUICK", "Quick Scan"

    class Status(models.TextChoices):
        PENDING = "PENDING", "Pending"
        IN_PROGRESS = "IN_PROGRESS", "In Progress"
        COMPLETED = "COMPLETED", "Completed"
            
    timestamp = models.DateTimeField(default=timezone.now)
    scan_type = models.CharField(max_length=50, choices=ScanType.choices, default=ScanType.QUICK)
    target = models.CharField(max_length=100)
    status = models.CharField(max_length=50, choices=Status.choices, default=Status.PENDING)

    class Meta:
        verbose_name = "Network Scan"
        verbose_name_plural = "Network Scans"

    def __str__(self):
        return f"{self.scan_type} - {self.timestamp}"
    
    def is_completed(self):
        return self.status == self.Status.COMPLETED

class Device(models.Model):
    ip_address = models.GenericIPAddressField(unique=True)
    mac_address = models.CharField(max_length=17, blank=True, null=True)
    hostname = models.CharField(max_length=100, blank=True, null=True)
    device_type = models.CharField(max_length=50, blank=True, null=True)
    operating_system = models.CharField(max_length=100, blank=True, null=True)
    last_seen = models.DateTimeField(default=timezone.now)
    is_authorized = models.BooleanField(default=False)
    authorization_history = models.JSONField(default=list, blank=True)

    class Meta:
        indexes = [
            models.Index(fields=['ip_address']),
            models.Index(fields=['last_seen']),
        ]

    def __str__(self):
        return f"{self.ip_address} - {self.hostname or 'Unknown'}"
    
class NetworkTraffic(models.Model):
    """Model for storing network traffic events"""
    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, unique=True, db_index=True)
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)
    source_ip = models.GenericIPAddressField(db_index=True)
    destination_ip = models.GenericIPAddressField(db_index=True)
    source_port = models.IntegerField(null=True, blank=True, validators=[MinValueValidator(0), MaxValueValidator(65535)], db_index=True)
    destination_port = models.IntegerField(null=True, blank=True, validators=[MinValueValidator(0), MaxValueValidator(65535)], db_index=True)
    protocol = models.CharField(max_length=50, db_index=True)
    bytes_transferred = models.BigIntegerField(default=0)
    packet_count = models.IntegerField(default=1)
    duration = models.FloatField(default=0.0)
    payload_sample = models.JSONField(null=True, blank=True)
    headers = models.JSONField(null=True, blank=True, db_index=True)
    flags = models.CharField(max_length=50, null=True, blank=True)
    #is_suspicious = models.BooleanField(default=False)


    class Meta:
        ordering = ["-timestamp"]
        indexes = [
            models.Index(fields=["source_ip", "source_port", "destination_ip"]),
            models.Index(fields=["protocol", "destination_port"]),
        ]

    def __str__(self):
        return f"{self.timestamp} - {self.source_ip}:{self.source_port} -> {self.destination_ip}:{self.destination_port} ({self.protocol})" #({'Suspicious' if self.is_suspicious else 'Normal'})
    
    def set_payload(self,raw_data):
        """Encodes binary payload into Base64 and stores it."""
        self.payload_sample = {"data": b64encode(raw_data).decode()}
    
    def get_payload(self):
        """Decodes Base64 payload back to binary."""
        if self.payload_sample:
            return b64decode(self.payload_sample["data"])
        return None

class LogEntry(models.Model):
    """Model for storing system log entries"""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)
    source = models.CharField(max_length=255, db_index=True)
    log_level = models.CharField(max_length=50, db_index=True)
    message = models.TextField()
    additional_data = models.JSONField(null=True, blank=True)

    class Meta:
        ordering = ["-timestamp"]
        indexes = [
            models.Index(fields=["source", "log_level", "timestamp"]),
        ]
    
    def __str__(self):
        return f"{self.timestamp} - {self.source} - {self.log_level}: {self.message[:50]}"
    

class Transaction(models.Model):
    """Model for storing application Transactions"""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)
    user_id = models.CharField(max_length=255, null=True, blank=True, db_index=True)
    transaction_id = models.UUIDField(default=uuid.uuid4, editable=False, unique=True)
    transaction_type = models.CharField(max_length=100, db_index=True)
    resource_accessed = models.CharField(max_length=255, db_index=True)
    action_performed = models.CharField(max_length=100, db_index=True)
    request_method = models.CharField(max_length=10, null=True, blank=True)
    request_path = models.CharField(max_length=255, null=True, blank=True)
    request_body = models.JSONField(null=True, blank=True, db_index=True)
    response_code = models.IntegerField(null=True, blank=True)
    response_time = models.FloatField(default=0.0)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=255, null=True, blank=True)
    session_id = models.CharField(max_length=255, null=True, blank=True)

    class Meta:
        ordering = ["-timestamp"]
        indexes = [
            models.Index(fields=["user_id", "transaction_type", "response_code"]),
            models.Index(fields=["resource_accessed", "action_performed", "response_time"]),
        ]
    
    def __str__(self):
        return f"{self.timestamp} - {self.user_id} - {self.action_performed} on {self.resource_accessed}"