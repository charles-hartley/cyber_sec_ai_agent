from django.db.models.signals import pre_save, post_save
from django.dispatch import receiver
from .models import NetworkScan
from .models import NetworkTraffic, Device, Transaction
import uuid



@receiver(post_save, sender=NetworkTraffic)
def update_device_last_seen(sender, instance, **kwargs):
    try:
        device = Device.objects.get(ip_address=instance.source_ip)
        device.last_seen = instance.timestamp
        device.save()
    except Device.DoesNotExist:
        pass

@receiver(pre_save, sender=NetworkTraffic)
def detect_suspicious_traffic(sender, instance, **kwargs):
    if instance.packet_size > 1000 or instance.destination_port == 22:
        instance.is_suspicious = True

@receiver(pre_save, sender=NetworkScan)
def update_scan_status(sender, instance, **kwargs):
    if instance.completed:
        instance.status = "COMPLETED"

@receiver(pre_save, sender=Transaction)
def set_session_id(sender, instance, **kwargs):
    if not instance.session_id:
        instance.session_id = str(uuid.uuid4())
        