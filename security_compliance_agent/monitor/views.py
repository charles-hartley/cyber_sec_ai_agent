from django.shortcuts import render
from django.utils import timezone
from .models import (
    NetworkScan, Device, 
    NetworkTraffic, LogEntry,
    Transaction
)
from django.db.models import Count, Q
from datetime import timedelta

def dashboard(request):
    # Calculate time ranges
    now = timezone.now()
    last_hour = now - timedelta(hours=1)
    last_24h = now - timedelta(hours=24)
    
    # Basic stats
    context = {
        'total_devices': Device.objects.count(),
        'authorized_devices': Device.objects.filter(is_authorized=True).count(),
        'active_threats': LogEntry.objects.filter(
            log_level__in=['ERROR', 'CRITICAL'],
            timestamp__gte=last_hour
        ).count(),
        'recent_alerts': LogEntry.objects.filter(
            timestamp__gte=last_24h
        ).order_by('-timestamp')[:10],
        'ongoing_scans': NetworkScan.objects.filter(
            status=NetworkScan.Status.IN_PROGRESS
        ),
        'recent_traffic': NetworkTraffic.objects.select_related(
            'source_ip', 'destination_ip'
        ).order_by('-timestamp')[:15],
        'recent_devices': Device.objects.order_by('-last_seen')[:10],
        'traffic_data': get_traffic_data(),
        #'system_metrics': get_system_metrics(),
    }
    return render(request, 'monitoring/dashboard.html', context)

def get_traffic_data():
    # Get traffic data for the last 24 hours
    time_threshold = timezone.now() - timedelta(hours=24)
    
    traffic = NetworkTraffic.objects.filter(
        timestamp__gte=time_threshold
    ).extra({
        'hour': "date_trunc('hour', timestamp)"
    }).values('hour').annotate(
        inbound=Count('id', filter=Q(destination_port__lt=1024)),
        outbound=Count('id', filter=Q(source_port__lt=1024))
    ).order_by('hour')
    
    return {
        'labels': [entry['hour'].strftime("%H:%M") for entry in traffic],
        'inbound': [entry['inbound'] for entry in traffic],
        'outbound': [entry['outbound'] for entry in traffic]
    }

# def get_system_metrics():
#     # Example metrics - adjust based on your actual data sources
#     return {
#         'cpu_usage': 65.2,
#         'memory_usage': 78.4,
#         'disk_usage': 42.1,
#         'network_load': 55.7
#     }