from rest_framework import serializers
from .models import LogEntry, NetworkTraffic, Transaction

class LogEntrySerializer(serializers.ModelSerializer):
    class Meta:
        model = LogEntry
        fields = "__all__"

class NetworkTrafficSerializer(serializers.ModelSerializer):
    class Meta:
        model = NetworkTraffic
        fields = "__all__"

class TransactionSerializer(serializers.ModelSerializer):
    class Meta:
        model = Transaction
        fields = "__all__"