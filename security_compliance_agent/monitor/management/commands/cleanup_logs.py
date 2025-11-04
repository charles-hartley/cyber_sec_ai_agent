from django.core.management.base import BaseCommand
from django.utils.timezone import now
from monitor.models import NetworkTraffic
import datetime
import logging

logger = logging.getLogger(__name__)

#prevent database from overloading
BATCH_SIZE = 5000 

class Command(BaseCommand):
    help = "Deletes network traffic logs older than time which will be specified"

    def add_arguments(self, parser):
        parser.add_argument(
            "--days",
            type=int,
            default=30,
            help="Number of days before logs are deleted"
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Preview the logs to be deleted without deleted without deleting them",
        )


    def handle(self, *args, **kwargs):
        days = kwargs["days"]
        cutoff_date = now() - datetime.timedelta(days=30)
        logs_to_delete = NetworkTraffic.objects.filter(timestamp__lt=cutoff_date)
        
        if kwargs["dry_run"]:
            msg = f"{logs_to_delete.count()} logs older than {days} days would be deleted."
            self.stdout.write(self.style.WARNING(msg))
            logger.info(msg)
        
        else:
            total_deleted = 0
            while logs_to_delete.exists():
                deleted_count, _ = logs_to_delete[:BATCH_SIZE].delete()
                total_deleted += deleted_count
            
            msg = f"Deleted {total_deleted} network traffic logs older than {days} days."
            self.stdout.write(self.style.SUCCESS(msg))
            logger.info(msg)