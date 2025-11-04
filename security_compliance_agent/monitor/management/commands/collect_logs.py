from django.core.management.base import BaseCommand, CommandError
from monitor.collectors.log_collector import LogCollector
import os
import time
import subprocess
from typing import List

class Command(BaseCommand):
    help = "Collect and store logs from various sources"

    VALID_LOG_TYPES = ["syslog", "apache", "nginx", "custom", "journald"]
    DEFAULT_BATCH_SIZE = 500
    DEFAULT_LOG_SOURCES = {
        "syslog": "/var/log/syslog",
        "journald": "journalctl",
        "apache": "/var/log/apache2/access.log",
        "nginx": "/var/log/nginx/access.log"
    }

    def add_arguments(self, parser):
        parser.add_argument(
            "--source",
            type=str,
            help="Path to log file or 'journald' for systemd logs (default: automatic detection)",
            default=None
        )
        parser.add_argument(
            "--type",
            type=str,
            choices=self.VALID_LOG_TYPES,
            help=f"Log type from: {', '.join(self.VALID_LOG_TYPES)}",
            default="syslog"
        )
        parser.add_argument(
            "--max",
            type=int,
            help="Maximum entries to process (default: %(default)s)",
            default=1000
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Simulate collection without saving"
        )
        parser.add_argument(
            "--batch-size",
            type=int,
            default=self.DEFAULT_BATCH_SIZE,
            help=f"Batch size for database writes (default: {self.DEFAULT_BATCH_SIZE})"  # Fixed this line
        )

    def handle(self, *args, **options):
        start_time = time.monotonic()
        collector = LogCollector()
        log_type = options["type"]
        max_entries = options["max"]
        dry_run = options["dry_run"]
        batch_size = options["batch_size"]

        # Determine source based on type if not specified
        source = options["source"] or self.DEFAULT_LOG_SOURCES.get(log_type)
        
        if log_type == "journald" and source != "journalctl":
            source = "journalctl"

        try:
            # Collect logs
            if options["verbosity"] > 0:
                self.stdout.write(f"Collecting {max_entries} entries from {source}...")

            if source == "journalctl":
                entries = self.collect_journald_logs(max_entries)
            else:
                self.validate_source(source)
                entries = collector.collect_from_file(
                    source_path=source,
                    log_type=log_type,
                    max_entries=max_entries
                )

            if dry_run:
                self.stdout.write(
                    self.style.SUCCESS(f"Dry run: Would store {len(entries)} entries")
                )
                return
            
            # Batch processing
            total_saved = 0
            for i in range(0, len(entries), batch_size):
                batch = entries[i:i + batch_size]
                count = collector.store_entries(batch)
                total_saved += count
                if options["verbosity"] > 1:
                    self.stdout.write(f"Processed batch {i//batch_size + 1}: {count} saved")

            # Report results
            duration = time.monotonic() - start_time
            msg = (
                f"Successfully stored {total_saved}/{len(entries)} entries "
                f"in {duration:.2f} seconds"
            )
            self.stdout.write(self.style.SUCCESS(msg))

        except Exception as e:
            raise CommandError(f"Collection failed: {str(e)}") from e

    def collect_journald_logs(self, max_entries: int) -> List[str]:
        """Collect logs from systemd journal"""
        try:
            result = subprocess.run(
                ["journalctl", "--no-pager", "-n", str(max_entries), "-b", "-o", "short-iso"],
                capture_output=True,
                text=True,
                check=True
            )
            return result.stdout.splitlines()
        except subprocess.CalledProcessError as e:
            raise CommandError(f"Failed to read journald: {e.stderr}")
        except FileNotFoundError:
            raise CommandError("journalctl command not found - systemd may not be available")

    def validate_source(self, source: str):
        """Comprehensive file validation"""
        if source == "journalctl":
            return  # Special case handled separately
            
        if not os.path.exists(source):
            # Try to suggest alternatives
            alternatives = [
                path for path in self.DEFAULT_LOG_SOURCES.values() 
                if path != source and os.path.exists(path)
            ]
            
            suggestion = ""
            if alternatives:
                suggestion = f" Try one of these existing logs: {', '.join(alternatives)}"
            
            raise CommandError(f"Source not found: {source}.{suggestion}")
            
        if not os.path.isfile(source):
            raise CommandError(f"Not a regular file: {source}")
        if not os.access(source, os.R_OK):
            raise CommandError(f"Read permission denied: {source}")
        if os.path.getsize(source) == 0:
            self.stdout.write(self.style.WARNING("Source file is empty"))