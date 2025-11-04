from django.core.management.base import BaseCommand, CommandError
from monitor.collectors.network_analyzer import NetworkTrafficAnalyzer
import time
import signal
import logging

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    """
    Network traffic monitoring command with:
    interface selection
    BPF filtering
    Cofigurable duration
    Graceful shtudown
    Error handling
    """
    help = "Monitor and analyze network traffic patterns"

    #specify the network interface to capture packets from i.e, eth0, wlan0 making it required
    def add_arguments(self, parser):
        parser.add_argument(
            "-i", "--interface",
            type=str,
            required=True,
            help="Network interface to monitor",
        )

        #apply a BPF(Berkeley packet filter) to capture only specific traffic (e.g., only HTTP traffic)
        parser.add_argument(
            "-f", "--filter",
            type=str,
            help="BPF filter string (e.g., 'tcp port 80')",
            default=""
        )
        parser.add_argument(
            "--promiscuous",
            action="store_true",
            help="Enable promiscuous mode"
        )
        parser.add_argument(
            "--buffer-size",
            type=int,
            default=1024,
            help="Capture buffer size in KB"
        )

        #specify how long to run the monitor(0, running indefinite)
        parser.add_argument(
            "-d", "--duration",
            type=int,
            help="Duration to monitor in seconds (0 for indefinite)",
            default=0
        )

    def handle(self, *args, **options):
        analyzer = NetworkTrafficAnalyzer()
        self.setup_graceful_shutdown(analyzer)

        try:
            self.validate_interface(options["interface"])
            self.start_monitoring(analyzer, options)
        except PermissionError:
            raise CommandError("Requires root privileges for packet capture")
        except Exception as e:
            logger.exception("Monitoring failed")
            raise CommandError (f"monitoring failed: {str(e)}")
    
    def setup_graceful_shutdown(self, analyzer):
        """
        Handle SIGINT/SIGTERM for clean exits
        """
        def handler(signum, frame):
            self.stdout.write(self.style.WARNING("\nShutting down gracefully..."))
            analyzer.stop_capture()
            raise KeyboardInterrupt()
        
        signal.signal(signal.SIGINT, handler)
        signal.signal(signal.SIGTERM, handler)

    def validate_interface(self, interface):
        """Check interface exists"""
        try:
            import netifaces
            available = netifaces.interfaces()
            if interface not in available:
                raise CommandError(f"Invalid interface. Available: {', '.join(available)}")
        except ImportError:
            #Fallback to basic check if netifaces unavailable
            import os
            if not os.path.exists(f"/sys/class/net/{interface}"):
                raise CommandError("Could not verify interface (install netifaces for better validation)")
        
    def start_monitoring(self, analyzer, options):
        """
        Core monitoring logic
        """
        self.stdout.write(
            self.style.SUCCESS(
                f"Starting capture on {options['interface']}\n"
                f"Filter: {options['filter'] or 'None'}\n"
                f"Duration: {options['duration'] or 'indefinitiely'}s"
            )
        )

        analyzer.start_capture(
            interface=options["interface"],
            filter_str=options["filter"],
            promiscuous=options["promiscuous"],
            buffer_size=options["buffer_size"]
        )

        if options["duration"] > 0:
            time.sleep(options["duration"])
            analyzer.stop_capture()
            self.stdout.write(self.style.SUCCESS("Completed scheduled capture"))

        else:
            self.stdout.write("Running indefinitely (Ctrl+C to stop)")
            while analyzer.running:
                time.sleep(0.5)