import os
import re
import json
import logging
from datetime import datetime
from monitor.models import LogEntry

#configuring logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")

class LogParser:
    """Base class for parsing different log formats"""
    def parse_line(self, line):
        """Parse a single log line and return structured data"""
        raise NotImplementedError("subclasses must implement parse_line")
    
class SyslogParser(LogParser):
    """Parser for standard syslog format"""
    #Basic syslog pattern: <timestamp> <hostname> <process>[<pid>]: <message>
    SYSLOG_PATTERN = r"(\w{3}\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+([^:]+)(?:\[(\d+)\])?:\s+(.+)"

    def parse_line(self, line):
        match = re.search(self.SYSLOG_PATTERN, line)
        if not match:
            return None
        
        timestamp_str, hostname, process, pid, message = match.groups()
        try:
            #Handle various timestamp formats
            current_year = datetime.now().year
            timestamp_with_year = f"{timestamp_str} {current_year}"
            timestamp = datetime.strptime(timestamp_with_year, "%b %d %H:%M:%S %Y")
        except ValueError:
            timestamp = datetime.now()
        
        return {
            "timestamp": timestamp,
            "source": f"{hostname}/{process}",
            "log_level": self._determine_log_level(message),
            "message": message,
            "additional_data": {
                "hostname": hostname,
                "process": process,
                "pid": int(pid) if pid else None
            }
        }
    
    def _determine_log_level(self, message):
        """Determine log level based on message content"""
        levels = {
            "CRITICAL": r"\b(critical|crit|fatal|emerg)\b",
            "ERROR": r"\b(error|err|failure|failed)\b",
            "WARNING": r"\b(warn|warning)\b",
            "INFO": r"\b(info|information|notice)\b",
            "DEBUG": r"\b(debug)\b"
        }
        for level, pattern in levels.items():
            if re.search(pattern, message, re.IGNORECASE):
                return level
            
        return "INFO"
        

class ApacheLogParser(LogParser):
    """Parser for Apache access log format"""
    #using common Apache log format
    APACHE_PATTERN = r'(\S+) (\S+) (\S+) \[([\w:/]+\s[+\-]\d{4})\] "(\S+) (\S+)\s*(\S*)" (\d{3}) (\S+)'
    
    def parse_line(self, line):
        match = re.search(self.APACHE_PATTERN, line)
        if not match:
            return None
        
        client_ip, identity, user, timestamp_str, method, path, protocol, status, size = match.groups()
        try:
            timestamp = datetime.strptime(timestamp_str, "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            timestamp = datetime.now()

        return {
            "timestamp": timestamp,
            "source": "apache/access",
            "log_level": "INFO" if status.startswith("2") or status.startswith("3") else "ERROR",
            "message": f"{method} {path} {status}",
            "additional_data": {
                "client_ip": client_ip,
                "method": method,
                "path": path,
                "protocol": protocol,
                "status": int(status),
                "size": int(size) if size.isdigit() else 0
            }
        }
    
class LogCollector:
    """Collects and processes logs from various sources"""
    def __init__(self):
        self.parsers = {
            "syslog": SyslogParser(),
            "apache": ApacheLogParser(),
            # add more parsers when needed
        }

    def collect_from_file(self, file_path, log_type="syslog", max_entries=1000):
        """Collect logs from a file"""
        parser = self.parsers.get(log_type)
        if not parser:
            raise ValueError(f"No parser available for log type: {log_type}")
        
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"Log file not found: {file_path}")
        
        entries = []
        with open(file_path, "r", errors="ignore") as f:
            for line in f.readlines()[-max_entries:]:
                parsed_entry = parser.parse_line(line.strip())
                if parsed_entry:
                    entries.append(parsed_entry)
        
        logging.info(f"Collected {len(entries)} logs from {file_path}")
        return entries
    
    def store_entries(self, entries):
        """store parsed log entries in the database"""
        log_objects = []
        for entry in entries:
            log_objects.append(
                LogEntry(
                timestamp=entry["timestamp"],
                source=entry["source"],
                log_level = entry["log_level"],
                message=entry["message"],
                additional_data=entry["additional_data"]
                )
            )
        if log_objects:
            LogEntry.objects.bulk_create(log_objects)
            logging.info(f"Stored {len(log_objects)} logs in the database.")
        return len(log_objects)