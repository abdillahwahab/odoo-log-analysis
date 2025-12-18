"""Odoo Log Analyzer - User Activity and Performance Analysis.

Analyzes Odoo server logs to extract user activities, performance metrics,
worker processes, and database operations.

Time Complexity: O(n) where n is number of log lines
Space Complexity: O(n) for storing parsed events

Author: Propertek Development Team
Version: 2.0.0
"""
import re
import json
from datetime import datetime, timedelta
from collections import defaultdict, Counter

# Konfigurasi pola untuk Odoo log format
# Odoo log format: 2025-12-18 07:25:10,377 or 2025-12-18T07:25:10.377949601Z
TIMESTAMP_PATTERNS = [
    r'(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3})',         # Odoo format with comma
    r'(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)', # ISO 8601 with microseconds
    r'(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)',  # Standard format
    r'(?P<ts>\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2})',             # DD/MM/YYYY format
]

# Odoo log structure: [timestamp] [PID] [LEVEL] [database] [module]: [message]
ODOO_LOG_PATTERN = r'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3} (?P<pid>\d+) (?P<level>\w+) (?P<database>[\w\?]+) (?P<module>[\w\.]+):'

# Extract IP address and user from werkzeug logs
IP_PATTERN = r'(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'

# Session extraction from cookies or headers (if present in logs)
SESSION_PATTERNS = [
    r'session_id=(?P<sid>[\w\-]+)',
    r'sid=(?P<sid>[\w\-]+)',
    r'session=(?P<sid>[\w\-]+)',
]

# User patterns (may appear in HTTP requests or custom logs)
USER_PATTERNS = [
    r'user_id=(?P<user>[\w\-\.@]+)',
    r'uid=(?P<user>[\w\-\.@]+)',
    r'login=(?P<user>[\w\-\.@]+)',
    r'user=(?P<user>[\w\-\.@]+)',
]

# Odoo-specific event patterns with performance metrics
# Performance data in werkzeug: "POST /path HTTP/1.1" 200 - queries_count query_time total_time
HTTP_PERFORMANCE_PATTERN = r'"(?P<method>GET|POST|PUT|DELETE|PATCH) (?P<path>/[^"]*) HTTP/[\d\.]+" (?P<status>\d+) - (?P<queries>\d+) (?P<query_time>[\d\.]+) (?P<total_time>[\d\.]+)'

EVENT_PATTERNS = [
    # HTTP requests with performance metrics (most important for user activity)
    (HTTP_PERFORMANCE_PATTERN, 'http:{method} {path}'),
    
    # Worker process events
    (r'Worker WorkerHTTP \((?P<worker_pid>\d+)\) (?P<state>alive|stopped|timeout)', 'worker:{state}'),
    
    # Database and registry operations
    (r'Invalidating all model caches', 'cache:invalidate'),
    (r'Generating routing map for key (?P<key>\S+)', 'routing:generate'),
    
    # Module operations
    (r'Missing `(?P<field>\w+)` key in manifest for \'(?P<module>[\w_]+)\'', 'module:warning:{module}'),
    (r'module (?P<module>[\w_]+): (?P<operation>loading|loaded|installing|installed)', 'module:{operation}'),
    
    # RPC and controller calls
    (r'<function ([\w\.]+)> called', 'rpc:call'),
    (r'called ignoring args', 'rpc:warning'),
    
    # Error and exception patterns
    (r'(?i)\bERROR\b.*?(?P<error_type>\w+Error|Exception)', 'error:{error_type}'),
    (r'(?i)\bWARNING\b', 'warning'),
    (r'(?i)Traceback', 'exception:traceback'),
]

def pro_parse_timestamp(ts_str):
    """Parse timestamp from various Odoo log formats.
    
    Handles Odoo's comma-separated milliseconds (2025-12-18 07:25:10,377)
    and standard ISO 8601 formats.
    
    Time Complexity: O(1) - tries fixed number of formats
    
    Args:
        ts_str: Timestamp string from log line
        
    Returns:
        datetime object or None if parsing fails
    """
    # Replace Odoo's comma separator with period for strptime
    ts_normalized = ts_str.replace(',', '.')
    
    # Try each format in order of likelihood (performance optimization)
    formats = [
        "%Y-%m-%d %H:%M:%S.%f",      # Odoo default: 2025-12-18 07:25:10.377
        "%Y-%m-%dT%H:%M:%S.%fZ",     # ISO with microseconds and Z
        "%Y-%m-%dT%H:%M:%S.%f",      # ISO with microseconds
        "%Y-%m-%dT%H:%M:%S",         # ISO without microseconds
        "%Y-%m-%d %H:%M:%S",         # Standard without microseconds
        "%d/%m/%Y %H:%M:%S",         # European format
    ]
    
    for fmt in formats:
        try:
            return datetime.strptime(ts_normalized, fmt)
        except ValueError:
            continue
    
    # Fallback: try isoformat parsing
    try:
        return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
    except Exception:
        return None

def pro_extract_odoo_metadata(line):
    """Extract Odoo-specific metadata from log line.
    
    Parses: PID, log level, database name, module name from Odoo log format:
    2025-12-18 07:25:10,377 379 WARNING sentratimur odoo.modules.module: Message
    
    Time Complexity: O(1) - single regex match
    
    Args:
        line: Raw log line string
        
    Returns:
        dict with keys: pid, level, database, module (None if not found)
    """
    match = re.search(ODOO_LOG_PATTERN, line)
    if match:
        return {
            'pid': match.group('pid'),
            'level': match.group('level'),
            'database': match.group('database') if match.group('database') != '?' else None,
            'module': match.group('module'),
        }
    return {'pid': None, 'level': None, 'database': None, 'module': None}

def pro_extract_http_performance(line):
    """Extract HTTP request performance metrics from werkzeug logs.
    
    Parses: "POST /web/webclient/version_info HTTP/1.1" 200 - 7 0.029 0.643
    - queries: number of database queries
    - query_time: time spent in database queries (seconds)
    - total_time: total request processing time (seconds)
    
    Time Complexity: O(1) - single regex match
    
    Args:
        line: Raw log line containing werkzeug HTTP log
        
    Returns:
        dict with performance metrics or empty dict if not HTTP log
    """
    match = re.search(HTTP_PERFORMANCE_PATTERN, line)
    if match:
        return {
            'method': match.group('method'),
            'path': match.group('path'),
            'status': int(match.group('status')),
            'queries': int(match.group('queries')),
            'query_time': float(match.group('query_time')),
            'total_time': float(match.group('total_time')),
        }
    return {}

def pro_extract_ip_address(line):
    """Extract IP address from werkzeug HTTP logs.
    
    Time Complexity: O(1)
    
    Args:
        line: Raw log line
        
    Returns:
        IP address string or None
    """
    match = re.search(IP_PATTERN, line)
    return match.group('ip') if match else None

def pro_extract_first(patterns, text, group='user'):
    """Extract first matching pattern group from text.
    
    Time Complexity: O(p) where p is number of patterns
    
    Args:
        patterns: List of regex patterns
        text: Text to search in
        group: Group name to extract
        
    Returns:
        Matched group value or None
    """
    for p in patterns:
        m = re.search(p, text)
        if m and group in m.groupdict():
            return m.group(group)
    return None

def pro_detect_event(text):
    """Detect event type and extract metadata from log line.
    
    For HTTP requests, also extracts performance metrics (queries, timing).
    
    Time Complexity: O(p) where p is number of event patterns
    
    Args:
        text: Log line text
        
    Returns:
        Tuple of (event_name, metadata_dict)
    """
    # Check HTTP performance pattern first (most common user activity)
    perf_data = pro_extract_http_performance(text)
    if perf_data:
        method = perf_data.get('method', 'UNKNOWN')
        path = perf_data.get('path', '/')
        event_name = f"http:{method} {path}"
        return event_name, perf_data
    
    # Try other event patterns
    for pat, template in EVENT_PATTERNS:
        m = re.search(pat, text)
        if m:
            gd = m.groupdict()
            # Fill template fields if any
            try:
                event_name = template.format(**{k: v for k, v in gd.items() if v is not None})
            except Exception:
                event_name = template
            return event_name, gd
    
    return None, {}

def pro_parse_line(line):
    """Parse single Odoo log line into structured data.
    
    Extracts:
    - Timestamp (with Odoo comma-separated milliseconds)
    - Worker PID and database name
    - Event type (HTTP request, worker status, module operation, etc.)
    - Performance metrics for HTTP requests
    - IP address for client requests
    - Error/warning flags
    
    Time Complexity: O(1) - fixed number of regex patterns
    Space Complexity: O(1) - single dict per line
    
    Args:
        line: Raw log line from Odoo server
        
    Returns:
        dict with structured log data
    """
    # Clean control characters (docker log prefixes like \x1b[0m or �)
    clean_line = re.sub(r'[^\x20-\x7E\r\n\t]', '', line)
    
    # Extract timestamp
    ts = None
    for p in TIMESTAMP_PATTERNS:
        m = re.search(p, clean_line)
        if m:
            ts = pro_parse_timestamp(m.group('ts'))
            break
    
    # Extract Odoo-specific metadata
    odoo_meta = pro_extract_odoo_metadata(clean_line)
    
    # Extract user and session (may not be present in server logs)
    user = pro_extract_first(USER_PATTERNS, clean_line, 'user')
    sid = pro_extract_first(SESSION_PATTERNS, clean_line, 'sid')
    
    # Extract IP address (from werkzeug logs)
    ip_address = pro_extract_ip_address(clean_line)
    
    # Detect event and extract metadata (including performance metrics)
    event_name, event_meta = pro_detect_event(clean_line)
    
    # Flag errors and warnings
    is_error = bool(re.search(r'\bERROR\b', clean_line, re.IGNORECASE))
    is_warning = bool(re.search(r'\bWARNING\b', clean_line, re.IGNORECASE))
    is_exception = bool(re.search(r'\b(Exception|Traceback)\b', clean_line, re.IGNORECASE))
    
    return {
        'raw': clean_line.rstrip('\n'),
        'timestamp': ts,
        'pid': odoo_meta['pid'],
        'level': odoo_meta['level'],
        'database': odoo_meta['database'],
        'module': odoo_meta['module'],
        'user': user,
        'session': sid,
        'ip_address': ip_address,
        'event': event_name,
        'meta': event_meta,
        'is_error': is_error or is_exception,
        'is_warning': is_warning,
        'is_exception': is_exception,
        # Performance metrics (only present for HTTP requests)
        'queries': event_meta.get('queries'),
        'query_time': event_meta.get('query_time'),
        'total_time': event_meta.get('total_time'),
        'http_status': event_meta.get('status'),
    }

def pro_sessionize(events, gap_seconds=1800):
    """Group events into sessions based on time gaps.
    
    A new session starts when gap between consecutive events exceeds gap_seconds.
    Default 30 minutes (1800s) aligns with typical web session timeouts.
    
    Time Complexity: O(n log n) - dominated by sorting
    Space Complexity: O(n) - stores all events in session lists
    
    Args:
        events: List of event dicts with 'timestamp' field
        gap_seconds: Maximum gap between events in same session (default 1800)
        
    Returns:
        List of sessions, where each session is a list of events
    """
    sessions = []
    if not events:
        return sessions
    
    # Sort by timestamp (O(n log n))
    events = sorted(events, key=lambda e: e['timestamp'] or datetime.min)
    
    # Group into sessions based on time gaps (O(n))
    cur = [events[0]]
    for ev in events[1:]:
        prev_ts = cur[-1]['timestamp'] or datetime.min
        ev_ts = ev['timestamp'] or datetime.min
        
        # Check if time gap exceeds threshold
        if (ev_ts - prev_ts).total_seconds() > gap_seconds:
            sessions.append(cur)
            cur = [ev]
        else:
            cur.append(ev)
    
    # Add final session
    sessions.append(cur)
    return sessions

def pro_analyze_user_activity(log_path, gap_seconds=1800, max_lines=None):
    """Analyze Odoo log file for user activity and performance metrics.
    
    Groups events by:
    - IP address (primary grouping for user identification)
    - Database name (multi-tenant support)
    - Worker PID (process tracking)
    
    Extracts performance metrics:
    - HTTP request timing (query_time, total_time)
    - Database query counts
    - Error rates and types
    
    Time Complexity: O(n log n) - dominated by sorting for sessionization
    Space Complexity: O(n) - stores all parsed events
    
    Args:
        log_path: Path to Odoo log file
        gap_seconds: Session timeout threshold (default 1800 = 30 min)
        max_lines: Optional limit for testing (default None = process all)
        
    Returns:
        dict with comprehensive analysis results
    """
    # Group events by IP address (primary user identifier)
    ip_events = defaultdict(list)
    db_events = defaultdict(list)
    worker_events = defaultdict(list)
    global_events = []
    
    # Performance tracking
    http_requests = []
    slow_queries = []  # requests with query_time > 1s
    slow_requests = []  # requests with total_time > 3s
    
    total_lines = 0
    parse_errors = 0
    
    print(f"[INFO] Starting log analysis: {log_path}")
    
    with open(log_path, 'r', encoding='utf-8', errors='ignore') as f:
        for i, line in enumerate(f):
            if max_lines and i >= max_lines:
                break
            
            total_lines += 1
            
            try:
                parsed = pro_parse_line(line)
                global_events.append(parsed)
                
                # Group by IP address (main user identifier)
                if parsed['ip_address']:
                    ip_events[parsed['ip_address']].append(parsed)
                
                # Group by database
                if parsed['database']:
                    db_events[parsed['database']].append(parsed)
                
                # Group by worker PID
                if parsed['pid']:
                    worker_events[parsed['pid']].append(parsed)
                
                # Track HTTP performance
                if parsed['queries'] is not None:
                    http_requests.append(parsed)
                    
                    # Identify slow operations (query_time > 1s or total_time > 3s)
                    if parsed['query_time'] and parsed['query_time'] > 1.0:
                        slow_queries.append(parsed)
                    if parsed['total_time'] and parsed['total_time'] > 3.0:
                        slow_requests.append(parsed)
                        
            except Exception as e:
                parse_errors += 1
                if parse_errors <= 10:  # Log first 10 errors only
                    print(f"[ERROR][pro_parse_line][Line {i+1}]: ParseError - {str(e)[:100]}")
    
    print(f"[INFO] Parsed {total_lines} lines, {len(global_events)} events, {parse_errors} errors")
    
    # Build comprehensive analysis
    result = {
        'summary': {
            'total_lines': total_lines,
            'total_events': len(global_events),
            'parse_errors': parse_errors,
            'unique_ips': len(ip_events),
            'unique_databases': len(db_events),
            'unique_workers': len(worker_events),
            'http_requests': len(http_requests),
            'slow_queries_count': len(slow_queries),
            'slow_requests_count': len(slow_requests),
        },
        'by_ip': {},
        'by_database': {},
        'performance': {},
        'overall_event_counts': {},
    }
    
    # Analyze events by IP address (user activity)
    overall_counter = Counter()
    for ip, evs in ip_events.items():
        user_analysis = pro_analyze_user_events(evs, gap_seconds)
        result['by_ip'][ip] = user_analysis
        overall_counter.update(user_analysis['events_by_name'])
    
    # Analyze by database
    for db, evs in db_events.items():
        db_analysis = pro_analyze_user_events(evs, gap_seconds)
        result['by_database'][db] = db_analysis
    
    # Performance analysis
    result['performance'] = pro_analyze_performance(http_requests, slow_queries, slow_requests)
    
    # Overall statistics
    result['overall_event_counts'] = dict(overall_counter.most_common(50))
    
    # Top IPs by activity
    top_ips = sorted(result['by_ip'].items(), key=lambda kv: kv[1]['total_events'], reverse=True)[:20]
    result['top_ips'] = [{'ip': ip, **info} for ip, info in top_ips]
    
    return result

def pro_analyze_user_events(evs, gap_seconds):
    """Analyze events for a single user/IP.
    
    Time Complexity: O(n log n) - sorting for sessionization
    
    Args:
        evs: List of events for this user
        gap_seconds: Session timeout threshold
        
    Returns:
        dict with user-specific analysis
    """
    # Sort events by timestamp
    evs_sorted = sorted(evs, key=lambda e: e['timestamp'] or datetime.min)
    
    # Sessionize by time gap or explicit session ID
    if any(e.get('session') for e in evs_sorted):
        # Group by explicit session ID if available
        sessions_by_sid = defaultdict(list)
        for e in evs_sorted:
            sid = e.get('session') or '__no_sid__'
            sessions_by_sid[sid].append(e)
        sessions = list(sessions_by_sid.values())
    else:
        sessions = pro_sessionize(evs_sorted, gap_seconds=gap_seconds)
    
    # Count events by type
    event_names = [e['event'] or 'unknown' for e in evs_sorted]
    event_counter = Counter(event_names)
    
    # Error analysis
    errors = [e for e in evs_sorted if e['is_error']]
    warnings = [e for e in evs_sorted if e.get('is_warning')]
    
    return {
        'total_events': len(evs_sorted),
        'sessions_count': len(sessions),
        'events_by_name': dict(event_counter.most_common()),
        'first_event_ts': evs_sorted[0]['timestamp'].isoformat() if evs_sorted and evs_sorted[0]['timestamp'] else None,
        'last_event_ts': evs_sorted[-1]['timestamp'].isoformat() if evs_sorted and evs_sorted[-1]['timestamp'] else None,
        'errors_count': len(errors),
        'warnings_count': len(warnings),
        'sample_timeline': [
            {
                'ts': e['timestamp'].isoformat() if e['timestamp'] else None,
                'event': e['event'],
                'database': e.get('database'),
                'http_status': e.get('http_status'),
                'total_time': e.get('total_time'),
                'raw': e['raw'][:300]  # truncate for readability
            } for e in evs_sorted[:100]  # limit sample size
        ],
        'sessions': [
            {
                'session_length_seconds': (s[-1]['timestamp'] - s[0]['timestamp']).total_seconds() if s[0]['timestamp'] and s[-1]['timestamp'] else None,
                'events_count': len(s),
                'start_ts': s[0]['timestamp'].isoformat() if s[0]['timestamp'] else None,
                'end_ts': s[-1]['timestamp'].isoformat() if s[-1]['timestamp'] else None,
            } for s in sessions
        ]
    }

def pro_analyze_performance(http_requests, slow_queries, slow_requests):
    """Analyze HTTP request performance metrics.
    
    Calculates:
    - Average/median/p95 query time and total time
    - Query count distribution
    - Slowest endpoints
    
    Time Complexity: O(n log n) - sorting for percentiles
    
    Args:
        http_requests: All HTTP request events with performance data
        slow_queries: Requests with query_time > 1s
        slow_requests: Requests with total_time > 3s
        
    Returns:
        dict with performance statistics
    """
    if not http_requests:
        return {'message': 'No HTTP requests with performance data found'}
    
    # Extract timing data
    query_times = [r['query_time'] for r in http_requests if r['query_time']]
    total_times = [r['total_time'] for r in http_requests if r['total_time']]
    query_counts = [r['queries'] for r in http_requests if r['queries']]
    
    # Calculate percentiles (O(n log n))
    def pro_percentile(data, p):
        if not data:
            return None
        sorted_data = sorted(data)
        idx = int(len(sorted_data) * p / 100)
        return sorted_data[min(idx, len(sorted_data) - 1)]
    
    # Group by endpoint path
    endpoint_times = defaultdict(list)
    for req in http_requests:
        if req.get('meta') and req['meta'].get('path'):
            path = req['meta']['path']
            if req['total_time']:
                endpoint_times[path].append(req['total_time'])
    
    # Calculate average time per endpoint
    endpoint_avg = {path: sum(times) / len(times) for path, times in endpoint_times.items()}
    slowest_endpoints = sorted(endpoint_avg.items(), key=lambda x: x[1], reverse=True)[:10]
    
    return {
        'total_requests': len(http_requests),
        'query_time': {
            'avg': sum(query_times) / len(query_times) if query_times else 0,
            'median': pro_percentile(query_times, 50),
            'p95': pro_percentile(query_times, 95),
            'max': max(query_times) if query_times else 0,
        },
        'total_time': {
            'avg': sum(total_times) / len(total_times) if total_times else 0,
            'median': pro_percentile(total_times, 50),
            'p95': pro_percentile(total_times, 95),
            'max': max(total_times) if total_times else 0,
        },
        'query_count': {
            'avg': sum(query_counts) / len(query_counts) if query_counts else 0,
            'median': pro_percentile(query_counts, 50),
            'max': max(query_counts) if query_counts else 0,
        },
        'slow_queries': len(slow_queries),
        'slow_requests': len(slow_requests),
        'slowest_endpoints': [{'path': path, 'avg_time': time} for path, time in slowest_endpoints],
    }

# Main execution
if __name__ == '__main__':
    import sys
    
    # Usage: python analyze_log.py <log_file_path> [max_lines]
    log_file = '/mnt/extra-addons/x_test_rpc/analyze/odoo-sentratimur.log'
    max_lines = None
    
    if len(sys.argv) > 1:
        log_file = sys.argv[1]
    if len(sys.argv) > 2:
        try:
            max_lines = int(sys.argv[2])
        except ValueError:
            print(f"[ERROR] Invalid max_lines value: {sys.argv[2]}")
            sys.exit(1)
    
    print(f"\n[INFO] Odoo Log Analyzer v2.0.0")
    print(f"[INFO] Analyzing: {log_file}")
    if max_lines:
        print(f"[INFO] Limit: {max_lines} lines")
    print("="*80 + "\n")
    
    try:
        report = pro_analyze_user_activity(log_file, max_lines=max_lines)
        print(json.dumps(report, indent=2, ensure_ascii=False))
    except FileNotFoundError:
        print(f"[ERROR] Log file not found: {log_file}")
        sys.exit(1)
    except Exception as e:
        print(f"[ERROR][main][Unknown]: {type(e).__name__} - {str(e)}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
