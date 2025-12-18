"""Odoo Log Analyzer - Web Interface.

Flask-based web application for interactive log analysis.
Users upload log files and view results in collapsible, searchable interface.

Time Complexity: O(n) for log processing + O(1) for web serving
Space Complexity: O(n) for parsed log data

Author: Propertek Development Team
Version: 1.0.0
"""
from flask import Flask, render_template, request, jsonify
from werkzeug.utils import secure_filename
import os
import json
from datetime import datetime
from analyze_log import pro_analyze_user_activity

# Flask app initialization
app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024  # 100MB max file size
app.config['UPLOAD_FOLDER'] = '/tmp/log_uploads'

# Allowed file extensions
ALLOWED_EXTENSIONS = {'log', 'txt'}

# Create upload directory if not exists
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

def pro_allowed_file(filename):
    """Check if uploaded file has allowed extension.
    
    Time Complexity: O(1)
    
    Args:
        filename: Name of uploaded file
        
    Returns:
        bool: True if extension is allowed
    """
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def pro_format_timestamp(ts):
    """Format timestamp for display.
    
    Args:
        ts: ISO timestamp string or None
        
    Returns:
        Formatted string or 'N/A'
    """
    if not ts:
        return 'N/A'
    try:
        dt = datetime.fromisoformat(ts)
        return dt.strftime('%Y-%m-%d %H:%M:%S')
    except Exception:
        return str(ts)

def pro_summarize_results(analysis_result):
    """Create executive summary from analysis results.
    
    Extracts key metrics for dashboard view without overwhelming detail.
    
    Time Complexity: O(n) where n is number of IPs/databases
    
    Args:
        analysis_result: Full analysis dict from pro_analyze_user_activity
        
    Returns:
        dict with summarized key metrics
    """
    summary = analysis_result.get('summary', {})
    
    # Top active IPs (limit to 10)
    top_ips = []
    for ip_data in analysis_result.get('top_ips', [])[:10]:
        top_ips.append({
            'ip': ip_data.get('ip'),
            'events': ip_data.get('total_events', 0),
            'sessions': ip_data.get('sessions_count', 0),
            'errors': ip_data.get('errors_count', 0),
        })
    
    # Performance summary
    perf = analysis_result.get('performance', {})
    perf_summary = {
        'total_requests': perf.get('total_requests', 0),
        'slow_queries': perf.get('slow_queries', 0),
        'slow_requests': perf.get('slow_requests', 0),
        'avg_query_time': round(perf.get('query_time', {}).get('avg', 0), 3),
        'avg_total_time': round(perf.get('total_time', {}).get('avg', 0), 3),
        'p95_total_time': round(perf.get('total_time', {}).get('p95', 0), 3),
    }
    
    # Top slowest endpoints
    slowest = perf.get('slowest_endpoints', [])[:5]
    
    # Event type distribution (top 15)
    event_counts = analysis_result.get('overall_event_counts', {})
    top_events = dict(list(event_counts.items())[:15])
    
    return {
        'summary': summary,
        'top_ips': top_ips,
        'performance': perf_summary,
        'slowest_endpoints': slowest,
        'top_events': top_events,
    }

@app.route('/')
def pro_index():
    """Render main upload page.
    
    Returns:
        HTML template for log upload
    """
    return render_template('index.html')

@app.route('/upload', methods=['POST'])
def pro_upload_file():
    """Handle log file upload and analysis.
    
    Validates file, processes with analyzer, returns JSON results.
    
    Time Complexity: O(n) where n is log file lines
    
    Returns:
        JSON with analysis results or error message
    """
    # Validate file presence
    if 'logfile' not in request.files:
        return jsonify({'error': 'No file uploaded'}), 400
    
    file = request.files['logfile']
    
    # Check if file selected
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400
    
    # Validate file extension
    if not pro_allowed_file(file.filename):
        return jsonify({'error': 'Invalid file type. Only .log and .txt files allowed'}), 400
    
    try:
        # Get analysis options from form
        max_lines = request.form.get('max_lines', type=int)
        gap_seconds = request.form.get('gap_seconds', 1800, type=int)
        
        # Save uploaded file
        filename = secure_filename(file.filename)
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        safe_filename = f"{timestamp}_{filename}"
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], safe_filename)
        file.save(filepath)
        
        # Analyze log file
        print(f"[INFO] Analyzing uploaded file: {safe_filename}")
        analysis_result = pro_analyze_user_activity(
            filepath, 
            gap_seconds=gap_seconds,
            max_lines=max_lines
        )
        
        # Create executive summary
        summary_result = pro_summarize_results(analysis_result)
        
        # Clean up uploaded file (optional, comment out to keep files)
        # os.remove(filepath)
        
        # Return both full and summary results
        return jsonify({
            'success': True,
            'filename': filename,
            'summary': summary_result,
            'full_data': analysis_result,  # Full data for drill-down
        })
        
    except Exception as e:
        # Error handling with proper logging
        error_msg = f"{type(e).__name__}: {str(e)}"
        print(f"[ERROR][pro_upload_file]: {error_msg}")
        return jsonify({'error': f"Analysis failed: {error_msg}"}), 500

@app.route('/health')
def pro_health_check():
    """Health check endpoint.
    
    Returns:
        JSON status response
    """
    return jsonify({'status': 'healthy', 'service': 'odoo-log-analyzer'})

if __name__ == '__main__':
    # Run development server
    # For production, use gunicorn or uwsgi
    print("=" * 80)
    print("Odoo Log Analyzer Web Interface")
    print("=" * 80)
    print("Server running at: http://localhost:5000")
    print("Upload your log files and get interactive analysis!")
    print("=" * 80)
    
    # Note: use_reloader=False to avoid watchdog version conflicts in Docker
    # Set debug=True for error messages, but disable auto-reloader
    app.run(host='0.0.0.0', port=5000, debug=True, use_reloader=False)
