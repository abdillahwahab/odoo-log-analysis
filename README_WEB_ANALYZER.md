# Odoo Log Analyzer - Web Interface

Interactive web-based log analyzer for Odoo server logs with drag-and-drop upload and collapsible sections.

## Features

- **Drag & Drop Upload**: Upload log files (.log, .txt) up to 100MB
- **Interactive Dashboard**: Collapsible sections with search/filter capabilities
- **Performance Metrics**: Identify slow queries and endpoints
- **User Activity Tracking**: Group events by IP address and session
- **JSON Export**: Download full analysis results
- **Real-time Analysis**: Process logs on-the-fly

## Installation

### Prerequisites

```bash
# Install Python dependencies
pip install flask werkzeug
```

### File Structure

```
x_test_rpc/analyze/
├── analyze_log.py          # Core analysis engine
├── web_analyzer.py         # Flask web server
└── templates/
    └── index.html         # Interactive UI
```

## Usage

### 1. Start the Web Server

```bash
cd /path/to/odoo/addons/x_test_rpc/analyze
python web_analyzer.py
```

Expected output:
```
================================================================================
Odoo Log Analyzer Web Interface
================================================================================
Server running at: http://localhost:5000
Upload your log files and get interactive analysis!
================================================================================
 * Running on http://0.0.0.0:5000
```

### 2. Access the Web Interface

Open your browser and navigate to:
```
http://localhost:5000
```

### 3. Upload and Analyze

1. **Drag & drop** your log file or click to browse
2. **Configure options** (optional):
   - **Max Lines**: Limit analysis to first N lines (for testing large files)
   - **Session Gap**: Time threshold in seconds to split sessions (default 1800 = 30 min)
3. Click **Analyze Log File**
4. Wait for processing (progress indicator shown)
5. **Explore results** in collapsible sections

## Web Interface Sections

### Summary Cards
Quick overview with 4 key metrics:
- **Total Events**: Number of parsed log entries
- **Unique IPs**: Distinct client IP addresses
- **HTTP Requests**: Total HTTP request count
- **Slow Requests**: Requests exceeding performance thresholds

### Performance Metrics
Expandable section showing:
- Average and P95 response times
- Slow query detection (query_time > 1s)
- Slow request detection (total_time > 3s)
- **Slowest Endpoints** table ranked by average time

### Top Active IP Addresses
Table with search functionality:
- IP address with event counts
- Session count per IP
- Error count with color-coded badges

### Event Type Distribution
Searchable table showing:
- Event type breakdown
- Count and percentage of total
- Easy identification of most frequent operations

### Full Analysis Data (JSON)
Complete analysis results:
- Collapsible JSON viewer with syntax highlighting
- **Download JSON** button for offline analysis
- Includes all detailed metrics and timelines

## Configuration Options

### Max Lines (Optional)
**Purpose**: Limit log parsing for quick testing or memory management

**Use Cases**:
- Test analyzer on first 10,000 lines: `10000`
- Quick preview without full analysis
- Memory-constrained environments

**Default**: Empty (process entire file)

### Session Gap (Seconds)
**Purpose**: Define inactivity threshold to split user sessions

**Use Cases**:
- **1800** (30 min): Default web session timeout
- **600** (10 min): More granular session tracking
- **3600** (1 hour): Long-running batch processes

**Default**: `1800`

## Performance Considerations

### Upload Limits
- **Max file size**: 100MB (configurable in `web_analyzer.py`)
- **Allowed formats**: `.log`, `.txt`

### Processing Time
- **Small logs** (< 10k lines): < 1 second
- **Medium logs** (100k lines): 5-10 seconds
- **Large logs** (1M lines): 1-2 minutes

**Tip**: Use `max_lines` parameter for initial testing on large files.

### Memory Usage
- Entire log loaded into memory during processing
- **Estimate**: ~500MB RAM per 1M lines
- For logs > 5M lines, use command-line analyzer with streaming

## API Endpoints

### GET /
Main upload interface (HTML page)

### POST /upload
Log file upload and analysis endpoint

**Request**:
- Method: `POST`
- Content-Type: `multipart/form-data`
- Fields:
  - `logfile`: File upload
  - `max_lines`: Optional integer
  - `gap_seconds`: Optional integer (default 1800)

**Response** (JSON):
```json
{
  "success": true,
  "filename": "odoo.log",
  "summary": {
    "summary": {...},
    "top_ips": [...],
    "performance": {...},
    "slowest_endpoints": [...],
    "top_events": {...}
  },
  "full_data": {...}
}
```

**Error Response**:
```json
{
  "error": "Analysis failed: <error_message>"
}
```

### GET /health
Health check endpoint

**Response**:
```json
{
  "status": "healthy",
  "service": "odoo-log-analyzer"
}
```

## Docker Usage

If running Odoo in Docker, map the analyzer port:

```bash
# Add to docker-compose.yml
services:
  web:
    ports:
      - "8069:8069"
      - "5000:5000"  # Log analyzer port
```

Or run analyzer outside container:

```bash
# Export logs from container
docker logs odoo16-docker-dev-web-1 > /tmp/odoo.log

# Run analyzer on host
cd /path/to/analyze
python web_analyzer.py

# Access at http://localhost:5000
```

## Troubleshooting

### Issue: "No module named 'flask'"
**Solution**: Install dependencies
```bash
pip install flask werkzeug
```

### Issue: "Port 5000 already in use"
**Solution**: Change port in `web_analyzer.py`:
```python
app.run(host='0.0.0.0', port=5001, debug=True)  # Use 5001 instead
```

### Issue: "File too large" error
**Solution**: Increase max upload size in `web_analyzer.py`:
```python
app.config['MAX_CONTENT_LENGTH'] = 500 * 1024 * 1024  # 500MB
```

### Issue: Analysis takes too long
**Solution**: Use `max_lines` parameter to analyze only first N lines:
```
Max Lines: 50000
```

### Issue: "Analysis failed: ParseError"
**Solution**: Check log format compatibility. Analyzer expects Odoo log format:
```
2025-12-18 07:25:10,377 379 WARNING sentratimur odoo.modules.module: Message
```

## Production Deployment

For production use, replace Flask development server with gunicorn:

```bash
# Install gunicorn
pip install gunicorn

# Run with gunicorn (4 workers)
gunicorn -w 4 -b 0.0.0.0:5000 web_analyzer:app
```

Or use uwsgi:

```bash
# Install uwsgi
pip install uwsgi

# Run with uwsgi
uwsgi --http 0.0.0.0:5000 --wsgi-file web_analyzer.py --callable app --processes 4
```

## Security Notes

### For Internal Use Only
- **No authentication** implemented by default
- Uploaded files stored in `/tmp/log_uploads` with timestamps
- **Do not expose** to public internet without adding:
  - Authentication (e.g., Flask-Login)
  - Rate limiting
  - File scanning for malicious content

### Recommended: Nginx Reverse Proxy

```nginx
server {
    listen 80;
    server_name log-analyzer.internal;
    
    # Restrict to internal network
    allow 192.168.0.0/16;
    deny all;
    
    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
    
    # Increase upload size limit
    client_max_body_size 100M;
}
```

## Keyboard Shortcuts

- **Ctrl+F / Cmd+F**: Search in current section (use search boxes)
- **Click section headers**: Expand/collapse sections
- **Download JSON**: Export full data for external tools

## Tips & Best Practices

1. **Start with small samples**: Use `max_lines` to test on 10k lines first
2. **Monitor slow endpoints**: Check "Slowest Endpoints" table regularly
3. **Track error patterns**: Search for specific error types in events
4. **Export JSON for trending**: Download and compare analysis over time
5. **Adjust session gap**: Use shorter gaps (600s) for API-heavy workloads

## Future Enhancements

- [ ] Add charts (Chart.js integration already included)
- [ ] Historical comparison mode
- [ ] Live log streaming from docker container
- [ ] Email alerts for high error rates
- [ ] Multi-file comparison
- [ ] Export to PDF/Excel

## Support

For issues or feature requests, contact: Propertek Development Team

**Version**: 1.0.0  
**Last Updated**: 2025-12-18
