#!/bin/bash
# Quick start script for Odoo Log Analyzer Web Interface
# Usage: ./start_web_analyzer.sh

# Color codes for output
GREEN='\033[0;32m'
BLUE='\033[0;34m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}Odoo Log Analyzer - Web Interface${NC}"
echo -e "${BLUE}========================================${NC}"
echo ""

# Check if Python is installed
if ! command -v python3 &> /dev/null; then
    echo -e "${RED}Error: Python 3 is not installed${NC}"
    exit 1
fi

echo -e "${GREEN}[1/3] Checking dependencies...${NC}"

# Check if Flask is installed
if ! python3 -c "import flask" 2>/dev/null; then
    echo -e "${BLUE}Flask not found. Installing dependencies...${NC}"
    pip3 install -r requirements.txt
    
    if [ $? -ne 0 ]; then
        echo -e "${RED}Error: Failed to install dependencies${NC}"
        echo -e "Please run manually: pip3 install -r requirements.txt"
        exit 1
    fi
else
    echo -e "${GREEN}Dependencies OK${NC}"
fi

echo ""
echo -e "${GREEN}[2/3] Creating upload directory...${NC}"

# Create upload directory if not exists
UPLOAD_DIR="/tmp/log_uploads"
mkdir -p "$UPLOAD_DIR"
echo -e "${GREEN}Upload directory: $UPLOAD_DIR${NC}"

echo ""
echo -e "${GREEN}[3/3] Starting web server...${NC}"
echo ""
echo -e "${BLUE}========================================${NC}"
echo -e "${GREEN}Server starting at: http://localhost:5000${NC}"
echo -e "${BLUE}========================================${NC}"
echo ""
echo -e "Press ${RED}CTRL+C${NC} to stop the server"
echo ""

# Start Flask app
python3 web_analyzer.py
