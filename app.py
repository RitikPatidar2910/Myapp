import streamlit as st
import subprocess
import pandas as pd
import nmap
import json
import re
import shodan
import requests
import os
import socket
import ipaddress
import base64
import jsbeautifier
import sqlite3
import shutil
import pickle
import time
import random
import signal
import uuid
from urllib.parse import urlparse, urlunparse, parse_qs, urlencode
import urllib3
from itertools import cycle
from bs4 import BeautifulSoup

# --- GLOBAL TECHNOLOGY CONFIGS (Moved here to fix NameError) ---

# Comprehensive Technology Mapping (Text Colors)
TECH_MAP = {
    # PHP Family (Purple)
    'php': '#8892be', 'php3': '#8892be', 'php4': '#8892be', 'php5': '#8892be', 'phtml': '#8892be',
    # ASP / .NET Family (Blue)
    'aspx': '#0078d4', 'asp': '#0078d4', 'ashx': '#0078d4', 'asmx': '#0078d4',
    # Java Family (Red-Orange)
    'jsp': '#ea2d2e', 'jspx': '#ea2d2e', 'do': '#ea2d2e',
    # JavaScript / TS Family (Yellow / Blue)
    'js': '#f7df1e', 'jsx': '#f7df1e', 'ts': '#3178c6', 'tsx': '#3178c6',
    # Python & Ruby
    'py': '#3776ab', 'rb': '#cc342d',
    # Critical / Backups (Red Text)
    'bak': '#ff4b4b', 'old': '#ff4b4b', 'env': '#ff4b4b', 'sql': '#ff4b4b', 
    'zip': '#ff4b4b', 'conf': '#ff4b4b', 'backup': '#ff4b4b', 'tar': '#ff4b4b'
}

# List of extensions that trigger the Red Text highlight
CRITICAL_EXTS = ['bak', 'old', 'env', 'sql', 'zip', 'tar', 'conf', 'backup', '7z', 'gz', 'rar', 'save', 'swp']

# --- GLOBAL UTILITIES (CRITICAL: FUNCTIONS ACCESSIBLE TO ALL TABS) ---

def extract_js_links(js_url):
    """LinkFinder: Extracts hidden endpoints from Javascript source code."""
    regex = r"""(?:"|')((?:/|..|http)[a-zA-Z0-9._/-]+(?:\?[a-zA-Z0-9._=\-&]*)?)(?:"|')"""
    try:
        r = requests.get(js_url, timeout=4, verify=False)
        return list(set(re.findall(regex, r.text))) if r.status_code == 200 else []
    except: return []

# --- GLOBAL UTILITIES (CRITICAL: MUST BE AT TOP) ---
import ipaddress

cdn_networks = [
    # Existing Networks
    ipaddress.ip_network('173.245.48.0/20'), ipaddress.ip_network('103.21.244.0/22'),
    ipaddress.ip_network('103.22.200.0/22'), ipaddress.ip_network('103.31.4.0/22'),
    ipaddress.ip_network('141.101.64.0/18'), ipaddress.ip_network('108.162.192.0/18'),
    ipaddress.ip_network('190.93.240.0/20'), ipaddress.ip_network('188.114.96.0/20'),
    ipaddress.ip_network('197.234.240.0/22'), ipaddress.ip_network('198.41.128.0/17'),
    ipaddress.ip_network('162.158.0.0/15'), ipaddress.ip_network('104.16.0.0/13'),
    ipaddress.ip_network('104.24.0.0/14'), ipaddress.ip_network('172.64.0.0/13'),
    ipaddress.ip_network('131.0.72.0/22'), ipaddress.ip_network('13.32.0.0/15'), 
    ipaddress.ip_network('23.32.0.0/11'),

    # Newly Identified Akamai Subnets
    ipaddress.ip_network('23.0.160.0/22'), ipaddress.ip_network('23.1.32.0/22'),
    ipaddress.ip_network('23.64.0.0/14'), ipaddress.ip_network('23.192.0.0/11'),
    ipaddress.ip_network('104.64.0.0/10'), ipaddress.ip_network('104.96.0.0/12'),
    ipaddress.ip_network('184.24.0.0/13'), ipaddress.ip_network('184.48.0.0/12'),
    ipaddress.ip_network('96.0.0.0/12'), ipaddress.ip_network('2.16.0.0/13'),
]

def is_cdn(ip_str):
    try:
        ip_obj = ipaddress.ip_address(str(ip_str).strip())
        return any(ip_obj in net for net in cdn_networks)
    except: return False

# --- DATABASE INITIALIZATION ---
# --- DATABASE & PERSISTENCE ENGINE ---
def db_init():
    conn = sqlite3.connect("recon_way.db", check_same_thread=False)
    cursor = conn.cursor()
    cursor.execute("CREATE TABLE IF NOT EXISTS logs (id INTEGER PRIMARY KEY, target TEXT UNIQUE, tool TEXT, data BLOB, time TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
    conn.commit()
    return conn

db_conn = db_init()

def save_project_state(project_name):
    if not project_name: return
    try:
        data_blob = pickle.dumps(st.session_state.pipe)
        cursor = db_conn.cursor()
        cursor.execute("INSERT OR REPLACE INTO logs (target, tool, data) VALUES (?, 'PROJECT_STATE', ?)", (project_name, data_blob))
        db_conn.commit()
    except Exception as e: st.error(f"Save Error: {e}")

def load_project_state(project_name):
    cursor = db_conn.cursor()
    cursor.execute("SELECT data FROM logs WHERE target = ? AND tool = 'PROJECT_STATE'", (project_name,))
    row = cursor.fetchone()
    if row:
        st.session_state.pipe = pickle.loads(row[0])
        return True
    return False

def get_all_projects():
    try:
        cursor = db_conn.cursor()
        cursor.execute("SELECT target FROM logs WHERE tool = 'PROJECT_STATE' ORDER BY time DESC")
        return [row[0] for row in cursor.fetchall()]
    except: return []

def auto_save():
    if st.session_state.project_name:
        save_project_state(st.session_state.project_name)

# --- JOB MANAGEMENT HELPERS ---
def init_job_store():
    if 'jobs' not in st.session_state.pipe:
        st.session_state.pipe['jobs'] = {}

def register_job(job_type, cmd, log_file, pid):
    init_job_store()
    job_id = str(uuid.uuid4())
    st.session_state.pipe['jobs'][job_id] = {
        "type": job_type,
        "cmd": cmd,
        "log_file": log_file,
        "pid": pid,
        "status": "running",
    }
    return job_id

def refresh_jobs():
    init_job_store()
    jobs = st.session_state.pipe['jobs']
    updated_jobs = {}
    for job_id, info in jobs.items():
        if info["status"] != "running":
            updated_jobs[job_id] = info
            continue
        try:
            os.kill(info["pid"], 0)
            updated_jobs[job_id] = info
        except OSError:
            info["status"] = "finished"
            updated_jobs[job_id] = info
    st.session_state.pipe['jobs'] = updated_jobs

# --- UI CONFIG & ELITE MULTICOLOR DESIGN ---
st.set_page_config(page_title="R3C0N-WAY", layout="wide", page_icon="🚩")

st.markdown("""
    <style>
    /* Global Tactical Aesthetics */
    @keyframes scanner { 0% { background-position: 0% 0%; } 100% { background-position: 0% 100%; } }
    .stApp { 
        background-color: #050505; 
        background-image: 
            linear-gradient(rgba(0, 255, 65, 0.03) 1px, transparent 1px),
            linear-gradient(90deg, rgba(0, 255, 65, 0.03) 1px, transparent 1px);
        background-size: 30px 30px;
        color: #00FF41; 
        font-family: 'Courier New', Courier, monospace; 
    }
    
    /* TOOL HEADER R3CON-WAY */
    .tool-header-container { text-align: center; margin-top: 5px; margin-bottom: 20px; }
    .tool-header {
        font-size: 42px !important; font-weight: 900 !important;
        background: linear-gradient(90deg, #00FFFF, #bc13fe, #FF8C00, #00FFFF);
        background-size: 200% auto;
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        animation: shine 3s linear infinite;
        letter-spacing: 10px; filter: drop-shadow(0 0 15px rgba(0, 255, 255, 0.5));
        border: 2px solid rgba(0, 255, 255, 0.2); display: inline-block;
        padding: 10px 50px; border-radius: 15px; background-color: rgba(0,0,0,0.8);
    }
    @keyframes shine { to { background-position: 200% center; } }

    .stTabs [data-baseweb="tab-list"] {
        flex-wrap: wrap !important;
        gap: 10px !important;
        background: rgba(10,10,10,0.9);
        padding: 15px;
        border-radius: 12px;
        border: 1px solid rgba(0,255,65,0.3);
    }
    .stTabs [data-baseweb="tab"] {
        border-radius: 4px !important;
        padding: 8px 20px !important;
        font-size: 13px !important;
        font-weight: 800 !important;
        border: 1px solid rgba(255,255,255,0.05) !important;
        transition: all 0.2s ease-in-out !important;
        background-color: rgba(255,255,255,0.02) !important;
    }
    
    /* Unique Tab Colors - FIXED & RESTORED */
    .stTabs [data-baseweb="tab"]:nth-child(1) { border-bottom: 3px solid #00FF41 !important; }
    .stTabs [data-baseweb="tab"]:nth-child(2) { border-bottom: 3px solid #00FF41 !important; }
    .stTabs [data-baseweb="tab"]:nth-child(3) { border-bottom: 3px solid #00FFFF !important; }
    .stTabs [data-baseweb="tab"]:nth-child(4) { border-bottom: 3px solid #bc13fe !important; }
    .stTabs [data-baseweb="tab"]:nth-child(5) { border-bottom: 3px solid #FF3131 !important; }
    .stTabs [data-baseweb="tab"]:nth-child(6) { border-bottom: 3px solid #00FFFF !important; }
    .stTabs [data-baseweb="tab"]:nth-child(7) { border-bottom: 3px solid #FFFF00 !important; }
    .stTabs [data-baseweb="tab"]:nth-child(8) { border-bottom: 3px solid #FF8C00 !important; }

    .stTabs [aria-selected="true"] {
        background: rgba(0,255,65,0.1) !important;
        border: 1px solid #00FF41 !important;
        transform: translateY(-2px);
        box-shadow: 0 5px 15px rgba(0,255,65,0.2) !important;
    }

    .marquee-container { width: 100%; overflow: hidden; white-space: nowrap; background: #000; border-bottom: 2px solid #00FF41; padding: 10px 0; margin-top: -30px; }
    .marquee-text {
        display: inline-block; font-size: 20px; font-weight: bold; animation: marquee 15s linear infinite;
        background: linear-gradient(to right, #00FF41, #FFFF00, #FF3131, #e066ff, #00FF41);
        -webkit-background-clip: text; -webkit-text-fill-color: transparent;
    }
    @keyframes marquee { 0% { transform: translateX(100%); } 100% { transform: translateX(-100%); } }
    
    .ascii-art {
        font-size: 6px !important; line-height: 1.1 !important; color: #FF8C00;
        background: #000; padding: 15px; border: 1px solid #FF8C00;
        border-radius: 8px; white-space: pre; text-align: center; margin-bottom: 5px;
        box-shadow: inset 0 0 10px #FF8C00;
    }
    
    .centered-title { text-align: center; margin-bottom: 25px; }

    .stButton>button {
        background: rgba(0, 255, 65, 0.05); color: #00FF41; border: 1px solid #00FF41; border-radius: 4px;
        width: 100%; transition: 0.4s; font-weight: bold;
    }
    .stButton>button:hover {
        background: #00FF41; color: #000; box-shadow: 0 0 25px #00FF41;
    }

    /* Sidebar Styling */
    section[data-testid="stSidebar"] {
        background-color: #0a0a0a !important;
        border-right: 1px solid #00FF41;
    }
    .status-box {
        padding: 5px 10px;
        margin: 2px 0;
        border-radius: 4px;
        background: rgba(255,255,255,0.03);
        font-size: 14px;
    }
    </style>
    <div class="marquee-container"><div class="marquee-text">This R3CON-WAY is created by - Deep Patidar (Kuwait Based Hacker)</div></div>
    """, unsafe_allow_html=True)

# Initialize session state variables
if 'pipe' not in st.session_state:
    st.session_state.pipe = {
        'subs': [], 'url_port_map': [], 'nmap_table': pd.DataFrame(), 'httpx_results': pd.DataFrame(), 
        'archived_data': pd.DataFrame(), 'vulns': pd.DataFrame(), 'intel_ips': pd.DataFrame(), 
        'completed': set(), 'active': None, 'js_discovered': [], 'intel_table': pd.DataFrame(), 
        'fuzz_results': pd.DataFrame(), 'alterx_wordlist': "", 'refresh_key': 0,
        'vt_ips': pd.DataFrame(), 'vt_urls': pd.DataFrame(), 'otx_urls': pd.DataFrame(), 
        'urlscan_urls': pd.DataFrame(), 'sqli_results': pd.DataFrame()
    }

if 'project_name' not in st.session_state:
    st.session_state.project_name = ""

# Poll jobs on every rerun so any tab can see updates
refresh_jobs()

# --- SIDEBAR ---
with st.sidebar:
    st.markdown("### 💾 PROJECT MANAGER")
    projects = get_all_projects()
    if projects:
        selected_project = st.selectbox("📂 Load Project:", ["-- New Session --"] + projects)
        if selected_project != "-- New Session --":
            if st.button("📂 LOAD DATA"):
                if load_project_state(selected_project):
                    st.session_state.project_name = selected_project
                    st.rerun()
    st.divider()

    project_input = st.text_input("Project Name:", value=st.session_state.project_name)
    st.session_state.project_name = project_input 

    st.divider()

    # --- ACTIVE JOBS PANEL ---
    init_job_store()
    if st.session_state.pipe['jobs']:
        st.markdown("### ⚙️ Active Jobs")
        for job_id, info in st.session_state.pipe['jobs'].items():
            status_icon = "🟢" if info["status"] == "running" else "✅"
            st.write(f"{status_icon} **{info['type'].upper()}** ({job_id[:8]})")
    else:
        st.caption("No background jobs running.")

    st.divider() 
    project_name = st.session_state.project_name
    
    st.markdown("""<div class="ascii-art">
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣰⣦⣶⣾⣿⣷⣶⣶⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣶⣿⣟⠯⠓⣉⣩⣩⣩⣭⣝⣻⣿⣶⣄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣴⣾⣿⠗⢡⣴⣿⣿⣿⣿⣿⣿⣿⣿⣿⣧⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢠⣿⣿⠏⣰⣿⣿⣿⣿⣿⣿⣿⠋⣿⣿⣿⣿⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠐⣿⣿⣿⢠⣿⣿⣿⣿⣿⠿⢿⣿⣀⣿⣿⣿⣿⣷⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⣿⣿⣸⣿⣿⣿⠋⠀⠀⠀⣨⣩⠉⠀⢹⣿⠋⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠘⠻⣿⣿⣿⣿⡏⣀⣀⣀⣀⢧⣿⠂⣀⠀⣿⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣿⣶⣿⣿⠗⡤⢤⣀⡉⠊⡱⢋⣉⣉⣷⠄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣿⡝⣿⣿⠀⠈⠙⠿⠃⠀⡇⠽⠛⢻⡏⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⣴⣿⣿⣿⣿⣿⡀⠀⣀⠤⠾⣄⡹⣄⠀⢸⣧⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣿⣿⣿⣋⢹⣿⣿⣷⡾⢄⠀⠀⠀⠀⢈⣶⣿⠿⣿⡄⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⣇⣸⣿⣿⣿⣿⣿⡏⢻⣿⣿⣇⠈⠡⢄⣀⠐⢉⣿⣿⣴⣿⢀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⣿⡿⠟⢻⣿⣿⣿⠀⠀⠻⣿⣿⣷⣤⣄⣠⣴⣿⣿⣿⣿⣿⣿⣇⡂⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⣠⠔⠒⠒⠉⠀⠀⠀⣿⣿⣿⡇⠀⠀⠀⠉⠛⢿⣿⡿⠛⠋⠘⣿⣿⠿⢯⠛⡂⠤⢄⡀⠀⠀⠀⠀
⠀⣠⠊⠁⠀⠀⠀⠀⠀⠀⠀⢻⠁⠀⠸⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠉⠀⠀⠀
⣰⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⢇⠀⠀⢣⠒⠲⠤⣀⡀⠀⡀⣀⠤⠒⠂⠸. ⠈⢱⠀⠀⠀⠀⠀
⠉⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⢆⡀⠀⢣⡀⠀⠈⠀⠈⠀⠃⠀⠀⠀⠰⠧⠀⠚⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠐⠛⠲⠻⠷⠒⠞⠂⠸⠣⠲⠖⠖⠀⠂⠻⠻⠿⠼⠟⠿⠧⠿⠃⠀⠀⠀⠀⠀⠀⠀
    </div>""", unsafe_allow_html=True)
    st.markdown("""<div class="centered-title"><span style="color: #FF3131; font-size: 18px; font-weight: 900; text-shadow: 0 0 15px #FF0000; letter-spacing: 2px; display: block; width: 100%; text-align: center;">!! જય શ્રી કષ્ટભંજન દેવ !!</span></div>""", unsafe_allow_html=True)
    
    scan_mode = st.radio("TARGET TYPE:", ["Domain (DNS)", "CIDR/Single IP"])
    target_input = st.text_input("ENTER TARGET:", placeholder="example.com or 192.168.1.0/24")

    st.title("Settings")
    tool_options = {
        "Subfinder": st.checkbox("Subfinder", value=True),
        "Assetfinder": st.checkbox("Assetfinder", value=True),
        "Findomain": st.checkbox("Findomain", value=True),
        "Subdog": st.checkbox("Subdog", value=True),
        "Amass": st.checkbox("Amass", value=False),
        "OneForAll": st.checkbox("OneForAll", value=False)
    }
    
    st.divider()
    status_container = st.empty()

    def update_feed(active=None, done=None):
        if active: st.session_state.pipe['active'] = active
        if done:
            tool_base = done.split(' (')[0]
            st.session_state.pipe['completed'] = {s for s in st.session_state.pipe['completed'] if tool_base not in s}
            st.session_state.pipe['completed'].add(done)
            st.session_state.pipe['active'] = None
        
        # Check for finished background jobs and mark as completed
        init_job_store()
        for job_id, info in st.session_state.pipe['jobs'].items():
            if info["status"] == "finished":
                st.session_state.pipe['completed'].add(f"{info['type'].upper()} (BG)")
                info["status"] = "parsed"
        
        tools = ["Subfinder", "Subdog", "Assetfinder", "Findomain", "Amass", "Resolver", "Nmap", "HTTPX", "AlterX", "Consolidated"]
        html = ""
        for t in tools:
            if t == st.session_state.pipe['active']:
                html += f"<div class='status-box' style='color:#FFFF00'>🟡 {t}</div>"
            elif any(t in s for s in st.session_state.pipe['completed']):
                label = [s for s in st.session_state.pipe['completed'] if t in s][0]
                html += f"<div class='status-box' style='color:#00FF41'>✅ {label}</div>"
            else:
                html += f"<div class='status-box' style='color:#888'>⚪ {t}</div>"
        status_container.markdown(html, unsafe_allow_html=True)
    
    update_feed()

    if st.button("🗑️ RESET ALL"):
        st.session_state.pipe = {
            'subs': [], 'url_port_map': [], 'nmap_table': pd.DataFrame(), 'httpx_results': pd.DataFrame(), 
            'archived_data': pd.DataFrame(), 'vulns': pd.DataFrame(), 'intel_ips': pd.DataFrame(), 
            'completed': set(), 'active': None, 'js_discovered': [], 
            'intel_table': pd.DataFrame(), # <--- This line fixes the KeyError
            'fuzz_results': pd.DataFrame(), 'alterx_wordlist': "", 'refresh_key': 0
        }

# --- HEADER ---
st.markdown("""<div class="tool-header-container"><div class="tool-header">R3CON-WAY</div></div>""", unsafe_allow_html=True)

# --- RECON HELPERS ---
def clean_subdomain_line(line, target):
    if target not in line: return None
    idx = line.find(target)
    prefix = re.sub(r'[^a-zA-Z0-9.-]', '', line[:idx])
    full = (prefix + target).strip('.- ')
    return full if full else None

def run_tool(cmd_list):
    tool_name = cmd_list[0]
    path = shutil.which(tool_name) or os.path.expanduser(f"~/go/bin/{tool_name}")
    if not path: return ""
    cmd_list[0] = path
    try: return subprocess.run(cmd_list, capture_output=True, text=True, timeout=600).stdout
    except: return ""

def sync_subs():
    if "subs_text_area" in st.session_state:
        raw_text = st.session_state.subs_text_area
        clean_host = target_input.strip().lower()
        extracted = [clean_subdomain_line(l, clean_host) for l in raw_text.split('\n') if clean_subdomain_line(l, clean_host)]
        st.session_state.pipe['subs'] = sorted(list(set(extracted)))
        st.session_state.pipe['refresh_key'] += 1
        update_feed(done=f"Consolidated ({len(st.session_state.pipe['subs'])})")
        auto_save()

# --- TABS ---
# We are defining 12 variables and 12 labels
t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11, t12 = st.tabs([
    "📊 DASHBOARD", "🔍 RECON", "🔌 PORT MAPPING", "🌐 HTTPX PROBE", 
    "📜 URL DISCOVERY", "⚡ VULN SCAN", "🎯 Origin IP Finder", 
    "📡 JS Intelligence", "📂 D-FUZZ", "🚀 Vhost Fuzz", "SQLi", "🐷 TRUFFLEHOG", "Arjun "
])
# ==============================================================================================================================================================
# TAB 0: DASHBOARD (THE ASSET COMMAND CENTER)
# ==============================================================================================================================================================
with t0:
    st.markdown("### 📊 R3CON-WAY Master Intelligence Dashboard")
    
    # --- 1. VHOST & INFRASTRUCTURE INTELLIGENCE (TOP OF DASHBOARD) ---
    st.markdown("#### 🚀 Infrastructure Analysis")
    shodan_df = st.session_state.pipe.get('intel_ips', pd.DataFrame())
    vt_ips = st.session_state.pipe.get('vt_ips', pd.DataFrame())
    
    # Initialize Persistent Resolution Storage if not exists
    if 'resolved_intel_map' not in st.session_state:
        st.session_state.resolved_intel_map = {}
    if 'subnet_scan_results' not in st.session_state:
        st.session_state.subnet_scan_results = {}
    if 'vhost_verify_results' not in st.session_state:
        st.session_state.vhost_verify_results = {}

    # Combine all IP mappings
    vhost_map = {}
    master_ip_intel = [] 
    
    if not shodan_df.empty:
        for _, row in shodan_df.iterrows():
            ip = row['IP Address']
            sub = row['Target']
            if ip not in vhost_map: vhost_map[ip] = set()
            vhost_map[ip].add(sub)
            master_ip_intel.append({"Source": "Shodan", "IP": ip, "Known": sub})
            
    if not vt_ips.empty:
        for _, row in vt_ips.iterrows():
            ip = row['IP Address']
            sub = row['Hostname']
            if ip not in vhost_map: vhost_map[ip] = set()
            vhost_map[ip].add(sub)
            master_ip_intel.append({"Source": "VirusTotal", "IP": ip, "Known": sub})

    # --- COMPACT DYNAMIC RESOLUTION HUD ---
    if master_ip_intel:
        st.markdown("#### 🌐 Global IP Intelligence Pool")
        
        c_ctrl1, c_ctrl2 = st.columns([1, 1])
        with c_ctrl1:
            filter_cdn_active = st.toggle("🛡️ Filter CDN IPs", value=True)
        
        intel_df = pd.DataFrame(master_ip_intel).drop_duplicates()
        unique_ips = intel_df['IP Address'].unique() if 'IP Address' in intel_df.columns else intel_df['IP'].unique()
        
        filtered_ips = [ip for ip in unique_ips if not (filter_cdn_active and is_cdn(ip))]

        with c_ctrl2:
            if st.button("🚀 RESOLVE ALL IPs", use_container_width=True):
                with st.status("Bulk Resolution...", expanded=True) as resolve_status:
                    for ip_addr in filtered_ips:
                        resolve_status.write(f"Probing: {ip_addr}")
                        cmd_res = subprocess.run(["hakip2host"], input=ip_addr, capture_output=True, text=True)
                        resolved_out = cmd_res.stdout.strip()
                        known_subs = list(vhost_map.get(ip_addr, []))
                        if resolved_out:
                            new_host = resolved_out.split(" ")[-1]
                            updated_set = set(known_subs)
                            updated_set.add(new_host)
                            st.session_state.resolved_intel_map[ip_addr] = ", ".join(list(updated_set))
                        else:
                            st.session_state.resolved_intel_map[ip_addr] = ", ".join(known_subs)
                    auto_save()
                    st.rerun()

        # --- SUBNET EXPANSION (NATIVE PYTHON ENGINE) ---
        st.markdown("#### 📡 Subnet Scope Expansion")
        sub_col1, sub_col2 = st.columns([2, 1])
        
        detected_subnets = sorted(list(set([re.sub(r'\.\d+$', '.0/24', ip) for ip in filtered_ips])))
        
        with sub_col1:
            selected_subnet = st.selectbox("Select Subnet to Expand:", detected_subnets)
        
        with sub_col2:
            if st.button("🔍 Expand Subnet", use_container_width=True):
                with st.status(f"Scanning Subnet {selected_subnet}...", expanded=True) as sub_status:
                    clean_target = target_input.strip()
                    sub_status.write(f"Generating IP range for {selected_subnet}...")
                    
                    try:
                        net = ipaddress.ip_network(selected_subnet, strict=False)
                        ip_range = "\n".join([str(ip) for ip in net.hosts()])
                        
                        sub_status.write("Resolving and filtering for your target domain...")
                        final_res = subprocess.run(["hakip2host"], input=ip_range, capture_output=True, text=True)
                        
                        matches = [line for line in final_res.stdout.splitlines() if clean_target in line]
                        st.session_state.subnet_scan_results[selected_subnet] = matches
                    except Exception as e:
                        st.error(f"Expansion Error: {e}")
                st.rerun()

        # --- SUBSET RESULTS WITH FIXED DUP-KEY RESOLUTION ---
        if selected_subnet in st.session_state.subnet_scan_results:
            with st.expander(f"📦 Results for {selected_subnet}", expanded=True):
                results = st.session_state.subnet_scan_results[selected_subnet]
                if results:
                    st.success(f"Found {len(results)} neighboring assets belonging to {target_input}")
                    
                    for idx, line in enumerate(results):
                        parts = line.split(" ")
                        if len(parts) >= 3:
                            ip_val = parts[1]
                            host_val = parts[2]
                            
                            c_v1, c_v2, c_v3 = st.columns([2, 1, 1])
                            c_v1.code(line)
                            
                            if c_v2.button("Verify VHost", key=f"v_curl_{ip_val}_{host_val}_{idx}", use_container_width=True):
                                with st.spinner("Curling..."):
                                    curl_cmd = f"curl -s -k -I -H 'Host: {host_val}' -L https://{ip_val} --max-time 5"
                                    res_curl = subprocess.run(curl_cmd, shell=True, capture_output=True, text=True)
                                    st.session_state.vhost_verify_results[f"{ip_val}_{host_val}_{idx}"] = res_curl.stdout if res_curl.stdout else "No Response / Timeout"
                            
                            if c_v3.button("Add to Recon", key=f"add_recon_{ip_val}_{host_val}_{idx}", use_container_width=True):
                                if host_val not in st.session_state.pipe['subs']:
                                    st.session_state.pipe['subs'].append(host_val)
                                    st.success(f"Added {host_val}")
                                    st.rerun()
                            
                            if f"{ip_val}_{host_val}_{idx}" in st.session_state.vhost_verify_results:
                                st.info(f"**Verification for {host_val} at {ip_val}:**")
                                st.code(st.session_state.vhost_verify_results[f"{ip_val}_{host_val}_{idx}"])

                else:
                    st.info("No neighboring assets matching your target domain were found in this subnet.")

        st.divider()

        # STYLED COMPACT TABLE (WITH FIXED WIDTHS FOR IP AND SERIAL)
        st.markdown("""
            <style>
            .compact-table { width: 100%; border-collapse: collapse; font-size: 13px; color: #00FF41; table-layout: fixed; }
            .compact-table th { border-bottom: 1px solid #00FF41; text-align: left; padding: 4px; color: #00FFFF; overflow: hidden; }
            .compact-table td { padding: 4px 4px; border-bottom: 1px solid rgba(0,255,65,0.1); vertical-align: top; overflow: hidden; word-wrap: break-word; }
            .source-tag { background: rgba(0,255,255,0.1); padding: 1px 4px; border-radius: 3px; font-size: 10px; border: 1px solid rgba(0,255,255,0.3); }
            
            /* Specific Column Widths */
            .col-source { width: 15%; }
            .col-ip { width: 20%; }
            .col-res { width: 45%; }
            .col-action { width: 20%; }
            </style>
        """, unsafe_allow_html=True)

        with st.expander("👁️ View Intelligence Pool", expanded=True):
            if not filtered_ips:
                st.info("No non-CDN IPs found.")
            else:
                st.markdown(f"""
                    <table class="compact-table">
                        <tr>
                            <th class="col-source">SOURCE</th>
                            <th class="col-ip">IP ADDRESS</th>
                            <th class="col-res">SUBDOMAIN RESOLUTION</th>
                            <th class="col-action">ACTION</th>
                        </tr>
                    </table>
                """, unsafe_allow_html=True)
                
                for ip_addr in filtered_ips:
                    srcs = intel_df[intel_df['IP'] == ip_addr]['Source'].unique()
                    src_html = " ".join([f'<span class="source-tag">{s}</span>' for s in srcs])
                    known_subs = list(vhost_map.get(ip_addr, []))
                    current_res = st.session_state.resolved_intel_map.get(ip_addr, ", ".join(known_subs))
                    
                    t_col1, t_col2, t_col3, t_col4 = st.columns([1.5, 2, 4.5, 2])
                    with t_col1:
                        st.markdown(f'<div style="padding-top:10px">{src_html}</div>', unsafe_allow_html=True)
                    with t_col2:
                        st.code(ip_addr)
                    with t_col3:
                        st.markdown(f'<div style="padding-top:10px; font-size:13px; color:#00FF41;">{current_res}</div>', unsafe_allow_html=True)
                    with t_col4:
                        if st.button("Resolve", key=f"mini_res_{ip_addr}", use_container_width=True):
                            cmd_res = subprocess.run(["hakip2host"], input=ip_addr, capture_output=True, text=True)
                            resolved_out = cmd_res.stdout.strip()
                            if resolved_out:
                                new_host = resolved_out.split(" ")[-1]
                                updated_set = set(known_subs); updated_set.add(new_host)
                                st.session_state.resolved_intel_map[ip_addr] = ", ".join(list(updated_set))
                            auto_save()
                            st.rerun()

        # Possible Vhosts - FIXED FORMATTING HERE
        vhost_findings = []
        for ip, subs in vhost_map.items():
            if len(subs) > 1:
                vhost_findings.append({"IP Address": ip, "Count": len(subs), "Subdomains": ", ".join(list(subs))})
        
        if vhost_findings:
            with st.expander("🔥 Possible Vhost Detected", expanded=True):
                st.dataframe(
                    pd.DataFrame(vhost_findings),
                    use_container_width=True,
                    hide_index=True,
                    column_config={
                        "IP Address": st.column_config.TextColumn("IP Address", width="medium"),
                        "Count": st.column_config.NumberColumn("Count", width="small"),
                        "Subdomains": st.column_config.TextColumn("Subdomains", width="large")
                    }
                )

        st.divider()

        # --- 2. METRICS HUD ---
        subs_list = st.session_state.pipe.get('subs', [])
        httpx_res = st.session_state.pipe.get('httpx_results', pd.DataFrame())
        vuln_df = st.session_state.pipe.get('vulns', pd.DataFrame())
        discovery_df = st.session_state.pipe.get('archived_data', pd.DataFrame())

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Total Assets", len(subs_list))
        m2.metric("Live Web Apps", len(httpx_res))
        m3.metric("Security Risks", len(vuln_df))
        m4.metric("Extracted URLs", len(discovery_df))

        if not subs_list:
            st.info("💡 Intelligence Dashboard is empty.")
        else:
            f1, f2 = st.columns([1, 2])
            with f1: show_live_only = st.checkbox("🟢 Only Live Subdomains", value=False)
            with f2: search_dash = st.text_input("🔍 Search Asset Pool:", placeholder="e.g. admin, api...")

            backup_pattern = r"\.(zip|gz|tar|bak|sql|old|7z|env|config|db|sqlite|log|bkp|back|swp|save)$"

            for sub in subs_list:
                if search_dash and search_dash.lower() not in sub.lower(): continue
                sub_httpx = httpx_res[httpx_res['url'].str.contains(sub, case=False, na=False)] if not httpx_res.empty else pd.DataFrame()
                is_live = not sub_httpx.empty
                if show_live_only and not is_live: continue

                all_url_data = []
                sources = [
                    ('Scanner (Tab 4)', discovery_df),
                    ('VirusTotal', st.session_state.pipe.get('vt_urls', pd.DataFrame())),
                    ('AlienVault OTX', st.session_state.pipe.get('otx_urls', pd.DataFrame())),
                    ('urlscan.io', st.session_state.pipe.get('urlscan_urls', pd.DataFrame()))
                ]
                for source_name, df in sources:
                    if not df.empty:
                        col = next((c for c in df.columns if c.lower() == 'url'), None)
                        if col:
                            matches = df[df[col].str.contains(sub, case=False, na=False)][col].tolist()
                            for u in matches: all_url_data.append({"URL": u, "Source": source_name})
                
                heat_score = 0
                if is_live: heat_score += 20
                if any("?" in item['URL'] for item in all_url_data): heat_score += 15
                if any(re.search(backup_pattern, item['URL'].lower()) for item in all_url_data): heat_score += 40
                if not vuln_df.empty and vuln_df['matched-at'].str.contains(sub).any(): heat_score += 25
                
                risk_icon = "🔴" if heat_score >= 60 else "🟠" if heat_score >= 30 else "🟢"
                header = f"{risk_icon} {sub.upper()} | Status: {'LIVE' if is_live else 'UNKNOWN'} | Heat: {heat_score}%"

                with st.expander(header):
                    st.markdown("#### 📡 BOX 1: Server Detail & Technology Stack")
                    c1, c2 = st.columns(2)
                    with c1:
                        h_ip = sub_httpx.iloc[0].get('host', 'N/A') if is_live else "N/A"
                        h_title = sub_httpx.iloc[0].get('title', 'N/A') if is_live else "N/A"
                        st.code(f"Host IP: {h_ip}\nPage Title: {h_title}")
                    with c2:
                        if is_live:
                            tech = sub_httpx.iloc[0].get('tech', [])
                            if isinstance(tech, list):
                                if len(tech) > 0:
                                    st.code("\n".join([f"{i}: {t}" for i, t in enumerate(tech)]))
                                else:
                                    st.code("No Tech Found")
                            elif isinstance(tech, str) and tech.lower() != "nan":
                                st.code(f"0: {tech}")
                            else:
                                st.code("No Tech Found")
                        else: st.info("Target Offline")

                    st.divider()
                    st.markdown("#### 🔗 BOX 2: Comprehensive URL Intelligence")
                    if all_url_data:
                        df_urls = pd.DataFrame(all_url_data).drop_duplicates(subset=['URL'])
                        def style_urls(row):
                            if re.search(backup_pattern, row.URL.lower()): return ['color: #FF3131; font-weight: bold']*len(row)
                            if "?" in row.URL: return ['color: #FF8C00; font-weight: bold']*len(row)
                            return ['']*len(row)
                        st.dataframe(df_urls.style.apply(style_urls, axis=1), use_container_width=True, hide_index=True)
                    else: st.write("No URLs found.")

                    st.divider()
                    st.markdown("#### 🌐 BOX 3: Global IP Mappings")
                    ip_results = []
                    if not shodan_df.empty:
                        s_m = shodan_df[shodan_df['Subdomains'].str.contains(sub, na=False)]
                        for _, r in s_m.iterrows(): ip_results.append({"IP": r['IP Address'], "Source": "Shodan", "Org": r['Org'], "Port": r['Port']})
                    if not vt_ips.empty:
                        v_m = vt_ips[vt_ips['Hostname'].str.contains(sub, na=False)]
                        for _, r in v_m.iterrows(): ip_results.append({"IP": r['IP Address'], "Source": "VirusTotal", "Org": r.get('Provider', 'N/A')})
                    
                    if ip_results:
                        st.dataframe(pd.DataFrame(ip_results).drop_duplicates(), use_container_width=True, hide_index=True)
                    else: st.write("No mappings discovered.")

                    st.divider()
                    st.markdown("#### 🛡️ BOX 5: Hidden Asset Discovery (hakip2host)")
                    unique_ips = list(set([res['IP'] for res in ip_results if res['IP'] != 'N/A']))
                    if not unique_ips:
                        st.info("No mapped IPs found.")
                    else:
                        if st.button(f"📡 Run hakip2host for {sub}", key=f"hak_{sub}"):
                            ip_input = "\n".join(unique_ips)
                            res = subprocess.run(["hakip2host"], input=ip_input, capture_output=True, text=True)
                            if 'hak_results' not in st.session_state.pipe: st.session_state.pipe['hak_results'] = {}
                            st.session_state.pipe['hak_results'][sub] = res.stdout.strip()
                            auto_save()
                            st.rerun()
                        if 'hak_results' in st.session_state.pipe and sub in st.session_state.pipe['hak_results']:
                            st.code(st.session_state.pipe['hak_results'][sub])

            # --- D-FUZZ Intelligence HUD (Dashboard Sync) ---
            fuzz_hits = st.session_state.pipe.get('fuzz_results', pd.DataFrame())
            if not fuzz_hits.empty:
                st.divider()
                st.markdown("#### 📂 D-FUZZ Master Intelligence")
                with st.expander(f"🔥 Discovered Endpoints ({len(fuzz_hits)} hits)", expanded=True):
                    st.dataframe(fuzz_hits, use_container_width=True, hide_index=True)


# ========================================================== End of Tab 0 =========================================================================================

# ==============================================================================================================================================================
# TAB 1: RECON (RECONNAISSANCE & ASSET DISCOVERY)
# ==============================================================================================================================================================
with t1:
    # 1. Initialize Buffers
    if 'subs_passive' not in st.session_state.pipe: st.session_state.pipe['subs_passive'] = []
    if 'subs_active' not in st.session_state.pipe: st.session_state.pipe['subs_active'] = []

    # 2. CREATE LIVE LIST: Master + Passive Buffer + Active Buffer
    live_recon_list = sorted(list(set(st.session_state.pipe['subs'] + st.session_state.pipe['subs_passive'] + st.session_state.pipe['subs_active'])))
    total_unique = len(live_recon_list)
    
    st.markdown(f"### 📡 Global Network Intelligence (Unique Assets: **{total_unique}**)")
    
    # --- 1. BULK RESOLVER & ASN MAPPING ---
    if st.button("🔍 Run Bulk ASN/Network Mapping"):
        current_subs = live_recon_list 
        if not current_subs and not target_input: 
            st.error("No targets found.")
        else:
            with st.status("Resolving Infrastructure...", expanded=True):
                intel_results, resolved_subs = [], []
                scan_pool = list(set([target_input.strip()] + current_subs))
                for host in scan_pool:
                    if not host: continue
                    try:
                        ip_val = socket.gethostbyname(host)
                        resolved_subs.append(host)
                        api_res = run_tool(["curl", "-s", f"https://ipapi.co/{ip_val}/json/"])
                        if api_res:
                            intel = json.loads(api_res)
                            intel_results.append({
                                "Host": host, "IP Address": ip_val, "ASN": intel.get('asn','N/A'), 
                                "Organization": intel.get('org','N/A'), "Network": intel.get('network','N/A'), 
                                "Location": f"{intel.get('city','N/A')}, {intel.get('country_code','N/A')}"
                            })
                    except: continue
                st.session_state.pipe['intel_table'] = pd.DataFrame(intel_results)
                st.session_state.pipe['subs'] = sorted(list(set(resolved_subs)))
                st.session_state.pipe['refresh_key'] += 1
                update_feed(done=f"Resolver ({len(resolved_subs)})")
                if project_name: save_project_state(project_name)
                auto_save()
                st.rerun()

    if not st.session_state.pipe['intel_table'].empty: 
        st.dataframe(st.session_state.pipe['intel_table'], use_container_width=True, hide_index=True)

    st.divider()

    # --- 2. TOOL EXECUTION ENGINE ---
    with st.expander("🛠️ Scan Configuration & Tool Selection", expanded=True):
        mode_col, api_col = st.columns(2)
        with mode_col:
            discovery_mode = st.radio("Strategy:", ["Passive", "Active"], horizontal=True)
        with api_col:
            # RESTORED: API Key Logic for Subfinder
            provider_cfg = ".streamlit/subfinder_providers.yaml"
            use_api = False
            if os.path.exists(provider_cfg):
                use_api = st.checkbox("Use Subfinder API Key (-pc)", value=True)
                st.caption(f"Config found: `{provider_cfg}`")
            else:
                st.caption("No API config found in .streamlit/")

        st.markdown("---")
        master_sel = st.toggle("Select/Deselect All Tools", value=True)
        
        if discovery_mode == "Passive":
            c1, c2, c3 = st.columns(3)
            with c1:
                sel_ofa = st.checkbox("OneForAll", value=master_sel)
                sel_subf = st.checkbox("Subfinder", value=master_sel)
            with c2:
                sel_assetf = st.checkbox("Assetfinder", value=master_sel)
                sel_findom = st.checkbox("Findomain", value=master_sel)
            with c3:
                sel_subdog = st.checkbox("Subdog", value=master_sel)
                sel_amass = st.checkbox("Amass", value=master_sel)
        else:
            sel_sublist = st.checkbox("Sublist3r (Brute Force Mode)", value=master_sel)
            sel_alterx_act = st.checkbox("AlterX Active Resolution", value=master_sel)
            
            st.markdown("##### 📂 Active Fuzzing Wordlist Settings")
            w_col1, w_col2 = st.columns(2)
            with w_col1:
                wordlist_type = st.selectbox("Wordlist Source:", ["Default (DNS_JH_wordlist.txt)", "Upload Custom Wordlist"])
            
            final_wordlist_path = "DNS_JH_wordlist.txt"
            if wordlist_type == "Upload Custom Wordlist":
                uploaded_w = st.file_uploader("Upload .txt wordlist", type=['txt'])
                if uploaded_w:
                    with open("/tmp/custom_wordlist.txt", "wb") as f: f.write(uploaded_w.getbuffer())
                    final_wordlist_path = "/tmp/custom_wordlist.txt"
            update_feed(active="AlterX")
            with open("/tmp/subs_alterx.txt", "w") as f: f.write("\n".join(live_recon_list))
            res = subprocess.run("cat /tmp/subs_alterx.txt | alterx -silent", shell=True, capture_output=True, text=True).stdout
            if res:
                st.session_state.pipe['alterx_wordlist'] = res
                update_feed(done=f"AlterX ({len(res.splitlines())})")
                if project_name: save_project_state(project_name)
                auto_save()
                st.rerun()

    col_r1, col_r2, col_r3, col_r4 = st.columns(4)
    with col_r1:
        if st.button("🚀 EXECUTE SELECTED"):
            clean_host = target_input.strip().lower()
            if not clean_host:
                st.error("Target domain required.")
            else:
                tools_to_run = []
                if discovery_mode == "Passive":
                    if sel_ofa:
                        tools_to_run.append(f"python3 /opt/OneForAll/oneforall.py --target {clean_host} --brute False run")
                    if sel_subf:
                        if use_api and os.path.exists(provider_cfg):
                            tools_to_run.append(f"subfinder -d {clean_host} -pc {provider_cfg} -silent")
                        else:
                            tools_to_run.append(f"subfinder -d {clean_host} -silent")
                    if sel_assetf:
                        tools_to_run.append(f"assetfinder --subs-only {clean_host}")
                    if sel_findom:
                        tools_to_run.append(f"findomain -t {clean_host} -q")
                    if sel_subdog:
                        tools_to_run.append(f"echo {clean_host} | subdog")
                    if sel_amass:
                        tools_to_run.append(f"amass enum -passive -d {clean_host} -silent")
                else:
                    if sel_sublist:
                        tools_to_run.append(f"sublist3r -d {clean_host} -b -w {final_wordlist_path} -t 50")
                if not tools_to_run:
                    st.warning("No tools selected.")
                else:
                    log_file = "/tmp/recon_tools.log"
                    shell_cmd = f'> "{log_file}"; ' + '; '.join([f'echo "=== {cmd.split()[0].upper()} ===" >> "{log_file}"; {cmd} >> "{log_file}" 2>&1; echo "" >> "{log_file}";' for cmd in tools_to_run])
                    proc = subprocess.Popen(shell_cmd, shell=True)
                    job_id = register_job("recon", shell_cmd, log_file, proc.pid)
                    st.info(f"Started Recon background job: {job_id}")
                    auto_save()
                    st.rerun()

    # --- CHECK FOR FINISHED RECON JOBS AND PARSE RESULTS ---
    init_job_store()
    running_recon = None
    for job_id, info in st.session_state.pipe['jobs'].items():
        if info["type"] == "recon":
            if info["status"] == "running":
                running_recon = job_id
            elif info["status"] == "finished":
                try:
                    with open(info["log_file"], "r") as f:
                        output = f.read()
                except FileNotFoundError:
                    continue
                found_temp = []
                clean_host = target_input.strip().lower()
                for line in output.splitlines():
                    sub = clean_subdomain_line(line, clean_host)
                    if sub:
                        found_temp.append(sub)
                if found_temp:
                    if discovery_mode == "Passive":
                        st.session_state.pipe['subs_passive'] = sorted(list(set(st.session_state.pipe['subs_passive'] + found_temp)))
                    else:
                        st.session_state.pipe['subs_active'] = sorted(list(set(st.session_state.pipe['subs_active'] + found_temp)))
                    st.session_state.pipe['refresh_key'] += 1
                    update_feed(done=f"Recon ({len(found_temp)})")
                    auto_save()
                info["status"] = "parsed"

    # --- BACKGROUND JOB RUNNING INDICATOR ---
    if running_recon:
        st.info(f"🛠️ Background Recon scan is running (Job ID: {running_recon[:8]}). Results will appear when complete.")
        st.spinner("Scanning in background... you can switch tabs and continue working.")

    # --- LIVE ASSET LIST DISPLAY ---
    st.markdown("### 📦 Live Asset List")
    if live_recon_list:
        t_key = f"subs_text_area_{st.session_state.pipe['refresh_key']}"
        st.text_area("Target Asset List (Live Buffer):", value="\n".join(live_recon_list), height=400, key=t_key)
    else:
        st.warning("Recon list empty.")

    # --- ACTION BUTTONS ---
    col_r2, col_r3, col_r4 = st.columns(3)
    with col_r2:
        if st.button("🧬 CONSOLIDATE"): 
            st.session_state.pipe['subs'] = live_recon_list
            sync_subs()
            if project_name: save_project_state(project_name)
            auto_save()
            st.rerun()
    with col_r3:
        if live_recon_list:
            st.download_button("📥 DOWNLOAD SUBS", data="\n".join(live_recon_list), file_name=f"recon_{target_input}.txt")
    with col_r4:
        if st.session_state.pipe.get('alterx_wordlist'):
            st.download_button("📥 DOWNLOAD ALTERX", data=st.session_state.pipe['alterx_wordlist'], file_name="alterx_output.txt")

    st.divider()

    # --- TARGET SOURCE SELECTION ---
    st.markdown("### 🎯 Scan Target Selection")
    col_sel1, col_sel2 = st.columns(2)
    
    with col_sel1:
        nmap_source = st.radio("Source Targets From:", ["Recon Subdomains", "Discovered IP Pool", "Manual CIDR"], horizontal=True)
    
    with col_sel2:
        c_v1, c_v2 = st.columns(2)
        evasion_mode = c_v1.toggle("🛡️ Evasion Mode", help="Use -sS -f -g 53 --data-length 32")
        version_detection = c_v2.toggle("🔍 Version Detect (-sV)", value=True, help="Identify service versions")
        # --- ADDED: NAABU INTEGRATION OPTION ---
        use_naabu = st.checkbox("🚀 Use Naabu for Fast Discovery", value=True, help="Naabu finds open ports in seconds, then Nmap probes versions.")

    # Target loading logic (Preserved Exactly)
    if nmap_source == "Recon Subdomains":
        targets = st.session_state.pipe.get('subs', [])
    elif nmap_source == "Discovered IP Pool":
        shodan_ips = st.session_state.pipe.get('intel_ips', pd.DataFrame())
        vt_ips = st.session_state.pipe.get('vt_ips', pd.DataFrame())
        all_ips = []
        if not shodan_ips.empty: all_ips.extend(shodan_ips['IP Address'].tolist())
        if not vt_ips.empty: all_ips.extend(vt_ips['IP Address'].tolist())
        targets = list(set(all_ips))
    else:
        targets = [target_input] if target_input else []

    if st.button("🔌 Run Deep mapping (-p- -Pn)"):
        if not targets:
            st.error("No targets selected.")
        else:
            update_feed(active="Nmap/Naabu")
            target_file = "/tmp/nmap_targets.txt"
            with open(target_file, "w") as f:
                f.write("\n".join(targets))
            log_file = "/tmp/nmap_deep_mapping.log"
            base_flags = "-Pn --open --min-rate 1000"
            base_flags += " -sS -f -g 53 --data-length 32" if evasion_mode else " -sT"
            if version_detection:
                base_flags += " -sV --version-intensity 5"
            naabu_logic = ""
            if use_naabu:
                naabu_logic = (
                    'ports=$(naabu -host "$t" -silent -rate 1000 | cut -d: -f2 | sort -u | paste -sd, -); '
                    'if [ -n "$ports" ]; then ports_arg="-p $ports"; '
                    'else ports_arg="-p-"; fi; '
                )
            else:
                naabu_logic = 'ports_arg="-p-"; '
            shell_cmd = (
                f'> "{log_file}"; '
                f'while read -r t; do '
                f'echo "=== TARGET: $t ===" >> "{log_file}"; '
                f'{naabu_logic}'
                f'nmap $ports_arg {base_flags} "$t" >> "{log_file}" 2>&1; '
                f'echo "" >> "{log_file}"; '
                f'done < "{target_file}"'
            )
            proc = subprocess.Popen(shell_cmd, shell=True)
            job_id = register_job("nmap_deep", shell_cmd, log_file, proc.pid)
            st.info(f"Started Nmap/Naabu background job: {job_id}")
            auto_save()
            st.rerun()

    # --- CHECK FOR FINISHED NMAP JOBS AND PARSE RESULTS ---
    init_job_store()
    running_job = None
    for job_id, info in st.session_state.pipe['jobs'].items():
        if info["type"] == "nmap_deep":
            if info["status"] == "running":
                running_job = job_id
            elif info["status"] == "finished":
                try:
                    with open(info["log_file"], "r") as f:
                        output = f.read()
                except FileNotFoundError:
                    continue
                table_data = []
                current_host = None
                current_host_results = []
                vuln_patterns = [
                    r"Apache/2.2", r"Apache/2.4.[1-9]\b", r"OpenSSH/7.2",
                    r"IIS/7.5", r"PHP/5.", r"Samba 3.", r"vsftpd 2.3.4",
                    r"FortiGate", r"Cisco", r"Pulse Secure", r"Citrix", r"Log4j"
                ]
                for line in output.splitlines():
                    if line.startswith("=== TARGET: "):
                        if current_host and current_host_results:
                            table_data.append({
                                "SN": len(table_data) + 1,
                                "Target Host": current_host,
                                "Live Intelligence": " | ".join(current_host_results)
                            })
                        current_host = line.replace("=== TARGET: ", "").replace(" ===", "").strip()
                        current_host_results = []
                        continue
                    if "/tcp" in line and "open" in line:
                        parts = line.split()
                        if len(parts) >= 3:
                            p_raw = parts[0].split('/')[0]
                            s_name = parts[2]
                            s_version = " ".join(parts[3:]) if len(parts) > 3 else "Unknown"
                            is_vuln = any(re.search(pat, s_version, re.I) for pat in vuln_patterns)
                            vuln_tag = " [❗ VULNERABLE]" if is_vuln else ""
                            p_int = int(p_raw)
                            if p_int in [80, 443, 8008, 8080]:
                                lab = "🌐 WEB"
                            elif p_int in [22, 23, 3389, 2000]:
                                lab = "🔑 MGMT"
                            elif p_int in [3306, 5432, 1433]:
                                lab = "🗄️ DB"
                            else:
                                lab = "🛠️ SVC"
                            display_str = f"{current_host}:{p_raw} ({s_name} | {s_version}){vuln_tag} [{lab}]"
                            current_host_results.append(display_str)
                if current_host and current_host_results:
                    table_data.append({
                        "SN": len(table_data) + 1,
                        "Target Host": current_host,
                        "Live Intelligence": " | ".join(current_host_results)
                    })
                if table_data:
                    st.session_state.pipe['nmap_table'] = pd.DataFrame(table_data)
                    update_feed(done="Nmap")
                    if project_name:
                        save_project_state(project_name)
                    auto_save()
                info["status"] = "parsed"

    # --- BACKGROUND JOB RUNNING INDICATOR ---
    if running_job:
        st.info(f"🛠️ Background Nmap/Naabu scan is running (Job ID: {running_job[:8]}). Results will appear when complete.")
        st.spinner("Scanning in background... you can switch tabs and continue working.")

    # --- ACTION HUD (Preserved Exactly) ---
    if not st.session_state.pipe['nmap_table'].empty:
        for idx, row in st.session_state.pipe['nmap_table'].iterrows():
            c1, c2 = st.columns([5, 1])
            host, intel = row['Target Host'], row['Live Intelligence']
            
            if "[❗ VULNERABLE]" in intel: c1.error(f"**{host}** | {intel}")
            else: c1.info(f"**{host}** | {intel}")
            
            if c2.button("🚀 Nuclei", key=f"send_nuc_{idx}"):
                # ADVANCED SERVICE-TO-TAG MAPPING (Preserved Exactly)
                tags_map = {
                    "apache": "apache,httpd", "nginx": "nginx", "ssh": "ssh,bruteforce",
                    "ftp": "ftp,vsftpd", "mysql": "mysql", "redis": "redis",
                    "cisco": "cisco,vpn", "fortinet": "fortinet,fortigate",
                    "citrix": "citrix,netscaler", "pulse": "pulsesecure",
                    "php": "php,lfi,xss", "wordpress": "wordpress,wp-plugin",
                    "iis": "iis,asp,aspx", "smb": "smb,ms17-010"
                }
                
                final_tags = []
                for key, tag in tags_map.items():
                    if key in intel.lower(): final_tags.append(tag)
                
                # Fallback to general CVEs if no specific tech is detected
                st.session_state.nuclei_bridge_target = host
                st.session_state.nuclei_bridge_tags = ",".join(final_tags) if final_tags else "cves,exposed-panels"
                st.toast(f"✅ Target {host} with tags [{st.session_state.nuclei_bridge_tags}] sent to Nuclei!")
                auto_save()
                st.rerun()

#==============================================(End of Tab 2 NMAP)=====================================================================================        

# ==============================================================================================================================================================
# TAB 3: HTTPX PROBING (LIVE WEB DISCOVERY)
# ==============================================================================================================================================================
with t3:
    st.subheader("🌐 HTTPX: Live Web Infrastructure Probing")
    
    # 1. SOURCE SELECTION
    source_mode = st.radio("Select Target Source:", ["Recon Subdomain List", "Manual Input"], horizontal=True, key="httpx_source_mode")
    
    targets = []
    if source_mode == "Recon Subdomain List":
        targets = st.session_state.pipe.get('subs', [])
        if targets:
            st.success(f"📂 Loaded {len(targets)} subdomains from Recon Tab.")
        else:
            st.warning("⚠️ Recon list is empty. Run Tab 1 first or use Manual Input.")
    else:
        manual_targets = st.text_area("Enter Targets (one per line):", placeholder="example.com\napi.example.com", key="httpx_manual_input")
        targets = [t.strip() for t in manual_targets.split('\n') if t.strip()]

    # 2. CONFIGURATION
    col_c1, col_c2, col_c3 = st.columns(3)
    with col_c1:
        threads = st.number_input("Threads", 1, 100, 50, key="httpx_threads")
        timeout = st.number_input("Timeout (sec)", 1, 30, 10, key="httpx_timeout")
    with col_c2:
        follow_redirects = st.checkbox("Follow Redirects", value=True, key="httpx_redir")
        extract_tech = st.checkbox("Identify Tech Stack (-td)", value=True, key="httpx_td")
    with col_c3:
        probe_all = st.checkbox("Probe All Ports (80, 443, 8080, 8443)", value=False, key="httpx_ports")

    # 3. EXECUTION ENGINE
    if st.button("🚀 Execute HTTPX Probe", use_container_width=True, key="httpx_run_btn"):
        if not targets:
            st.error("❌ No targets to probe.")
        else:
            target_file = "/tmp/httpx_targets.txt"
            with open(target_file, "w") as f:
                clean_targets = [t.replace("http://", "").replace("https://", "").strip() for t in targets]
                f.write("\n".join(clean_targets))
            log_file = "/tmp/httpx_probe.log"
            cmd = ["httpx", "-l", target_file, "-t", str(threads), "-timeout", str(timeout), "-silent", "-json"]
            cmd.extend(["-sc", "-title", "-server", "-method", "-location"])
            if follow_redirects: cmd.append("-follow-redirects")
            if extract_tech: cmd.append("-td")
            if probe_all: cmd.extend(["-p", "80,443,8080,8000,8443,9000"])
            shell_cmd = f'> "{log_file}"; {" ".join(cmd)} >> "{log_file}" 2>&1'
            proc = subprocess.Popen(shell_cmd, shell=True)
            job_id = register_job("httpx", shell_cmd, log_file, proc.pid)
            st.info(f"Started HTTPX background job: {job_id}")
            auto_save()
            st.rerun()

    # --- CHECK FOR FINISHED HTTPX JOBS AND PARSE RESULTS ---
    init_job_store()
    running_httpx = None
    for job_id, info in st.session_state.pipe['jobs'].items():
        if info["type"] == "httpx":
            if info["status"] == "running":
                running_httpx = job_id
            elif info["status"] == "finished":
                try:
                    with open(info["log_file"], "r") as f:
                        output = f.read()
                except FileNotFoundError:
                    continue
                results_list = []
                for line in output.splitlines():
                    try:
                        results_list.append(json.loads(line))
                    except: continue
                if results_list:
                    df_res = pd.DataFrame(results_list)
                    if 'url' not in df_res.columns and 'final_url' in df_res.columns:
                        df_res.rename(columns={'final_url': 'url'}, inplace=True)
                    st.session_state.pipe['httpx_results'] = df_res
                    update_feed(done="HTTPX")
                    auto_save()
                info["status"] = "parsed"

    # --- BACKGROUND JOB RUNNING INDICATOR ---
    if running_httpx:
        st.info(f"🛠️ Background HTTPX scan is running (Job ID: {running_httpx[:8]}). Results will appear when complete.")
        st.spinner("Scanning in background... you can switch tabs and continue working.")

    # 4. DISPLAY RESULTS TABLE (Clean - No Highlighting)
    if not st.session_state.pipe.get('httpx_results', pd.DataFrame()).empty:
        st.divider()
        st.markdown("### 🏆 Live Infrastructure Results")
        df_display = st.session_state.pipe['httpx_results']
        
        view_cols = ['url', 'status_code', 'title', 'server', 'tech', 'lines', 'words']
        available_cols = [c for c in view_cols if c in df_display.columns]
        
        # Standard dataframe without the complex styler
        st.dataframe(df_display[available_cols], use_container_width=True, hide_index=True)

        # --- DETAILED VIEW WITH CRITICAL TYPE GUARD (To stop the float error) ---
        st.markdown("#### 🔍 Detailed Asset Drill-down")
        for idx, row in df_display.iterrows():
            with st.expander(f"📦 {row.get('url', 'Unknown URL')}"):
                c1, c2, c3 = st.columns([2, 2, 1])
                with c1:
                    st.write(f"**Title:** {row.get('title', 'N/A')}")
                    st.write(f"**Status:** {row.get('status_code', 'N/A')}")
                    st.write(f"**Server:** {row.get('server', 'N/A')}")
                with c2:
                    st.write("**Technology Stack:**")
                    # Safe retrieval
                    tech_data = row.get('tech')
                    
                    # STRICT FIX: Only enumerate if it's a list. If it's a float (NaN), print No Tech.
                    if isinstance(tech_data, list):
                        if len(tech_data) > 0:
                            st.code("\n".join([f"{i}: {t}" for i, t in enumerate(tech_data)]))
                        else:
                            st.code("No Tech Found")
                    elif isinstance(tech_data, str) and tech_data.lower() != "nan":
                        st.code(f"0: {tech_data}")
                    else:
                        st.code("No Tech Found")

                with c3:
                    if st.button("🚀 Nuclei", key=f"httpx_nuc_bridge_{idx}"):
                        st.session_state.nuclei_bridge_target = row.get('url')
                        st.session_state.nuclei_bridge_tags = "cves,exposed-panels"
                        st.toast(f"Sent {row.get('url')} to Nuclei")
                        auto_save()
                        st.rerun()

        st.download_button(
            "📥 Export HTTPX Results (CSV)",
            data=df_display.to_csv(index=False),
            file_name="httpx_discovery.csv",
            mime="text/csv"
        )
#==================================================================End of Tab 3 Httpx ================================================================================

# --- TAB 4: URL DISCOVERY (COMPLETE WITH HAKRAWLER, WAYBACKURLS, & GAU) ---

with t4:
    # Header buttons for Run and Download
    btn_col, dl_col = st.columns([1, 1])
    
    if btn_col.button("🚀 Start Deep Discovery", use_container_width=True):
        update_feed(active="GAU/Katana/Hakrawler/Wayback")
        results = []
        targets = st.session_state.pipe['subs'] if scan_mode == "Domain (DNS)" else [target_input.split('/')[0]]
        total_targets = len(targets)

        # --- PROGRESS UI PLACEHOLDERS (Preserved) ---
        progress_text = st.empty() 
        progress_bar = st.progress(0)
        
        status = st.status("📡 Scanning for Endpoints...", expanded=True)
        with status:
            for index, sub in enumerate(targets):
                # Update Progress
                current_num = index + 1
                progress_text.markdown(f"### 🔄 Running: Target `{current_num}` of `{total_targets}`")
                st.write(f"🔍 Analyzing: **{sub}**")
                progress_bar.progress(current_num / total_targets)
                
                # --- PROTOCOL DETECTION FOR HAKRAWLER ---
                protocol = "http"
                try:
                    requests.get(f"https://{sub}", timeout=2, verify=False)
                    protocol = "https"
                except:
                    protocol = "http"

                # --- TOOL EXECUTION LOOP (Preserving all commands) ---
                g_out = subprocess.run(f"echo {sub} | gau", shell=True, capture_output=True, text=True).stdout
                k_out = subprocess.run(f"echo {sub} | katana -silent -jc", shell=True, capture_output=True, text=True).stdout
                w_out = subprocess.run(f"echo {sub} | waybackurls", shell=True, capture_output=True, text=True).stdout
                
                st.write(f"🕷️ Hakrawler crawling ({protocol.upper()}): {sub}")
                h_out = subprocess.run(f"echo {protocol}://{sub} | hakrawler -subs -depth 2 -plain", shell=True, capture_output=True, text=True).stdout
                
                # Merge all tool outputs
                combined_urls = set((g_out + "\n" + k_out + "\n" + h_out + "\n" + w_out).splitlines())
                
                for line in combined_urls:
                    url = line.strip()
                    if not url.startswith("http"): continue
                    
                    # Extract Extension (Preserved Logic)
                    ext_match = re.search(r'\.([a-z0-9]{1,10})(\?|$)', url.lower())
                    ext = ext_match.group(1) if ext_match else "html"
                    
                    # --- PRIORITY RANKING ---
                    rank = 0
                    if ext in CRITICAL_EXTS: rank = 4
                    elif ext in TECH_MAP: rank = 3
                    elif "?" in url: rank = 2
                    
                    results.append({"URL": url, "Type": ext, "Method": "Scanner", "Rank": rank})
                    
                    # Call to global function (Fixed NameError)
                    if ext == 'js':
                        for h_path in extract_js_links(url):
                            results.append({"URL": h_path, "Type": "js-link", "Method": "LinkFinder", "Rank": 1})

        progress_text.success(f"✅ Finished! Processed {total_targets} targets.")
        progress_bar.empty()

        final_df = pd.DataFrame(results).drop_duplicates(subset=['URL'])
        
        # --- APPLY SORTING ---
        if not final_df.empty:
            final_df = final_df.sort_values(by="Rank", ascending=False)

        st.session_state.pipe['archived_data'] = final_df
        update_feed(done="GAU/Katana/Hakrawler/Wayback")
        
        if project_name:
            save_project_state(project_name)
            auto_save()
        st.rerun()

    # --- 4. DISPLAY & STYLING ---
    if not st.session_state.pipe['archived_data'].empty:
        df = st.session_state.pipe['archived_data']
        csv_data = df.to_csv(index=False).encode('utf-8')
        dl_col.download_button(label="💾 Download CSV", data=csv_data, file_name="recon_results.csv", mime="text/csv", use_container_width=True)

        def apply_text_styling(row):
            t = str(row['Type']).lower()
            if t in CRITICAL_EXTS:
                return [f'color: #ff4b4b; font-weight: bold'] * len(row)
            
            type_color = TECH_MAP.get(t, '#d1d1d1')
            style = [''] * len(row)
            if "Type" in df.columns:
                type_idx = df.columns.get_loc("Type")
                style[type_idx] = f'color: {type_color}; font-weight: bold'
            return style

        st.write("### 📊 Discovery Results (Sorted by Criticality)")
        ui_cols = [c for c in df.columns if c != "Rank"]
        st.dataframe(df[ui_cols].style.apply(apply_text_styling, axis=1), use_container_width=True)

# ========================================================== End of Tab 4 Url Discovery================================================================================    

# ==============================================================================================================================================================
# TAB 5: VULN SCAN (NUCLEI VULNERABILITY SCANNER)
# ==============================================================================================================================================================
with t5:
    st.subheader("⚡ Nuclei Vulnerability Scanner")
    
    # --- 1. INTER-TAB RECEIVER LOGIC ---
    inc_target = st.session_state.get('nuclei_bridge_target', None)
    inc_tags = st.session_state.get('nuclei_bridge_tags', "")
    
    if inc_target:
        st.success(f"🎯 **Exploit Profile Active** | Target: `{inc_target}` | Profile: `{inc_tags}`")
        if st.button("🗑️ Reset Exploit Focus"):
            del st.session_state.nuclei_bridge_target
            del st.session_state.nuclei_bridge_tags
            auto_save()
            st.rerun()

    # System Check
    check_nuclei = subprocess.run(["which", "nuclei"], capture_output=True, text=True)
    if check_nuclei.returncode != 0:
        st.error("❌ Nuclei binary missing.")
    else:
        if st.button("🔍 Check Loaded Templates"):
            t_check = subprocess.run(["nuclei", "-tl"], capture_output=True, text=True)
            st.success(f"✅ {len(t_check.stdout.splitlines())} templates loaded.")

    # --- 2. SAFE DATAFRAME HANDLING (The Fix) ---
    httpx_df = st.session_state.pipe.get('httpx_results', pd.DataFrame())
    url_map = {}

    # PROTECTION: We check if the dataframe is valid and has the 'url' column BEFORE doing anything else
    if isinstance(httpx_df, pd.DataFrame) and not httpx_df.empty:
        if 'url' in httpx_df.columns:
            # We create a local copy to avoid modifying the original session state unexpectedly
            local_df = httpx_df.copy()
            local_df['display_host'] = local_df['url'].apply(lambda x: str(x).split('//')[-1] if pd.notnull(x) else "N/A")
            url_map = dict(zip(local_df['display_host'], local_df['url']))
        else:
            # If 'url' is missing, we try to use index or other columns if they exist
            st.warning("⚠️ HTTPX results found but 'url' column is missing. Use 'Add to Recon' or check HTTPX Tab.")

    # Determine if we can show the configuration UI
    if not url_map and not inc_target:
        st.info("💡 Probing required. Run **HTTPX PROBE** or send a target from **PORT MAPPING** (Tab 2).")
    else:
        target_options = list(url_map.keys())
        
        # Add the bridge target if it came from Nmap
        if inc_target and inc_target not in target_options:
            target_options.append(inc_target)
            url_map[inc_target] = f"http://{inc_target}"

        st.markdown("### 🎯 Targeted Exploit Configuration")
        
        # Pre-select the target if it came from the bridge
        default_sel = [inc_target] if inc_target else target_options
        selected_hosts = st.multiselect("Select Targets:", options=target_options, default=default_sel)
        
        col_v1, col_v2 = st.columns([1, 1])
        with col_v1:
            severity = st.multiselect("Severity:", options=["critical", "high", "medium", "low", "info"], default=["critical", "high", "medium"])
            force_update = st.checkbox("Force Template Update (-ut)")
        with col_v2:
            custom_tags = st.text_input("Exploit Tags:", value=inc_tags, placeholder="e.g. cves,xss,lfi")
            template_path = st.text_input("Custom Template Path:")

        col_run, col_stop = st.columns(2)
        
        if col_run.button("🚀 Start Focused Scan"):
            if not selected_hosts:
                st.error("Please select at least one target.")
            else:
                update_feed(active="Nuclei")
                st.session_state.pipe['vulns'] = pd.DataFrame()
                vuln_list = []
                
                live_status = st.empty()
                live_terminal = st.empty()
                live_table = st.empty()
                debug_expander = st.expander("🛠️ Debug Output", expanded=True)
                
                if force_update: 
                    subprocess.run(["nuclei", "-ut"], capture_output=True)

                vuln_target_file = "/tmp/nuclei_targets.txt"
                with open(vuln_target_file, "w") as f:
                    # Safeguard to ensure every host has a valid URL mapping
                    f.write("\n".join([url_map.get(h, f"http://{h}") for h in selected_hosts]))
                
                cmd = ["nuclei", "-l", vuln_target_file, "-jsonl", "-ni", "-silent"]
                if severity: cmd.extend(["-severity", ",".join(severity)])
                if custom_tags: cmd.extend(["-tags", custom_tags])
                if template_path: cmd.extend(["-t", template_path])

                try:
                    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, preexec_fn=os.setsid)
                    st.session_state.vuln_proc = proc
                    live_status.markdown("### 🛰️ Focused Probe Running...")
                    
                    for line in iter(proc.stdout.readline, ""):
                        clean_line = line.strip()
                        if not clean_line: continue
                        debug_expander.text(clean_line)
                        
                        if clean_line.startswith('{'):
                            try:
                                data = json.loads(clean_line)
                                vuln_list.append(data)
                                info = data.get('info', {})
                                live_terminal.code(f"[!] {info.get('severity','').upper()}: {info.get('name')} -> {data.get('matched-at')}")
                                
                                # Real-time result display
                                temp_df = pd.DataFrame(vuln_list)
                                temp_df['Vulnerability'] = temp_df['info'].apply(lambda x: x.get('name') if isinstance(x, dict) else 'N/A')
                                temp_df['Severity'] = temp_df['info'].apply(lambda x: x.get('severity') if isinstance(x, dict) else 'N/A')
                                live_table.dataframe(temp_df[['Vulnerability', 'Severity', 'template-id', 'matched-at']], use_container_width=True)
                            except: continue
                    
                    proc.wait()
                    st.session_state.pipe['vulns'] = pd.DataFrame(vuln_list)
                    update_feed(done="Nuclei")
                    if project_name: save_project_state(project_name)
                    auto_save()
                    st.rerun()

                except Exception as e: st.error(f"Error executing Nuclei: {str(e)}")

        if col_stop.button("🛑 Stop Nuclei"):
            if 'vuln_proc' in st.session_state and st.session_state.vuln_proc:
                try:
                    os.killpg(os.getpgid(st.session_state.vuln_proc.pid), signal.SIGTERM)
                    st.warning("Nuclei terminated.")
                except: pass

    if not st.session_state.pipe.get('vulns', pd.DataFrame()).empty:
        st.download_button("📥 Download Report", data=st.session_state.pipe['vulns'].to_json(orient="records"), file_name="nuclei_results.json")

#======================================================== End Of Tab 5 (Vuln Scan) ========================================

import requests
import pandas as pd
import streamlit as st
import shodan
import ipaddress
import time
import re
import codecs
import io
import socket
import json
import subprocess
from itertools import cycle
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urlunparse, parse_qs, urlencode
import urllib3

# Safety check for mmh3 (Required for Shodan Favicon Hashing)
try:
    import mmh3
except ImportError:
    st.error("🚨 **Missing Library:** Please install 'mmh3' using `pip install mmh3` or add it to requirements.txt")

# Suppress insecure request warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# --- TAB 6: INTEL, VULN MINER & ACTIVE TESTER ---
with t6:
    # 1. INPUT HANDLER (STRICTLY FROM RECON TAB)
    targets_to_scan = st.session_state.pipe.get('subs', [])
    active_domain = target_input 
    
    if active_domain:
        st.success(f"🧬 **Recon Link Active:** Targetting `{active_domain}` and {len(targets_to_scan)} subdomains.")
    else:
        st.warning("⚠️ **No Target Found:** Enter a domain in the Recon tab first.")
        st.stop()

    st.subheader("🌐 Global Infrastructure & Active Exploitation")

    # --- ADVANCED PRO FILTERS ---
    search_col1, search_col2, search_col3 = st.columns([2, 1, 1])
    with search_col1:
        intel_search = st.text_input("🔍 Global Keyword Filter", placeholder="Search 'admin', '.env', 'sql'...", key="intel_search_global")
    with search_col2:
        show_only_flags = st.checkbox("🚩 Show Only Flagged Risks", key="show_flags_only")
    with search_col3:
        # NEW OPTION TO FILTER CDN
        filter_cdn_toggle = st.checkbox("☁️ Hide CDN IPs", key="filter_cdn_infra", help="Filter out Cloudflare, Cloudfront, and Akamai IPs")

    # Control Buttons Row 1: Passive Discovery
    col_btn1, col_btn2, col_btn3, col_btn4 = st.columns([1, 1, 1, 1])
    with col_btn1: run_shodan = st.button("🎯 Shodan Scan", use_container_width=True)
    with col_btn2: run_vt = st.button("🛡️ VirusTotal Deep", use_container_width=True)
    with col_btn3: run_otx = st.button("👽 OTX Discovery", use_container_width=True)
    with col_btn4: run_urlscan = st.button("🔍 urlscan.io Search", use_container_width=True)

    # Control Buttons Row 2: Active & Infrastructure
    v_col1, v_col2, v_col3, v_col4 = st.columns([1, 1, 1, 1])
    with v_col1: run_favicon = st.button("🎨 Favicon Pivot", use_container_width=True)
    with v_col2: run_probe = st.button("⚡ Live Status Prober", use_container_width=True)
    with v_col3: run_asn_scan = st.button("📡 ASN Range Scan", use_container_width=True)
    with v_col4: run_hakip_bulk = st.button("🛡️ hakip2host (Scan All)", use_container_width=True)

    # Control Buttons Row 3: SecurityTrails, DNSDumpster & MASTER
    extra_col1, extra_col2, extra_col3, extra_col4 = st.columns([1, 1, 1, 1])
    with extra_col1: run_st_ip = st.button("🔌 SecurityTrails IP", use_container_width=True)
    with extra_col2: run_dnsdump = st.button("🗑️ DNSDumpster IP", use_container_width=True)
    with extra_col3: 
        # MASTER BUTTON
        run_master_resolve = st.button("🚀 Master Resolve All", type="primary", use_container_width=True)
    with extra_col4: st.empty()

    # Maintenance Row
    st.divider()
    m_col1, m_col2 = st.columns([1, 1])
    with m_col1:
        if st.button("🗑️ Reset All Intel", use_container_width=True):
            reset_keys = ['intel_ips', 'vt_subdomains', 'vt_ips', 'vt_urls', 'otx_urls', 'urlscan_urls', 'probe_results', 'favicon_results', 'master_endpoints', 'vuln_sinks', 'test_results', 'asn_ranges', 'param_view', 'hak_intel', 'st_ips', 'dnsdump_ips', 'port_scan_results']
            for key in reset_keys: st.session_state.pipe[key] = pd.DataFrame()
            if 'scanned_ips' in st.session_state: st.session_state.scanned_ips = set()
            if st.session_state.project_name: save_project_state(st.session_state.project_name)
            auto_save()
            st.rerun()
    with m_col2:
        # AGGREGATED IP EXPORT TOOL
        all_ips_export = set()
        for key in ['intel_ips', 'vt_ips', 'st_ips', 'dnsdump_ips', 'hak_intel']:
            df_tmp = st.session_state.pipe.get(key, pd.DataFrame())
            if not df_tmp.empty and 'IP Address' in df_tmp.columns:
                all_ips_export.update(df_tmp['IP Address'].dropna().unique().tolist())
        if all_ips_export:
            ip_string = "\n".join(sorted(list(all_ips_export)))
            st.download_button("📥 Export All Unique IPs", data=ip_string, file_name=f"ips_{active_domain}.txt", use_container_width=True)
        else:
            st.button("📥 Export IPs (No Data)", disabled=True, use_container_width=True)

    # --- SHARED CONFIGS & CDN FILTER ---
    cdn_networks = [
        # Cloudflare
        ipaddress.ip_network('173.245.48.0/20'), ipaddress.ip_network('103.21.244.0/22'),
        ipaddress.ip_network('103.22.200.0/22'), ipaddress.ip_network('103.31.4.0/22'),
        ipaddress.ip_network('141.101.64.0/18'), ipaddress.ip_network('108.162.192.0/18'),
        ipaddress.ip_network('190.93.240.0/20'), ipaddress.ip_network('188.114.96.0/20'),
        ipaddress.ip_network('197.234.240.0/22'), ipaddress.ip_network('198.41.128.0/17'),
        ipaddress.ip_network('162.158.0.0/15'), ipaddress.ip_network('104.16.0.0/13'),
        ipaddress.ip_network('104.24.0.0/14'), ipaddress.ip_network('172.64.0.0/13'),
        ipaddress.ip_network('131.0.72.0/22'), 
        # CloudFront (AWS Common)
        ipaddress.ip_network('13.32.0.0/15'), ipaddress.ip_network('23.32.0.0/11'),
        ipaddress.ip_network('18.64.0.0/14'), ipaddress.ip_network('52.84.0.0/14'),
        ipaddress.ip_network('54.182.0.0/16'), ipaddress.ip_network('54.230.0.0/16'),
        # Akamai
        ipaddress.ip_network('23.32.0.0/12'), ipaddress.ip_network('104.64.0.0/10'),
        ipaddress.ip_network('184.24.0.0/13'), ipaddress.ip_network('2.16.0.0/13')
    ]

    def is_cdn(ip_str):
        try:
            ip_obj = ipaddress.ip_address(str(ip_str).strip())
            for net in cdn_networks:
                if ip_obj in net: return True
            return False
        except: return False

    def clean_url(url_str):
        if not url_str: return None
        if "http" in url_str[8:]:
            parts = re.split(r'https?://', url_str)
            url_str = "https://" + parts[-1]
        return url_str.strip()

    # --- REGEX CONFIGS ---
    backup_regex = r"\.(zip?|gz?|tar?|bak?|sql?|old|7z?|rar?|env|config|log|bkp|back|bz2|xz|iso|yaml|yml|git|db|sqlite|mdb|sh|bat|pcap|key|crt|pem|csv|tsv|dmp|dump|ps1|vbs|jar)$"
    lang_regex = r"\.(php?|asp?|jsp?|aspx?|cgi|do|action|py|rb|pl|js|ts|java|c|cpp|cs|go|lua|inc|tpl|cfm|asm|s|h|kt|swift|rust|rs)$"
    noise_regex = r"\.(jpg|jpeg|png|gif|svg|css|woff2?|ttf|ico|mp3|mp4|mov|avi|flv|swf)$"
    sqli_params = r"(id|query|search|filter|sort|order|by|page|item|cat|category|view|action)="
    ssrf_params = r"(url|u|target|dest|proxy|link|redirect|callback|webhook|api_url|path|src)="

    def get_flag(url):
        if re.search(backup_regex, url.lower()): return 4 # RED
        if re.search(lang_regex, url.lower()): return 3   # ORANGE
        if "?" in url: return 2                          # GREEN
        return 0

    def style_row(row):
        if row.Flag == 4: return ['color: #FF0000; font-weight: bold'] * len(row)
        if row.Flag == 3: return ['color: #FFA500; font-weight: bold'] * len(row)
        if row.Flag == 2: return ['color: #00FF00; font-weight: bold'] * len(row)
        return ['color: #FFFFFF'] * len(row)

    # --- HAKIP2HOST BACKGROUND COMMANDER ---
    def run_hakip_command(ip_addr):
        if 'scanned_ips' not in st.session_state: st.session_state.scanned_ips = set()
        st.session_state.scanned_ips.add(ip_addr)
        subprocess.run(f'echo "{ip_addr}" | hakip2host', shell=True, capture_output=True, text=True)
        proc = subprocess.run(["hakip2host"], input=ip_addr, capture_output=True, text=True)
        if proc.stdout:
            lines = proc.stdout.strip().split("\n")
            new_list = []
            for line in lines:
                parts = line.strip().split()
                if len(parts) >= 3:
                    # Capturing exactly what you asked for: [TAG] IP HOSTNAME -> extract [TAG] HOSTNAME
                    new_list.append({"IP Address": parts[1], "Resolved Domain": f"{parts[0]} {parts[2]}"})
            if new_list:
                existing = st.session_state.pipe.get('hak_intel', pd.DataFrame())
                st.session_state.pipe['hak_intel'] = pd.concat([existing, pd.DataFrame(new_list)]).drop_duplicates()
                if st.session_state.project_name: save_project_state(st.session_state.project_name)
                auto_save()

    if run_master_resolve or run_hakip_bulk:
        m_list = set()
        for k in ['intel_ips', 'vt_ips', 'st_ips', 'dnsdump_ips']:
            d = st.session_state.pipe.get(k, pd.DataFrame())
            if not d.empty and 'IP Address' in d.columns: m_list.update(d['IP Address'].dropna().tolist())
        if m_list:
            with st.status("Master Resolving Discovered Infrastructure..."):
                for i in m_list: run_hakip_command(i)
        st.rerun()

    # --- 1. SHODAN LOGIC ---
    if run_shodan:
        update_feed(active="Shodan")
        try:
            api = shodan.Shodan(st.secrets["SHODAN_API"])
            results = []
            search_list = list(set([active_domain] + targets_to_scan[:30]))
            for t in search_list:
                try:
                    res = api.search(f'ssl.cert.subject.cn:"{t}"')
                    for m in res['matches']:
                        ip = m['ip_str']
                        h = api.host(ip)
                        results.append({"IP Address": ip, "Subdomains": ", ".join(h.get('hostnames', [])), "Port": m['port'], "Org": m['org'], "Product": m.get('product', 'N/A'), "Target": t})
                except: pass
            st.session_state.pipe['intel_ips'] = pd.DataFrame(results).drop_duplicates()
        except Exception as e: st.error(f"Shodan Error: {e}")
        update_feed(done="Shodan"); auto_save(); st.rerun()

    # --- 2. VIRUSTOTAL RECURSIVE DEEP SCAN ---
    if run_vt:
        update_feed(active="VirusTotal")
        try:
            vt_key_pool = cycle(st.secrets["VT_KEYS"])
            vt_url = "https://www.virustotal.com/vtapi/v2/domain/report"
            all_ips, all_urls, all_subs = [], [], []
            root_domain = active_domain.replace("*.", "")
            r_init = requests.get(vt_url, params={'apikey': next(vt_key_pool), 'domain': root_domain})
            scan_targets = [root_domain]
            if r_init.status_code == 200:
                for s in r_init.json().get('subdomains', []): all_subs.append({"Subdomain": s, "Root": root_domain})
                scan_targets.extend([s['Subdomain'] for s in all_subs])
            for sub in scan_targets:
                r = requests.get(vt_url, params={'apikey': next(vt_key_pool), 'domain': sub})
                if r.status_code == 200:
                    data = r.json()
                    for res in data.get('resolutions', []):
                        ip_val = res.get('ip_address')
                        if not is_cdn(ip_val): 
                            all_ips.append({"IP Address": ip_val, "Hostname": sub, "Last Seen": res.get('last_resolved', 'N/A')})
                    for u in data.get('undetected_urls', []):
                        cu = clean_url(u[0])
                        if cu and not re.search(noise_regex, cu.lower()):
                            all_urls.append({"URL": cu, "Date": u[4], "Flag": get_flag(cu), "Hostname": sub})
            st.session_state.pipe['vt_subdomains'] = pd.DataFrame(all_subs)
            st.session_state.pipe['vt_ips'] = pd.DataFrame(all_ips).drop_duplicates()
            st.session_state.pipe['vt_urls'] = pd.DataFrame(all_urls).drop_duplicates().sort_values(by="Flag", ascending=False)
            if st.session_state.project_name: save_project_state(st.session_state.project_name)
        except Exception as e: st.error(f"VT Error: {e}")
        update_feed(done="VirusTotal"); auto_save(); st.rerun()

    # --- 3. ALIENVAULT OTX ---
    if run_otx:
        update_feed(active="OTX")
        all_otx_urls = []
        otx_key_pool = cycle(st.secrets.get("OTX_KEYS", ["NO_KEY"]))
        for t in set([active_domain.replace("*.", "")] + targets_to_scan):
            try:
                headers = {"X-OTX-API-KEY": next(otx_key_pool)}
                r = requests.get(f"https://otx.alienvault.com/api/v1/indicators/hostname/{t}/url_list?limit=1000", headers=headers, timeout=10)
                if r.status_code == 200:
                    for item in r.json().get('url_list', []):
                        u_str = clean_url(item.get('url', ''))
                        if u_str and not re.search(noise_regex, u_str.lower()):
                            all_otx_urls.append({"URL": u_str, "Date": item.get('date'), "Flag": get_flag(u_str), "Host": t})
            except: pass
        st.session_state.pipe['otx_urls'] = pd.DataFrame(all_otx_urls).drop_duplicates().sort_values(by="Flag", ascending=False)
        if st.session_state.project_name: save_project_state(st.session_state.project_name)
        update_feed(done="OTX"); auto_save(); st.rerun()

    # --- 4. URLSCAN ---
    if run_urlscan:
        update_feed(active="urlscan")
        try:
            h = {'API-Key': st.secrets["URLSCAN_API"]}
            r = requests.get(f"https://urlscan.io/api/v1/search/?q=domain:{active_domain.replace('*.','')}&size=100", headers=h)
            if r.status_code == 200:
                all_u = []
                for i in r.json().get('results', []):
                    us = clean_url(i['page']['url'])
                    if us: all_u.append({"URL": us, "Flag": get_flag(us), "Date": i['task']['time']})
                st.session_state.pipe['urlscan_urls'] = pd.DataFrame(all_u).drop_duplicates().sort_values(by="Flag", ascending=False)
                if st.session_state.project_name: save_project_state(st.session_state.project_name)
        except: pass
        update_feed(done="urlscan"); auto_save(); st.rerun()

    # --- 5. FAVICON PIVOT ---
    if run_favicon:
        update_feed(active="Favicon Hunter")
        try:
            api = shodan.Shodan(st.secrets["SHODAN_API"])
            res_fav = requests.get(f"https://{active_domain.replace('*.','')}/favicon.ico", timeout=5, verify=False)
            if res_fav.status_code == 200:
                f_hash_val = mmh3.hash(codecs.encode(res_fav.content, 'base64'))
                s_matches = api.search(f"http.favicon.hash:{f_hash_val}")
                f_results = [{"IP Address": m['ip_str'], "Org": m['org'], "Port": m['port'], "Hash": f_hash_val, "Shodan Link": f"https://www.shodan.io/search?query=http.favicon.hash%3A{f_hash_val}"} for m in s_matches['matches']]
                st.session_state.pipe['favicon_results'] = pd.DataFrame(f_results)
        except: st.error("Favicon fetch failed.")
        update_feed(done="Favicon Hunter"); auto_save(); st.rerun()

    # --- 6. ASN RANGE SCAN ---
    if run_asn_scan:
        update_feed(active="ASN Miner")
        source_ips = st.session_state.pipe.get('vt_ips', pd.DataFrame())
        if not source_ips.empty:
            unique_asns = source_ips[source_ips['ASN'] != 'N/A']['ASN'].unique() if 'ASN' in source_ips.columns else []
            full_asn_info = []
            for asn in unique_asns:
                try:
                    r = requests.get(f"https://ipv4info.com/api/v1/asn/{str(asn).replace('AS', '')}/prefixes", timeout=5).json()
                    full_asn_info.append({"ASN": asn, "Prefixes": ", ".join([p['prefix'] for p in r.get('prefixes', [])][:5])})
                except: pass
            st.session_state.pipe['asn_ranges'] = pd.DataFrame(full_asn_info)
        update_feed(done="ASN Miner"); auto_save(); st.rerun()

    # --- 7. LIVE PROBER ---
    if run_probe:
        update_feed(active="Prober")
        all_potential = []
        for k in ['vt_urls', 'otx_urls', 'urlscan_urls']:
            df_temp = st.session_state.pipe.get(k, pd.DataFrame())
            if not df_temp.empty: all_potential.extend(df_temp[df_temp['Flag'] > 0]['URL'].tolist())
        probe_list = []
        unique_targets = list(set(all_potential))
        for u in unique_targets:
            try:
                r_head = requests.head(u, timeout=3, verify=False)
                probe_list.append({"URL": u, "Status": r_head.status_code})
            except: pass
        st.session_state.pipe['probe_results'] = pd.DataFrame(probe_list)
        update_feed(done="Prober"); auto_save(); st.rerun()

    # --- 8. SECURITYTRAILS ---
    if run_st_ip:
        update_feed(active="SecurityTrails IP")
        try:
            h = {"APIKEY": st.secrets["SECURITYTRAILS_API"]}
            r = requests.get(f"https://api.securitytrails.com/v1/history/{active_domain.replace('*.','')}/dns/a", headers=h)
            if r.status_code == 200:
                st_data = []
                for rec in r.json().get('records', []):
                    for v in rec.get('values', []):
                        if not is_cdn(v.get('ip')): st_data.append({"IP Address": v.get('ip'), "Last Seen": rec.get('last_seen'), "Type": "Historical A"})
                st.session_state.pipe['st_ips'] = pd.DataFrame(st_data).drop_duplicates()
        except Exception as e: st.error(f"ST Error: {e}")
        update_feed(done="SecurityTrails IP"); auto_save(); st.rerun()

    # --- 9. DNSDUMPSTER (WORKING API) ---
    if run_dnsdump:
        update_feed(active="DNSDumpster IP")
        try:
            root = active_domain.replace("*.", "")
            api_key = st.secrets["DNSDUMPSTER_API"]
            headers = {"X-API-Key": api_key}
            r = requests.get(f"https://api.dnsdumpster.com/domain/{root}", headers=headers, timeout=15)
            if r.status_code == 200:
                data = r.json()
                dd_ips = []
                for record_type in ['a', 'mx', 'ns']:
                    for host_entry in data.get(record_type, []):
                        host_name = host_entry.get('host')
                        for ip_entry in host_entry.get('ips', []):
                            ip_val = ip_entry.get('ip')
                            if ip_val and not is_cdn(ip_val):
                                dd_ips.append({
                                    "IP Address": ip_val, "Source": "DNSDumpster", "Hostname": host_name,
                                    "asn": ip_entry.get('asn', 'N/A'), "asn_name": ip_entry.get('asn_name', 'N/A'),
                                    "asn_range": ip_entry.get('asn_range', 'N/A'), "country": ip_entry.get('country', 'N/A'),
                                    "country_code": ip_entry.get('country_code', 'N/A'), "ptr": ip_entry.get('ptr', 'N/A')
                                })
                st.session_state.pipe['dnsdump_ips'] = pd.DataFrame(dd_ips).drop_duplicates()
        except Exception as e: st.error(f"DNSDumpster Exception: {e}")
        update_feed(done="DNSDumpster IP"); auto_save(); st.rerun()

    # --- 10. MASTER MINER ---
    st.divider(); st.markdown("### 🛠️ Master Endpoint & Parameter Miner")
    t_urls = []
    for k in ['vt_urls', 'otx_urls', 'urlscan_urls']:
        df = st.session_state.pipe.get(k, pd.DataFrame())
        if not df.empty: t_urls.extend(df['URL'].tolist())
    if t_urls:
        cm1, cm2 = st.columns([1, 1])
        with cm1:
            if st.button("📂 Extract Sinks & Paths", use_container_width=True):
                paths, sinks = set(), []
                for link in t_urls:
                    try:
                        p = urlparse(link)
                        if p.path and p.path != "/": paths.add(p.path.strip("/"))
                        if re.search(sqli_params, link.lower()): sinks.append({"URL": link, "Type": "SQLi"})
                        if re.search(ssrf_params, link.lower()): sinks.append({"URL": link, "Type": "SSRF"})
                    except: continue
                st.session_state.pipe['master_endpoints'] = pd.DataFrame(list(paths), columns=["Discovered Path"])
                st.session_state.pipe['vuln_sinks'] = pd.DataFrame(sinks).drop_duplicates()
        with cm2:
            if st.button("🧬 View Arjun Parameters", use_container_width=True):
                keys = set()
                for link in t_urls:
                    try: keys.update(parse_qs(urlparse(link).query).keys())
                    except: continue
                st.session_state.pipe['param_view'] = "\n".join(sorted(list(keys)))
        if st.session_state.pipe.get('param_view'): st.text_area("📋 Copy for Arjun:", st.session_state.pipe['param_view'], height=150)
        if not st.session_state.pipe.get('vuln_sinks', pd.DataFrame()).empty:
            vm1, vm2 = st.columns([1, 1])
            with vm1:
                if st.button("🚀 Run Active Payload Test", use_container_width=True):
                    results = []
                    for idx, row in st.session_state.pipe['vuln_sinks'].iterrows():
                        u, t = row['URL'], row['Type']
                        payload = "' OR SLEEP(5)--" if t == "SQLi" else "http://169.254.169.254/latest/meta-data/"
                        parsed = urlparse(u); qs = parse_qs(parsed.query)
                        for k in qs:
                            qs[k] = [f"{qs[k][0]}{payload}"] if t == "SQLi" else [payload]
                            tu = urlunparse(parsed._replace(query=urlencode(qs, doseq=True)))
                            try:
                                start = time.time()
                                r = requests.get(tu, timeout=10, verify=False)
                                dur = time.time() - start
                                if t == "SQLi" and dur >= 5: results.append({"URL": u, "Result": "VULNERABLE (SQLi)", "Time": f"{dur:.2f}s"})
                                elif t == "SSRF" and r.status_code == 200: results.append({"URL": u, "Result": "SUSPICIOUS (SSRF)", "Time": f"{dur:.2f}s"})
                            except: pass
                    st.session_state.pipe['test_results'] = pd.DataFrame(results)
                    st.rerun()
            with vm2:
                if st.button("📡 Run Port Scan on IPs", use_container_width=True):
                    ips = set()
                    for k in ['intel_ips', 'vt_ips', 'st_ips', 'dnsdump_ips']:
                        d = st.session_state.pipe.get(k, pd.DataFrame())
                        if not d.empty: ips.update(d['IP Address'].tolist())
                    pr = []
                    for ip in ips:
                        for p in [80, 443, 8080, 8443]:
                            try:
                                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                                    s.settimeout(0.5)
                                    if s.connect_ex((ip, p)) == 0: pr.append({"IP Address": ip, "Port": p, "Status": "OPEN"})
                            except: pass
                    st.session_state.pipe['port_scan_results'] = pd.DataFrame(pr)
                    st.rerun()

    # --- 11. CENTRALIZED INFRASTRUCTURE TABLES (LONG FORM - NO CONSOLIDATION) ---
    # 11a. DNSDUMPSTER
    df_dd = st.session_state.pipe.get('dnsdump_ips', pd.DataFrame())
    if not df_dd.empty:
        if filter_cdn_toggle: df_dd = df_dd[~df_dd['IP Address'].apply(is_cdn)]
        if not df_dd.empty:
            st.divider(); st.markdown("### 🗑️ DNSDumpster Infrastructure Details")
            h_cols = st.columns([0.4, 1.4, 1.2, 1.8, 3.8, 0.8])
            h_cols[0].write("**SN**"); h_cols[1].write("**IP Address**"); h_cols[2].write("**Source**"); h_cols[3].write("**Resolve**"); h_cols[4].write("**Detail**"); h_cols[5].write("**Action**")
            for i, row in df_dd.iterrows():
                ip_val = row['IP Address']
                cols = st.columns([0.4, 1.4, 1.2, 1.8, 3.8, 0.8])
                cols[0].write(f"{i+1}"); cols[1].code(ip_val); cols[2].write("`DNSDump`")
                h_df = st.session_state.pipe.get('hak_intel', pd.DataFrame())
                res_lines = h_df[h_df['IP Address'] == ip_val]['Resolved Domain'].tolist() if not h_df.empty and ip_val in h_df['IP Address'].values else []
                if res_lines: cols[3].info("\n".join(res_lines))
                elif 'scanned_ips' in st.session_state and ip_val in st.session_state.scanned_ips: cols[3].warning("No-subdomain resolved")
                else: cols[3].write("Pending...")
                meta_html = f'<div style="font-size:0.85rem; line-height:1.5;"><span style="color:#FF4B4B"><b>ASN:</b> {row.get("asn","N/A")}</span> | <span style="color:#FFA500"><b>Name:</b> {row.get("asn_name","N/A")}</span><br><span style="color:#00D1FF"><b>Range:</b> {row.get("asn_range","N/A")}</span><br><span style="color:#FFD700"><b>Geo:</b> {row.get("country","N/A")} ({row.get("country_code","??")})</span> | <span style="color:#00FF00"><b>PTR:</b> {row.get("ptr","N/A")}</span></div>'
                cols[4].markdown(meta_html, unsafe_allow_html=True)
                if cols[5].button("🛡️", key=f"btn_dd_{i}"):
                    run_hakip_command(ip_val); st.rerun()

    # 11b. SECURITYTRAILS
    df_st = st.session_state.pipe.get('st_ips', pd.DataFrame())
    if not df_st.empty:
        if filter_cdn_toggle: df_st = df_st[~df_st['IP Address'].apply(is_cdn)]
        if not df_st.empty:
            st.divider(); st.markdown("### 🔌 SecurityTrails Historical Infrastructure")
            h_cols_st = st.columns([0.4, 1.4, 1.2, 1.8, 3.8, 0.8])
            h_cols_st[0].write("**SN**"); h_cols_st[1].write("**IP Address**"); h_cols_st[2].write("**Source**"); h_cols_st[3].write("**Resolve**"); h_cols_st[4].write("**Detail**"); h_cols_st[5].write("**Action**")
            for i, row in df_st.iterrows():
                ip_val = row['IP Address']
                cols_st = st.columns([0.4, 1.4, 1.2, 1.8, 3.8, 0.8])
                cols_st[0].write(f"{i+1}"); cols_st[1].code(ip_val); cols_st[2].write("`SecTrails`")
                h_df = st.session_state.pipe.get('hak_intel', pd.DataFrame())
                res_lines_st = h_df[h_df['IP Address'] == ip_val]['Resolved Domain'].tolist() if not h_df.empty and ip_val in h_df['IP Address'].values else []
                if res_lines_st: cols_st[3].info("\n".join(res_lines_st))
                elif 'scanned_ips' in st.session_state and ip_val in st.session_state.scanned_ips: cols_st[3].warning("No-subdomain resolved")
                else: cols_st[3].write("Pending...")
                cols_st[4].caption(f"Last Seen: {row.get('Last Seen', 'N/A')} | Type: {row.get('Type', 'N/A')}")
                if cols_st[5].button("🛡️", key=f"btn_st_{i}"):
                    run_hakip_command(ip_val); st.rerun()

    # 11c. VIRUSTOTAL
    df_vt_i = st.session_state.pipe.get('vt_ips', pd.DataFrame())
    if not df_vt_i.empty:
        if filter_cdn_toggle: df_vt_i = df_vt_i[~df_vt_i['IP Address'].apply(is_cdn)]
        if not df_vt_i.empty:
            st.divider(); st.markdown("### 🛡️ VirusTotal Resolved IP Space")
            h_cols_vt = st.columns([0.4, 1.4, 1.2, 1.8, 3.8, 0.8])
            h_cols_vt[0].write("**SN**"); h_cols_vt[1].write("**IP Address**"); h_cols_vt[2].write("**Source**"); h_cols_vt[3].write("**Resolve**"); h_cols_vt[4].write("**Detail**"); h_cols_vt[5].write("**Action**")
            for i, row in df_vt_i.iterrows():
                ip_val = row['IP Address']
                cols_vt = st.columns([0.4, 1.4, 1.2, 1.8, 3.8, 0.8])
                cols_vt[0].write(f"{i+1}"); cols_vt[1].code(ip_val); cols_vt[2].write("`VT_Deep`")
                h_df = st.session_state.pipe.get('hak_intel', pd.DataFrame())
                res_lines_vt = h_df[h_df['IP Address'] == ip_val]['Resolved Domain'].tolist() if not h_df.empty and ip_val in h_df['IP Address'].values else []
                if res_lines_vt: cols_vt[3].info("\n".join(res_lines_vt))
                elif 'scanned_ips' in st.session_state and ip_val in st.session_state.scanned_ips: cols_vt[3].warning("No-subdomain resolved")
                else: cols_vt[3].write("Pending...")
                cols_vt[4].caption(f"ASN: {row.get('ASN', 'N/A')} | Provider: {row.get('Provider', 'N/A')}")
                if cols_vt[5].button("🛡️", key=f"btn_vt_{i}"):
                    run_hakip_command(ip_val); st.rerun()

    # 11d. SHODAN
    df_sh_i = st.session_state.pipe.get('intel_ips', pd.DataFrame())
    if not df_sh_i.empty:
        if filter_cdn_toggle: df_sh_i = df_sh_i[~df_sh_i['IP Address'].apply(is_cdn)]
        if not df_sh_i.empty:
            st.divider(); st.markdown("### 🎯 Shodan Cert/SSL Mapping")
            h_cols_sh = st.columns([0.4, 1.4, 1.2, 1.8, 3.8, 0.8])
            h_cols_sh[0].write("**SN**"); h_cols_sh[1].write("**IP Address**"); h_cols_sh[2].write("**Source**"); h_cols_sh[3].write("**Resolve**"); h_cols_sh[4].write("**Detail**"); h_cols_sh[5].write("**Action**")
            for i, row in df_sh_i.iterrows():
                ip_val = row['IP Address']
                cols_sh = st.columns([0.4, 1.4, 1.2, 1.8, 3.8, 0.8])
                cols_sh[0].write(f"{i+1}"); cols_sh[1].code(ip_val); cols_sh[2].write("`Shodan`")
                h_df = st.session_state.pipe.get('hak_intel', pd.DataFrame())
                res_lines_sh = h_df[h_df['IP Address'] == ip_val]['Resolved Domain'].tolist() if not h_df.empty and ip_val in h_df['IP Address'].values else []
                if res_lines_sh: cols_sh[3].info("\n".join(res_lines_sh))
                elif 'scanned_ips' in st.session_state and ip_val in st.session_state.scanned_ips: cols_sh[3].warning("No-subdomain resolved")
                else: cols_sh[3].write("Pending...")
                cols_sh[4].caption(f"Port: {row.get('Port', 'N/A')} | Product: {row.get('Product', 'N/A')}")
                if cols_sh[5].button("🛡️", key=f"btn_sh_{i}"):
                    run_hakip_command(ip_val); st.rerun()

    # --- 12. HAKIP2HOST DISCOVERY LOG ---
    if not st.session_state.pipe.get('hak_intel', pd.DataFrame()).empty:
        st.divider(); st.markdown("### 🛡️ hakip2host Discovery Log")
        log_df = st.session_state.pipe['hak_intel'].copy()
        log_df['Resolved Domain'] = log_df['Resolved Domain'].apply(lambda x: x.split()[-1] if x else x)
        grouped_log = log_df.groupby('IP Address')['Resolved Domain'].apply(lambda x: "\n".join(sorted(list(set(x))))).reset_index()
        grouped_log = grouped_log.sort_values(by='IP Address')
        st.dataframe(grouped_log, use_container_width=True, hide_index=True)

    if not st.session_state.pipe.get('port_scan_results', pd.DataFrame()).empty:
        st.divider(); st.markdown("### 🔌 Port Discovery Results"); st.dataframe(st.session_state.pipe['port_scan_results'], use_container_width=True, hide_index=True)

    if not st.session_state.pipe.get('test_results', pd.DataFrame()).empty:
        st.divider(); st.markdown("### 🚩 Critical Vulnerability Findings"); st.dataframe(st.session_state.pipe['test_results'], use_container_width=True, hide_index=True)

    # Passive URL tables
    for k, t in [('urlscan_urls', '🔍 urlscan.io'), ('otx_urls', '👽 OTX'), ('vt_urls', '🛡️ VirusTotal URL')]:
        df_f = st.session_state.pipe.get(k, pd.DataFrame())
        if not df_f.empty:
            st.divider(); st.markdown(f"### {t}")
            if show_only_flags: df_f = df_f[df_f['Flag'] > 0]
            if intel_search: df_f = df_f[df_f['URL'].str.contains(intel_search, case=False)]
            st.dataframe(df_f.sort_values(by="Flag", ascending=False).style.apply(style_row, axis=1), use_container_width=True, hide_index=True)

    if not st.session_state.pipe.get('asn_ranges', pd.DataFrame()).empty:
        st.divider(); st.markdown("### 📡 ASN Network Mapping"); st.dataframe(st.session_state.pipe['asn_ranges'], use_container_width=True, hide_index=True)

    if not st.session_state.pipe.get('favicon_results', pd.DataFrame()).empty:
        st.divider(); st.markdown("### 🎨 Favicon Pivot Analysis"); st.dataframe(st.session_state.pipe['favicon_results'], use_container_width=True, hide_index=True)

#============================================================== End Of Tab 6 Intel(Shodan,Fofa) ==============================================================================

import math
import re
import requests
import subprocess
import pandas as pd
import streamlit as st
import sys
import os
import json
import jsbeautifier
import urllib3

# Suppress warnings for recursive requests
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# --- 1. THE DUAL-ENGINE SECRET HUNTER ---

def run_trufflehog_scan(content, url):
    """Dual Engine: TruffleHog v3 (Verified) + Python Regex (Comprehensive)."""
    secrets = []
    
    # Create unique temp file for TruffleHog
    tmp_filename = f"th_scan_{os.urandom(4).hex()}.js"
    tmp_path = os.path.join("/tmp", tmp_filename)
    
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write(content)
    
    # --- ENGINE 1: TRUFFLEHOG ---
    try:
        cmd = ["trufflehog", "filesystem", tmp_path, "--json", "--no-update"]
        process = subprocess.run(cmd, capture_output=True, text=True)
        
        for line in process.stdout.splitlines():
            if not line.strip(): continue
            try:
                data = json.loads(line)
                secrets.append({
                    "Type": f"🐷 {data.get('DetectorName', 'Unknown')}",
                    "Value": data.get('Raw', 'Masked'),
                    "Source URL": url,
                    "Verified": data.get('Verified', False),
                    "Severity": "🔴 CRITICAL" if data.get('Verified', False) else "🟠 HIGH"
                })
            except: continue
    except: pass
    finally:
        if os.path.exists(tmp_path): os.remove(tmp_path)
            
    # --- ENGINE 2: REGEX FALLBACK (The Safety Net) ---
    fallback_patterns = {
        "AWS Access Key": r"AKIA[0-9A-Z]{16}",
        "AWS Secret Key": r"wJalrXUtnFEMI/K7MDENG/bPxRfiCY[a-zA-Z0-9+/]{10,}",
        "Google API Key": r"AIza[0-9A-Za-z-_]{35}",
        "Firebase URL": r"https://[a-z0-9.-]+\.firebaseio\.com",
        "Slack Webhook": r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+",
        "OpenAI API Key": r"sk-[a-zA-Z0-9]{48}",
        "Generic Secret": r"(?i)(?::|'|\"|=)\s*['\"]([0-9a-zA-Z!@#$%^&*()_+=-]{24,})['\"]"
    }
    
    for s_type, pattern in fallback_patterns.items():
        matches = re.finditer(pattern, content)
        for m in matches:
            val = m.group(1) if "(" in pattern else m.group(0)
            # Avoid duplicate entries if TruffleHog already caught it
            if not any(val in str(s['Value']) for s in secrets):
                secrets.append({
                    "Type": f"🔍 {s_type}",
                    "Value": val,
                    "Source URL": url,
                    "Verified": False,
                    "Severity": "🟡 MEDIUM"
                })
                
    return secrets

def deobfuscate_content(content):
    """Decodes Hex and Unicode escapes."""
    content = re.sub(r'\\x([0-9a-fA-F]{2})', lambda m: chr(int(m.group(1), 16)), content)
    content = re.sub(r'\\u([0-9a-fA-F]{4})', lambda m: chr(int(m.group(1), 16)), content)
    return content

# --- 2. TAB UI LOGIC ---

with t7:
    st.subheader("📡 God-Mode JS Intelligence (Integrated Suite)")
    
    # --- INPUT CONFIGURATION ---
    st.markdown("### 📥 Target Selection")
    col_in1, col_in2 = st.columns(2)
    
    with col_in1:
        import_sources = st.multiselect("🔌 Data Sources", 
            options=["Tab 4: URL Discovery", "Tab 6: Intel (VT/OTX)", "Manual Upload"],
            default=["Manual Upload"])
        uploaded_file = st.file_uploader("📂 Upload JS File / List", type=['js', 'txt'])
        
    with col_in2:
        enable_beautifier = st.checkbox("✨ JS Beautifier", value=True)
        enable_deobfuscator = st.checkbox("🔓 De-obfuscator", value=True)
        enable_recursion = st.checkbox("🔄 Level 2 Recursion", value=True)

    # --- RESOLVE TARGETS ---
    initial_targets = []

    # Sync with Tab 6 (Intel)
    if "Tab 6: Intel (VT/OTX)" in import_sources:
        for key in ['vt_urls', 'otx_urls']:
            if key in st.session_state.pipe and not st.session_state.pipe[key].empty:
                df_intel = st.session_state.pipe[key]
                col = "URL" if "URL" in df_intel.columns else "url"
                initial_targets.extend(df_intel[df_intel[col].str.contains(r'\.js(\?|$)', case=False, na=False)][col].tolist())

    # Sync with Tab 4 (URL Discovery)
    if "Tab 4: URL Discovery" in import_sources:
        if 'archived_data' in st.session_state.pipe and not st.session_state.pipe['archived_data'].empty:
            df_archived = st.session_state.pipe['archived_data']
            col = "URL" if "URL" in df_archived.columns else "url"
            js_filter = (df_archived['Type'].str.lower() == 'js') | (df_archived[col].str.contains(r'\.js(\?|$)', case=False, na=False))
            initial_targets.extend(df_archived[js_filter][col].tolist())

    # --- START SCAN ---
    if st.button("🚀 Start Ultimate Secret Discovery", use_container_width=True):
        update_feed(active="SubJS")
        
        with st.status("🔍 Scanning & Validating Secrets...", expanded=True) as status:
            all_secrets, all_paths = [], []
            
            # --- PHASE A: HANDLE DIRECT UPLOAD ---
            if uploaded_file is not None:
                bytes_data = uploaded_file.getvalue()
                raw_content = bytes_data.decode("utf-8")
                
                if uploaded_file.name.endswith('.js'):
                    st.info(f"📄 Analyzing file: {uploaded_file.name} ({len(raw_content)} bytes)")
                    all_secrets.extend(run_trufflehog_scan(raw_content, f"Upload: {uploaded_file.name}"))
                else:
                    initial_targets.extend([line.strip() for line in raw_content.splitlines() if line.strip()])

            # --- PHASE B: URL QUEUE PROCESSING ---
            queue = list(set(initial_targets))
            if queue:
                scanned_urls = set()
                # Run subjs if not already JS links
                if not any(".js" in t for t in queue):
                    js_input_file = "/tmp/js_targets.txt"
                    with open(js_input_file, "w") as f: f.write("\n".join(queue))
                    queue = [line.strip() for line in subprocess.run(f"cat {js_input_file} | subjs -ua 'Mozilla/5.0'", shell=True, capture_output=True, text=True).stdout.splitlines() if line.strip()]

                while queue:
                    url = queue.pop(0)
                    if url in scanned_urls: continue
                    try:
                        st.write(f"🔍 Analyzing: {url}")
                        resp = requests.get(url, timeout=10, verify=False)
                        if resp.status_code != 200:
                            scanned_urls.add(url); continue
                        
                        content = resp.text
                        if enable_deobfuscator: content = deobfuscate_content(content)
                        if enable_beautifier: content = jsbeautifier.beautify(content)
                        scanned_urls.add(url)

                        # DUAL-ENGINE SCAN
                        all_secrets.extend(run_trufflehog_scan(content, url))

                        # RECURSION
                        if enable_recursion:
                            nested = re.findall(r"(?:src|url|href)\s*[:=]\s*['\"](https?:\/\/[^'\"]+\.js(?:\?[^'\"]*)?)['\"]", content)
                            for n in nested:
                                if n not in scanned_urls: queue.append(n)

                        # ENDPOINT EXTRACTION
                        for p in re.findall(r"['\"](\/[a-zA-Z0-9\._\-\/]+(?:\?[a-zA-Z0-9_=\-\&]*)?)['\"]", content):
                            all_paths.append({"Endpoint": p.strip(), "Source URL": url})
                            
                    except: continue

            # --- PHASE C: DISPLAY & PERSISTENCE ---
            if all_secrets:
                st.success(f"🔥 Found {len(all_secrets)} potential secrets!")
                df_secrets = pd.DataFrame(all_secrets).drop_duplicates(subset=['Value'])
                st.session_state.pipe['js_discovered'] = df_secrets # Save to session
                
                def highlight_severity(row):
                    if "CRITICAL" in row.Severity: return ['background-color: #4B0000; color: white'] * len(row)
                    if "HIGH" in row.Severity: return ['background-color: #663300; color: white'] * len(row)
                    return [''] * len(row)
                
                st.dataframe(df_secrets.style.apply(highlight_severity, axis=1), use_container_width=True)
            else:
                st.info("No secrets detected in the scanned files.")

            if all_paths:
                df_p = pd.DataFrame(all_paths).drop_duplicates()
                df_p.insert(0, "Add", True)
                st.session_state['temp_endpoints'] = df_p

            # --- AUTO-SAVE TO DATABASE ---
            if project_name:
                save_project_state(project_name)
        
        update_feed(done="SubJS")
        auto_save()
        st.rerun()

    # Final Wordlist Curation
    if 'temp_endpoints' in st.session_state and not st.session_state['temp_endpoints'].empty:
        st.divider()
        st.markdown("### 📝 Discovery Endpoint Curation")
        edited_df = st.data_editor(st.session_state['temp_endpoints'], use_container_width=True, key="js_editor_final_god")
        if st.button("💾 Append Selected to Wordlist"):
            to_add = edited_df[edited_df['Add'] == True]['Endpoint'].tolist()
            with open("wordlist.txt", "a") as wf: wf.write("\n" + "\n".join(to_add))
            
            # Persist the wordlist addition to the database
            if project_name:
                save_project_state(project_name)
            st.success(f"Added {len(to_add)} endpoints to wordlist.txt")

# ========================================================== End of Tab 7 =========================================================================================
 #============================================================== End of Tab 7 JS intelligent =======================================================================
import base64
import json
import os
import subprocess
import pandas as pd
import streamlit as st

# --- TAB 8: FUZZ (Recursive & Live Mode) ---
with t8:
    st.subheader("📂 FFUF Advanced Discovery & 403 Bypass")
    
    # --- 0. WORDLIST SELECTION LOGIC ---
    app_dir = os.path.dirname(__file__)
    if not app_dir:
        app_dir = os.getcwd()
        
    try:
        available_wordlists = [f for f in os.listdir(app_dir) if f.endswith('.txt')]
    except Exception as e:
        available_wordlists = []
    
    if not available_wordlists:
        available_wordlists = ["wordlist.txt"]
    
    st.markdown("### 📖 Wordlist Selection")
    selected_wordlist_file = st.selectbox(
        "Choose Wordlist:", 
        options=available_wordlists,
        index=available_wordlists.index("wordlist.txt") if "wordlist.txt" in available_wordlists else 0,
        help="Select the specific wordlist for your current goal (Backups, Directories, etc.)"
    )
    wordlist_path = os.path.join(app_dir, selected_wordlist_file)
    
    # --- 1. MODE & SOURCE SELECTION ---
    col_m1, col_m2 = st.columns(2)
    with col_m1:
        fuzz_mode = st.radio("Fuzzing Mode:", ["Normal (URL)", "Header (Bypass)"], horizontal=True)
    with col_m2:
        fuzz_source = st.radio("Target Source:", ["HTTPX Results", "Manual Input"], horizontal=True)

    # --- 2. BYPASS & HEADER CONFIGURATION ---
    st.markdown("### 🛠️ Bypass & Header Configuration")
    bypass_headers = st.multiselect(
        "Select Bypass Headers to include (Multiple Choice):",
        options=[
            "X-Forwarded-For: 127.0.0.1",
            "X-Forwarded-For: FUZZ",
            "X-Original-URL: /FUZZ",
            "X-Rewrite-URL: /FUZZ",
            "X-Custom-IP-Authorization: 127.0.0.1",
            "X-Originating-IP: 127.0.0.1",
            "X-Remote-IP: 127.0.0.1",
            "X-Client-IP: 127.0.0.1",
            "User-Agent: FUZZ"
        ],
        help="Headers with 'FUZZ' will receive wordlist payloads. Others are static."
    )

    # Detection logic for Smart URL handling
    is_path_bypass = any("X-Original-URL" in h or "X-Rewrite-URL" in h for h in bypass_headers)
    is_header_fuzz = fuzz_mode == "Header (Bypass)" or any(": FUZZ" in h for h in bypass_headers)

    url_options = {}

    # --- 3. TARGET COLLECTION LOGIC ---
    if fuzz_source == "HTTPX Results":
        if 'httpx_results' not in st.session_state.pipe:
            st.info("💡 Run **HTTPX PROBE** first to get live URLs.")
        elif st.session_state.pipe['httpx_results'].empty:
            st.info("💡 Run **HTTPX PROBE** first to get live URLs.")
        else:
            for _, row in st.session_state.pipe['httpx_results'].iterrows():
                target_url = row.get('url') or row.get('URL')
                if target_url:
                    label = f"🌐 {target_url.split('//')[-1]}"
                    # If bypassing via headers, use static URL to avoid double fuzzing.
                    if is_path_bypass or is_header_fuzz:
                        url_options[label] = target_url.rstrip('/')
                    else:
                        url_options[label] = f"{target_url.rstrip('/')}/FUZZ"
    
    else: # Manual Input
        st.info("💡 Use the keyword **FUZZ** for custom injection points.")
        manual_data = st.text_area("Enter URLs (one per line):", placeholder="https://example.com/admin")
        if manual_data:
            lines = manual_data.split("\n")
            for line in lines:
                clean_line = line.strip()
                if clean_line:
                    # Ensure protocol is present
                    if not clean_line.startswith("http"):
                        formatted = f"http://{clean_line}"
                    else:
                        formatted = clean_line
                    
                    # Manual Override Logic
                    if is_path_bypass or is_header_fuzz:
                        url_options[f"📝 {clean_line}"] = formatted.replace("/FUZZ", "")
                    elif "FUZZ" not in formatted:
                        url_options[f"📝 {clean_line}"] = f"{formatted.rstrip('/')}/FUZZ"
                    else:
                        url_options[f"📝 {clean_line}"] = formatted

    # --- 4. FUZZING PARAMETERS UI ---
    if url_options:
        st.markdown("---")
        st.markdown("### 🎯 Fuzzing Configuration")
        sel_labels = st.multiselect("Select targets to fuzz:", options=list(url_options.keys()), default=list(url_options.keys()))
        
        col_f1, col_f2, col_f3 = st.columns([1, 1, 1])
        with col_f1:
            threads = st.number_input("Threads", 1, 200, 40)
            filter_size = st.text_input("Filter Size (-fs)", placeholder="e.g. 42")

        with col_f2:
            match_codes = st.text_input("Match Codes", value="200,204,301,302,307,403")
            all_ext_list = [".php", ".aspx", ".jsp", ".json", ".js", ".bak", ".old", ".zip", ".conf", ".env"]
            all_ext_check = st.checkbox("Select All Extensions")
            if all_ext_check:
                selected_exts = all_ext_list
            else:
                selected_exts = st.multiselect("Extensions:", options=all_ext_list, default=[])

        with col_f3:
            # --- RECURSION OPTION (ALWAYS VISIBLE AS REQUESTED) ---
            use_recursion = st.checkbox("Enable Recursion", help="Automatically fuzz sub-directories found.")
            recursion_depth = st.slider("Recursion Depth", 1, 5, 1)
            
            custom_ext = st.text_input("Custom Ext (e.g. .sql)", "")
            if custom_ext:
                selected_exts = list(selected_exts)
                for e in custom_ext.split(","):
                    selected_exts.append(e.strip())
            extension_str = ",".join(selected_exts)

        # --- RAW COMMAND PREVIEW ---
        st.markdown("### 📟 Command Preview")
        if sel_labels:
            preview_target = url_options[sel_labels[0]]
            preview_cmd = f"ffuf -u {preview_target} -w {selected_wordlist_file} -mc {match_codes} -t {threads} -s -json"
            if extension_str:
                preview_cmd += f" -e {extension_str}"
            if filter_size:
                preview_cmd += f" -fs {filter_size}"
            for b_header in bypass_headers:
                preview_cmd += f" -H '{b_header}'"
            if use_recursion:
                preview_cmd += f" -recursion -recursion-depth {recursion_depth}"
            st.code(preview_cmd, language="bash")

        # --- 5. EXECUTION ENGINE & COLOR TEXT LOGIC ---
        def color_status_text(val):
            """Returns CSS style to color the text based on status."""
            if val == 200: color = '#28a745'   # Success Green
            elif str(val).startswith('3'): color = '#fd7e14' # Redirect Orange
            elif val == 403: color = '#dc3545' # Forbidden Red
            elif str(val).startswith('4'): color = '#ffc107' # Client Error Yellow
            else: color = '#6c757d'            # Others Gray
            return f'color: {color}; font-weight: bold;'

        if st.button("🚀 Start FFUF Scan"):
            if not sel_labels:
                st.error("Please select at least one target.")
            elif not os.path.exists(wordlist_path):
                st.error(f"Wordlist '{selected_wordlist_file}' missing.")
            else:
                update_feed(active="FFUF")
                st.markdown("#### 📟 Live Results")
                terminal_out = st.empty()  
                results_table = st.empty() 
                fuzz_results = []
                targets_to_scan = [url_options[lab] for lab in sel_labels]
                
                for target_url in targets_to_scan:
                    # Build Terminal Command List
                    cmd = ["ffuf", "-u", target_url, "-w", wordlist_path, "-mc", match_codes, "-t", str(threads), "-s", "-json"]
                    
                    if extension_str:
                        cmd.extend(["-e", extension_str])
                    if filter_size:
                        cmd.extend(["-fs", filter_size])
                    
                    # Add Bypass Headers
                    for b_header in bypass_headers:
                        cmd.extend(["-H", b_header])
                    
                    # Handle Recursion
                    if use_recursion:
                        cmd.extend(["-recursion", "-recursion-depth", str(recursion_depth)])

                    # Execution
                    process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    
                    for line in iter(process.stdout.readline, ""):
                        if line.strip():
                            try:
                                data = json.loads(line)
                                raw_input = data.get("input", {}).get("FUZZ")
                                
                                # Decode Base64 if needed
                                try:
                                    if isinstance(raw_input, str) and len(raw_input) % 4 == 0:
                                        decoded_path = base64.b64decode(raw_input).decode('utf-8')
                                    else:
                                        decoded_path = raw_input
                                except:
                                    decoded_path = raw_input

                                row = {
                                    "Target": target_url,
                                    "Payload": decoded_path,
                                    "Status": data.get("status"),
                                    "Size": data.get("length"),
                                    "URL": data.get("url")
                                }
                                fuzz_results.append(row)
                                
                                # Live Terminal Output
                                bypass_msg = " [Bypass Active]" if is_path_bypass else ""
                                terminal_out.code(f"SCANNING: {data.get('url')}{bypass_msg}\nPayload: {decoded_path}")
                                
                                # Colored Results Table
                                df_display = pd.DataFrame(fuzz_results)
                                styled_df = df_display.style.applymap(color_status_text, subset=['Status'])
                                results_table.dataframe(styled_df, use_container_width=True)
                            except:
                                continue 
                    process.wait()

                st.session_state.pipe['fuzz_results'] = pd.DataFrame(fuzz_results)
                update_feed(done="FFUF")
                
                # --- AUTO-SAVE TRIGGER ---
                if project_name:
                    save_project_state(project_name)
                st.success("Scanning complete!")
                auto_save()
                st.rerun()

    # Restore Results Table on Tab Reload
    if not st.session_state.pipe.get('fuzz_results', pd.DataFrame()).empty:
        st.markdown("### 🏆 Previous Fuzzing Results")
        st.dataframe(st.session_state.pipe['fuzz_results'].style.applymap(color_status_text, subset=['Status']), use_container_width=True)

# ======================================================== End of FUZZ tab ===============================================================================

# ==============================================================================================================================================================
# TAB 9: VHOST FUZZING (FFUF)
# ==============================================================================================================================================================
import streamlit as st
import subprocess
import os
import json
import pandas as pd
import requests
import re

# --- 1. HELPER FUNCTION (Place at the very top of app.py) ---
def check_protocol(ip):
    """Probes the IP to see if it prefers HTTPS or HTTP."""
    try:
        # verify=False ignores SSL errors for internal/self-signed IPs
        requests.get(f"https://{ip}", timeout=3, verify=False, allow_redirects=True)
        return "https"
    except Exception:
        return "http"

# --- 3. TAB 9: FFUF VHOST FUZZING ---
with t9:
    st.subheader("🚀 High-Speed VHost Fuzzing (FFUF)")
    st.markdown("---")
    
    # UI INPUTS
    col_v1, col_v2 = st.columns([2, 2])
    
    with col_v1:
        vhost_ip_target = st.text_input("Server IP (Destination):", placeholder="e.g. 1.2.3.4", key="vhost_ip_t9")
        
        host_template = st.text_input(
            "Host Header Template:", 
            value="FUZZ.example.com",
            help="Place 'FUZZ' where you want the wordlist to inject. Example: dev-FUZZ.target.com",
            key="vhost_template_t9"
        )
        
        # Selection including AlterX option
        wordlist_options = ["vhost_wordlist.txt", "DNS_JH_wordlist.txt", "Shubh_wordlist.txt", "AlterX Results (Recon Tab)"]
        selected_wordlist = st.radio("Select Wordlist:", wordlist_options, index=0, horizontal=True, key="vhost_wl_t9")
        
        threads_v = st.slider("FFUF Threads:", 5, 200, 50, key="vhost_threads_t9")
        
    with col_v2:
        st.markdown("**Filters & Matching**")
        filter_codes = st.text_input("Filter Status Codes (-fc):", value="404,403", key="vhost_fc_t9")
        filter_size = st.text_input("Filter Response Size (-fs):", placeholder="e.g. 0,123", key="vhost_fs_t9")
        filter_lines = st.text_input("Filter Line Count (-fl):", placeholder="e.g. 10,25", key="vhost_fl_t9")
        match_codes = st.text_input("Match Status Codes (-mc):", value="200,301,302", key="vhost_mc_t9")
        
        c_p1, c_p2 = st.columns(2)
        with c_p1:
            use_ac = st.checkbox("Auto-Calibrate (-ac)", value=True, key="vhost_ac_t9")
        with c_p2:
            auto_proto = st.checkbox("Auto-Detect Protocol", value=True, key="vhost_auto_proto_t9")

    # LIVE TERMINAL AREA
    terminal_header = st.empty()
    terminal_output = st.empty()

    # EXECUTION ENGINE
    if st.button("🚀 RUN FFUF VHOST DISCOVERY", key="vhost_run_btn_t9"):
        
        wordlist_path = ""
        valid_wl = False

        # LOGIC TO HANDLE ALTERX WORDLIST FROM RECON TAB
        if selected_wordlist == "AlterX Results (Recon Tab)":
            # Using the correct key from your Recon tab code: 'alterx_wordlist'
            alterx_raw_data = st.session_state.pipe.get('alterx_wordlist', "")
            
            if not alterx_raw_data:
                st.error("No AlterX results found. Please go to the Recon tab and run AlterX first.")
            else:
                wordlist_path = "/tmp/vhost_alterx_input.txt"
                with open(wordlist_path, "w") as f:
                    # Your Recon tab stores it as a multiline string, so we write it directly
                    f.write(alterx_raw_data)
                valid_wl = True
        else:
            # Standard local file logic
            wordlist_path = os.path.join(os.getcwd(), selected_wordlist)
            if os.path.exists(wordlist_path):
                valid_wl = True
            else:
                st.error(f"File '{selected_wordlist}' not found in current directory.")

        # VALIDATION & EXECUTION
        if not vhost_ip_target or not host_template:
            st.error("Server IP and Host Template are required.")
        elif "FUZZ" not in host_template:
            st.error("Template must contain 'FUZZ'.")
        elif valid_wl:
            # Protocol detection
            protocol = "http"
            if auto_proto:
                terminal_header.warning(f"🔍 Probing {vhost_ip_target} for HTTP/HTTPS...")
                protocol = check_protocol(vhost_ip_target)
            
            out_json = "/tmp/ffuf_vhost.json"
            
            # Construct FFUF Command
            ffuf_cmd = [
                "ffuf", "-s", 
                "-w", wordlist_path, 
                "-u", f"{protocol}://{vhost_ip_target}", 
                "-H", f"Host: {host_template}",
                "-t", str(threads_v),
                "-of", "json",
                "-o", out_json
            ]
            
            if protocol == "https":
                ffuf_cmd.extend(["-sni", host_template])
            
            if use_ac: ffuf_cmd.append("-ac")
            if filter_codes: ffuf_cmd.extend(["-fc", filter_codes])
            if filter_size: ffuf_cmd.extend(["-fs", filter_size])
            if filter_lines: ffuf_cmd.extend(["-fl", filter_lines])
            if match_codes: ffuf_cmd.extend(["-mc", match_codes])

            # Start Live Terminal Execution
            terminal_header.info(f"Running FFUF ({protocol.upper()}) using template: {host_template}")
            
            process = subprocess.Popen(
                ffuf_cmd, 
                stdout=subprocess.PIPE, 
                stderr=subprocess.STDOUT, 
                text=True, 
                bufsize=1
            )

            full_log = ""
            ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')

            for line in iter(process.stdout.readline, ""):
                clean_line = ansi_escape.sub('', line)
                if "Progress:" not in clean_line and clean_line.strip():
                    full_log += clean_line
                    terminal_output.code(full_log, language="bash")
            
            process.wait()
            terminal_header.success(f"Scan Finished on {vhost_ip_target}!")

            # PARSE AND DISPLAY RESULTS
            if os.path.exists(out_json):
                try:
                    with open(out_json, 'r') as f:
                        raw = json.load(f)
                        results = raw.get('results', [])
                        
                        if results:
                            rows = []
                            for res in results:
                                payload = res.get('input', {}).get('FUZZ')
                                rows.append({
                                    "Discovered VHost": host_template.replace("FUZZ", str(payload)),
                                    "Status": res.get('status'),
                                    "Size": res.get('length'),
                                    "Lines": res.get('lines'),
                                    "Words": res.get('words'),
                                    "URL": f"{protocol}://{vhost_ip_target}"
                                })
                            
                            df_results = pd.DataFrame(rows)
                            st.session_state.pipe['ffuf_vhost_results'] = df_results
                            
                            if project_name:
                                save_project_state(project_name)
                            
                            st.divider()
                            st.subheader("🎯 Discovery Results")
                            st.dataframe(df_results, use_container_width=True)
                            
                            st.download_button(
                                "📥 Export Results (CSV)",
                                data=df_results.to_csv(index=False),
                                file_name=f"vhost_results_{vhost_ip_target}.csv",
                                mime="text/csv"
                            )
                            auto_save()
                            st.rerun()
                        else:
                            st.warning("FFUF finished, but no VHosts matched your filters/match codes.")
                except Exception as e:
                    st.error(f"Error parsing JSON results: {e}")

# Restore display logic
if 'ffuf_vhost_results' in st.session_state.pipe and not st.session_state.pipe['ffuf_vhost_results'].empty:
    st.dataframe(st.session_state.pipe['ffuf_vhost_results'], use_container_width=True)

#============================================================= End of Tab Vhost Fuzz ================================================================================

# --- TAB 11: STEALTH SQLi DUAL-DETECTION (TIME, ERROR & PARAMETER ENGINE) ---
import random
import time
import re
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

with t10:
    st.subheader("🕵️ SQLi DUAL-DETECTION PROBE (V8)")
    st.markdown("---")
    
    # 1. TACTICAL SOURCE AGGREGATION & MULTI-LAYER FILTERING (EXACT ORIGINAL)
    st.markdown("### 📥 Tactical Source Aggregator")
    c_agg1, c_agg2, c_agg3, c_agg4 = st.columns(4)
    with c_agg1: inc_archived = st.checkbox("URL Discovery (GAU/Katana)", value=True)
    with c_agg2: inc_otx_data = st.checkbox("AlienVault OTX URLs", value=True)
    with c_agg3: inc_vt_data = st.checkbox("VirusTotal Deep URLs", value=True)
    with c_agg4: inc_recon_list = st.checkbox("Raw Subdomain Pool", value=False)

    # Master Pool Construction Logic
    m_pool = []
    if inc_archived and not st.session_state.pipe.get('archived_data', pd.DataFrame()).empty:
        m_pool.extend(st.session_state.pipe['archived_data']['URL'].tolist())
    if inc_otx_data and not st.session_state.pipe.get('otx_urls', pd.DataFrame()).empty:
        m_pool.extend(st.session_state.pipe['otx_urls']['URL'].tolist())
    if inc_vt_data and not st.session_state.pipe.get('vt_urls', pd.DataFrame()).empty:
        m_pool.extend(st.session_state.pipe['vt_urls']['URL'].tolist())
    if inc_recon_list and st.session_state.pipe.get('subs'):
        m_pool.extend([f"http://{s}" for s in st.session_state.pipe['subs']])

    # 🧹 PRECISION FILTERS & RANKING
    st.markdown("#### 🔍 Precision Target Filtering & Ranking")
    col_f1, col_f2, col_f3 = st.columns(3)
    with col_f1: enable_noise_filter = st.toggle("Filter Static Assets", value=True)
    with col_f2: enable_param_only = st.toggle("🎯 Parameter Only Mode", value=False)
    with col_f3: enable_priority = st.toggle("🚀 Smart Prioritization", value=True)
    
    noise_regex = r"\.(jpg|jpeg|png|gif|svg|css|woff2?|ttf|ico|mp3|mp4|mov|avi|flv|swf|pdf|txt)$"

    if enable_noise_filter:
        m_pool = [u for u in m_pool if not re.search(noise_regex, u.split('?')[0].lower())]
    if enable_param_only:
        m_pool = [u for u in m_pool if "?" in u and "=" in u]
    if enable_priority and m_pool:
        p_pat = [r"id=", r"user=", r"login", r"admin", r"api/", r"profile", r"search", r"token="]
        def get_risk_score(u): return sum(1 for p in p_pat if re.search(p, u.lower()))
        m_pool = sorted(list(set(m_pool)), key=get_risk_score, reverse=True)

    if not m_pool:
        st.warning("⚠️ No targets loaded. Please run Intel/Discovery tabs first.")
    else:
        st.success(f"🎯 HUD Aggregate: {len(m_pool)} targets ranked and loaded.")

    st.divider()

    # 2. DETECTION & INJECTION MODES (EXACT ORIGINAL)
    st.markdown("### 🛠️ Detection & Surface Selection")
    det_c1, det_c2 = st.columns(2)
    with det_c1:
        check_time_based = st.toggle("Time-Based Detection (SLEEP/WAITFOR)", value=True)
        test_headers = st.toggle("Inject HTTP Headers", value=True)
    with det_c2:
        check_error_based = st.toggle("Error-Based Detection (Body Analysis)", value=True)
        test_parameters = st.toggle("Inject URL Parameters", value=True)

    # 3. ERROR SIGNATURE DATABASE
    sql_error_patterns = {
        "MySQL": [r"SQL syntax", r"mysql_fetch", r"MySQL Error", r"check the manual that corresponds to your MySQL"],
        "PostgreSQL": [r"PostgreSQL.*ERROR", r"pg_query", r"unterminated quoted string", r"syntax error at or near"],
        "MSSQL": [r"Microsoft OLE DB Provider", r"Unclosed quotation mark", r"SQL Server.*Driver", r"Incorrect syntax"],
        "Oracle": [r"ORA-[0-9][0-9][0-9][0-9]", r"Oracle Error", r"Oracle command not properly ended"]
    }

    # 4. STEALTH ENGINE & PAYLOAD EXTENDER
    st.markdown("### 🚀 Stealth Engine Configuration")
    c_p1, c_p2 = st.columns([2, 1])
    with c_p1:
        p_profile = st.selectbox("Injection Profile:", ["Standard SLEEP", "Error-Based Quote-Break", "Polyglot Universal"])
        en_extender = st.checkbox("Enable Payload Extender (Try ')', '))', etc.)", value=True)
        en_mutator = st.checkbox("Enable Dynamic Payload Mutator", value=True)
        en_jitter = st.checkbox("Enable Smart-Wait Jitter", value=True)
    with c_p2:
        t_delay = st.slider("Time Delay (s):", 5, 20, 10)
        j_val = st.slider("Max Jitter (s):", 1, 5, 2)

    def generate_advanced_mutants(base_p):
        variants = [base_p]
        contexts = ["'", "\"", ")", "'))", "')", "\")"]
        if en_extender:
            for ctx in contexts: variants.append(f"{ctx} {base_p}")
        if en_mutator:
            final_variants = []
            for v in variants:
                final_variants.append("".join(c.upper() if random.random() > 0.6 else c.lower() for c in v))
                final_variants.append(v.replace(" ", "/**/")) 
            return list(set(final_variants))
        return list(set(variants))

    p_map = {
        "Standard SLEEP": f"SLEEP({t_delay})",
        "Error-Based Quote-Break": f"' OR 1=CAST((SELECT @@version) AS int)--",
        "Polyglot Universal": f"0' XOR(if(now()=sysdate(),sleep({t_delay}),0))XOR'Z"
    }

    # 5. EXECUTION DUAL-ENGINE (EXACT ORIGINAL)
    if st.button("🔥 INITIATE STEALTH DUAL-AUDIT"):
        f_targets = m_pool
        if not f_targets: st.error("No targets identified."); st.stop()
        
        update_feed(active="SQLi-Probe")
        results = []
        base_payload = p_map[p_profile]
        mutant_pool = generate_advanced_mutants(base_payload)

        with st.status("Auditing Header & Parameter Attack Surface...", expanded=True) as status:
            for url in f_targets:
                st.write(f"📡 Testing HUD Entry: {url}")
                try:
                    b_s = time.time(); requests.get(url, timeout=10, verify=False)
                    b_lat = time.time() - b_s
                    
                    for payload in mutant_pool:
                        if en_jitter: time.sleep(random.uniform(0.3, j_val))
                        
                        start_t = time.time()
                        resp = requests.get(url, headers={"User-Agent": payload}, timeout=t_delay + 5, verify=False)
                        elapsed = time.time() - start_t
                        
                        vuln_detected = []
                        if check_time_based and elapsed >= t_delay: vuln_detected.append("TIME-BASED")
                        
                        if check_error_based:
                            for db, patterns in sql_error_patterns.items():
                                for pattern in patterns:
                                    if re.search(pattern, resp.text, re.I):
                                        vuln_detected.append(f"ERROR-BASED ({db})")
                                        break
                        
                        if vuln_detected:
                            results.append({
                                "Target": url, "Type": " & ".join(vuln_detected),
                                "Payload": payload, "Status": "VULNERABLE", "Latency": f"{elapsed:.2f}s"
                            })
                            st.error(f"🚨 SQLi CONFIRMED on {url} via {', '.join(vuln_detected)}")
                            break 
                except: continue

            # --- PERSISTENCE: ADDED SAVE LOGIC ---
            st.session_state.pipe['sqli_results'] = pd.DataFrame(results)
            update_feed(done="SQLi-Probe")
            if project_name:
                save_project_state(project_name)
                auto_save()
            st.rerun()

    # 6. DATA RESULTS HUD (EXACT ORIGINAL)
    if not st.session_state.pipe.get('sqli_results', pd.DataFrame()).empty:
        st.markdown("### 🎯 SQLi AUDIT REPORT")
        def style_red_hits(val):
            return 'background-color: rgba(255, 49, 49, 0.2); color: #ff3131; font-weight: bold; border: 1px solid #ff3131;' if val == "VULNERABLE" else ''
        
        st.dataframe(st.session_state.pipe['sqli_results'].style.applymap(style_red_hits, subset=['Status']), use_container_width=True)
        st.download_button("📥 DOWNLOAD REPORT", data=st.session_state.pipe['sqli_results'].to_csv(index=False), file_name="sqli_audit.csv")

#==========================================================(End of SQLi Tab)============================================================================================

# ==============================================================================
# TAB 12: R3CON-WAY GOD-MODE (V30 - PoC LINK FIX - NO CODE REMOVED)
# ==============================================================================
import math
import base64
import json
import subprocess
import os
import re
import requests
import shutil
import pandas as pd
import streamlit as st
import mmh3
import codecs
from urllib.parse import urlparse, urljoin, quote

# --- 1. CORE UTILITIES (V19 UNABRIDGED LOGIC) ---

def calculate_entropy(data):
    """Calculates Shannon Entropy to detect randomness (Secrets)."""
    if not data: return 0
    entropy = 0
    for x in range(256):
        p_x = float(data.count(chr(x))) / len(data)
        if p_x > 0: entropy += - p_x * math.log(p_x, 2)
    return entropy

def is_noise(text):
    """Refined filter to block common JS code, NOT actual keys."""
    if not text or len(text) < 8: return True
    noise_patterns = ['webpack', 'component', 'internal', 'module', 'render', 'function']
    if any(k in text.lower() for k in noise_patterns): return True
    if re.match(r'^[a-z]+([A-Z][a-z]+)+$', text) and not re.search(r'[0-9!@#$%^&*]', text): return True
    return False

def extract_endpoints_from_js(content):
    """Advanced Regex to extract API endpoints and hidden paths from JS content."""
    endpoint_regex = r"['\"]((?:/|https?://)[a-zA-Z0-9._\-/{}]+(?:(?:\?[a-zA-Z0-9._=\-&]*)?))['\"]"
    endpoints = re.findall(endpoint_regex, content)
    return list(set([e for e in endpoints if len(e) > 3 and not e.endswith(('.js', '.css', '.png', '.jpg', '.svg'))]))

def run_advanced_heuristic_engine(text, absolute_source_url):
    """Python engine for non-pattern secrets, DeepSeek, and iscan.today patterns."""
    findings = []
    patterns = {
        "📁 SENSITIVE FILE": r"\.(env|pem|sql|gitconfig|bash_history|ovpn|sqlite)$",
        "🧠 Auth/Secret": r"(?i)(secret|token|api_key|auth_key|jwt_secret)\s*[:=]\s*['\"]([^'\"\s]{15,})['\"]",
        "🔗 DB/Firebase": r"(?i)(mongodb|postgres|mysql|redis|jdbc|amqp):\/\/[^'\"\s]+|https:\/\/[a-z0-9.-]+\.firebaseio\.com",
        "🐋 DeepSeek Key": r"sk-[a-z0-9]{32}" 
    }
    for label, pat in patterns.items():
        if "📁" in label and re.search(pat, absolute_source_url.lower()):
            findings.append({"Source URL": absolute_source_url, "Commit": "N/A", "Detector": label, "Secret": "File Exposed", "Verified": "N/A", "Score": 100, "Status": "Pending"})
        else:
            matches = re.finditer(pat, text)
            for m in matches:
                val = m.group(2) if "(" in pat and "DeepSeek" not in label else m.group(0)
                if not is_noise(val): 
                    findings.append({"Source URL": absolute_source_url, "Commit": "N/A", "Detector": label, "Secret": val, "Verified": "Heuristic", "Score": 50, "Status": "Pending"})
    return findings

# --- 2. ADVANCED SMART MODULES (IDENTITY, INFRA, DOCKER, SMART ENDPOINTS) ---

def get_favicon_hash(url):
    """Calculates MMH3 hash for Shodan discovery of hidden origin IPs."""
    try:
        response = requests.get(url, timeout=5, verify=False)
        favicon = codecs.encode(response.content, "base64")
        return mmh3.hash(favicon)
    except: return None

def categorize_endpoint(endpoint):
    """Strict extension matching to avoid False Positives like skills.github.com"""
    ep = endpoint.lower()
    critical_extensions = ['.env', '.config', '.git', '.sql', '.yml', '.yaml', '.pem', '.key', '.bash_history', '.dockerignore']
    critical_paths = ['/admin', '/setup', '/config', '/backup', '/phpmyadmin', '/debug']

    if any(ep.endswith(ext) for ext in critical_extensions) or any(path in ep for path in critical_paths):
        return "🔴 ALERT: SENSITIVE FILE"
    if any(k in ep for k in ['api/v', 'graphql', 'swagger', 'internal']):
        return "🟡 MEDIUM (API)"
    return "🟢 LOW (General URL)"

def scan_docker_layers(username, repo_name):
    """Extracts credentials from historical Docker layer instructions."""
    leaks = []
    try:
        tag_url = f"https://hub.docker.com/v2/repositories/{username}/{repo_name}/tags/?page_size=1"
        tag_res = requests.get(tag_url, timeout=5).json()
        if not tag_res.get('results'): return []
        tag = tag_res['results'][0]['name']
        hist_url = f"https://hub.docker.com/v2/repositories/{username}/{repo_name}/tags/{tag}/images"
        hist_res = requests.get(hist_url, timeout=5).json()
        for img in hist_res:
            for layer in img.get('layers', []):
                instr = layer.get('instruction', '')
                if any(k in instr.lower() for k in ['env ', 'password=', 'api_key', 'token']):
                    leaks.append({"Asset": f"{username}/{repo_name}", "Layer": instr[:80], "Risk": "🔴 DOCKER LAYER LEAK"})
    except: pass
    return leaks

def recursive_identity_graph(username):
    """Pivots from GitHub handle to NPM, Gists, and DockerHub."""
    graph, docker_leaks = [], []
    try:
        r = requests.get(f"https://api.github.com/users/{username}/gists", timeout=5)
        if r.status_code == 200:
            for g in r.json(): graph.append({"Type": "📜 Gist", "Link": g['html_url'], "Detail": g.get('description') or "Snippet"})
        r = requests.get(f"https://registry.npmjs.org/-/v1/search?text=author:{username}", timeout=5)
        if r.status_code == 200:
            for p in r.json().get('objects', []): graph.append({"Type": "📦 NPM", "Link": f"https://npmjs.com/package/{p['package']['name']}", "Detail": "Module"})
        r = requests.get(f"https://hub.docker.com/v2/repositories/{username}/?page_size=5", timeout=5)
        if r.status_code == 200:
            for d in r.json().get('results', []):
                graph.append({"Type": "🐋 Docker", "Link": f"https://hub.docker.com/r/{username}/{d['name']}", "Detail": "Image"})
                docker_leaks.extend(scan_docker_layers(username, d['name']))
    except: pass
    return graph, docker_leaks

# --- 3. UI LOGIC & MASTER ENGINE ---

with t11:
    st.subheader("🐷 God-Mode: Critical Intelligence & TruffleHog PoC Fix")
    st.markdown("---")

    if st.button("📥 Import All Assets from Tab 4 (Discovery)", use_container_width=True):
        disc_df = st.session_state.pipe.get('archived_data', pd.DataFrame())
        if disc_df.empty: disc_df = st.session_state.pipe.get('httpx_results', pd.DataFrame())
        if not disc_df.empty:
            url_col = next((col for col in disc_df.columns if col.lower() == 'url'), None)
            if url_col:
                st.session_state.th_import_list = "\n".join(disc_df[url_col].dropna().unique().tolist())
                st.success("Assets Imported.")

    th_mode = st.radio("Target Type:", ["GitHub Org", "GitHub Repo", "JS/File URL List", "AWS S3 Bucket"], horizontal=True, key="th_v19_mode")
    
    col_th1, col_th2 = st.columns([2, 1])
    with col_th1:
        th_target = st.text_area("Target List (Full URLs/Usernames):", value=st.session_state.get('th_import_list', ""), height=150, key="th_v19_input")
        gh_token = st.text_input("GitHub Token:", type="password", key="th_gh_v19")
    
    with col_th2:
        st.markdown("**Engine Settings**")
        do_truffle = st.checkbox("Enable TruffleHog (CLI)", value=True)
        do_heuristic = st.checkbox("Enable Heuristic Engine", value=True)
        do_endpoints = st.checkbox("⛏️ Extract API Endpoints", value=True)
        do_graph = st.checkbox("🔄 Recursive Identity Graph", value=True)
        do_members = st.checkbox("👥 Include Org Members", value=False)
        ver_only = st.checkbox("Show Only Verified", value=False)

    if st.button("🚀 INITIATE ALL-IN-ONE AUDIT", use_container_width=True):
        if not th_target: st.error("Target list is empty.")
        else:
            targets = [t.strip() for t in th_target.split("\n") if t.strip()]
            all_findings, all_endpoints, all_graph, all_docker = [], [], [], []
            scan_queue, scanned = list(set(targets)), set()
            
            with st.status("📡 Extracting Deep PoC Intel...", expanded=True) as status:
                for target in scan_queue:
                    if target in scanned or len(scanned) > 150: continue
                    scanned.add(target)
                    status.write(f"🕵️ Scanning: {target}")

                    # 1. IDENTITY
                    if do_graph and not target.startswith("http"):
                        g_data, d_leaks = recursive_identity_graph(target)
                        all_graph.extend(g_data); all_docker.extend(d_leaks)

                    # 2. HEURISTIC & ENDPOINTS (V19 logic restored)
                    content = ""
                    try:
                        if target.startswith("http"):
                            r = requests.get(target, timeout=5, verify=False)
                            if r.status_code == 200: content = r.text
                        if content:
                            if do_endpoints:
                                for e in extract_endpoints_from_js(content):
                                    all_endpoints.append({"Source URL": target, "Endpoint": e, "Priority": categorize_endpoint(e)})
                            if do_heuristic:
                                all_findings.extend(run_advanced_heuristic_engine(content, target))
                    except: pass

                    # 3. TRUFFLEHOG (POC LINK FIX APPLIED HERE)
                    if do_truffle:
                        th_path = shutil.which("trufflehog") or os.path.expanduser("~/go/bin/trufflehog")
                        if th_mode == "GitHub Org": 
                            cmd = [th_path, "github", f"--org={target}", "--json", "--no-update"]
                            if do_members: cmd.append("--include-members")
                        elif th_mode == "GitHub Repo": cmd = [th_path, "git", target, "--json", "--no-update"]
                        else: cmd = [th_path, "git" if target.startswith("http") else "filesystem", target, "--json", "--no-update"]
                        
                        if ver_only: cmd.append("--results=verified")
                        env = os.environ.copy(); 
                        if gh_token: env["GITHUB_TOKEN"] = gh_token

                        try:
                            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
                            for line in iter(proc.stdout.readline, ""):
                                if line.strip().startswith('{'):
                                    try:
                                        data = json.loads(line)
                                        if data.get('DetectorName'):
                                            # --- 🛠️ DYNAMIC PoC RECONSTRUCTION FIX ---
                                            s_meta = data.get('SourceMetadata', {}).get('Data', {})
                                            scanner = next(iter(s_meta), "Git")
                                            sub = s_meta.get(scanner, {})
                                            
                                            # Extract dynamic Repo URL from TruffleHog result itself
                                            raw_repo_url = sub.get('repository', target)
                                            clean_repo_url = raw_repo_url.replace(".git", "").rstrip('/')
                                            
                                            commit_hash = sub.get('commit', sub.get('commitHash', 'main'))
                                            rel_path = sub.get('file', sub.get('path', ''))
                                            line_num = data.get('SourceMetadata', {}).get('Line', '1')
                                            
                                            # Build REAL Link using the repo metadata found
                                            if rel_path and ("github.com" in clean_repo_url or "github.com" in target):
                                                encoded_path = quote(rel_path)
                                                final_link = f"{clean_repo_url}/blob/{commit_hash}/{encoded_path}#L{line_num}"
                                            else:
                                                final_link = target

                                            all_findings.append({
                                                "Source URL": final_link, 
                                                "Commit": commit_hash[:8] if commit_hash != 'main' else 'main',
                                                "Detector": f"🐷 {data.get('DetectorName')}", 
                                                "Secret": data.get('Raw'), 
                                                "Verified": data.get('Verified'), 
                                                "Score": 100 if data.get('Verified') else 80, "Status": "Pending"
                                            })
                                    except: continue
                            proc.wait()
                        except: pass

                st.session_state.pipe['th_combined_results'] = pd.DataFrame(all_findings).drop_duplicates(subset=['Secret'])
                st.session_state.pipe['discovered_endpoints'] = pd.DataFrame(all_endpoints).drop_duplicates()
                st.session_state.pipe['identity_graph'] = pd.DataFrame(all_graph)
                st.session_state.pipe['docker_leaks'] = pd.DataFrame(all_docker)
                st.success("Audit Finished!")
                st.rerun()

    # --- 4. DISPLAY MODULES ---
    
    res_df = st.session_state.pipe.get('th_combined_results', pd.DataFrame())
    if not res_df.empty:
        with st.expander("🏆 MASTER SECRET REPORT", expanded=True):
            st.data_editor(res_df, column_config={"Source URL": st.column_config.LinkColumn("PoC Link", width="large")}, use_container_width=True, hide_index=True)

    ep_df = st.session_state.pipe.get('discovered_endpoints', pd.DataFrame())
    if not ep_df.empty:
        with st.expander("🎯 CRITICAL SENSITIVE FILE ALERTS", expanded=True):
            st.dataframe(ep_df.sort_values(by="Priority"), use_container_width=True, hide_index=True)

    id_df = st.session_state.pipe.get('identity_graph', pd.DataFrame())
    if not id_df.empty:
        with st.expander("🕸️ IDENTITY & DOCKER LEAKS", expanded=False):
            st.dataframe(id_df, use_container_width=True)
            if not st.session_state.pipe.get('docker_leaks', pd.DataFrame()).empty:
                st.error("Historical Docker Leaks Found")
                st.table(st.session_state.pipe['docker_leaks'])

    st.caption("R3CON-WAY God-Mode V30 | Dynamic PoC Link System")

# ==============================================================================
# TAB 13: Arjun Advanced Parameter Discovery
# ==============================================================================

import streamlit as st
import subprocess
import os
import json

def render_arjun_tab():
    st.markdown("## 🎯 Arjun: Hidden Parameter Discovery")
    
    # --- Configuration Section ---
    with st.container(border=True):
        col1, col2 = st.columns([2, 1])
        
        with col1:
            input_mode = st.radio(
                "Select Input Source:",
                ["Manual Input", "Use URL Discovery Tab"],
                horizontal=True,
                help="Choose whether to type URLs manually or pull them from your Discovery Tab results."
            )
        
        with col2:
            arjun_method = st.selectbox(
                "Request Method:",
                ["GET", "POST", "JSON", "XML"],
                index=0
            )
            arjun_stable = st.checkbox("Enable --stable mode", value=True)

    # --- URL Input Logic ---
    target_urls = []
    
    if input_mode == "Manual Input":
        # Manual entry box
        manual_urls = st.text_area(
            "Paste URLs here (one per line):", 
            placeholder="https://example.com/api/v1/resource",
            height=200
        )
        target_urls = [u.strip() for u in manual_urls.split('\n') if u.strip().startswith("http")]
    
    else:
        # Pull from Discovery Tab
        # Note: This assumes your Discovery Tab saves results to st.session_state.discovery_results
        if 'discovery_results' in st.session_state and st.session_state.discovery_results:
            # Handle if discovery_results is a string (from a text area) or a list
            raw_data = st.session_state.discovery_results
            if isinstance(raw_data, str):
                target_urls = [u.strip() for u in raw_data.split('\n') if u.strip().startswith("http")]
            else:
                target_urls = [u.strip() for u in raw_data if u.strip().startswith("http")]
            
            st.success(f"✅ Automatically loaded {len(target_urls)} URLs from Discovery Tab.")
        else:
            st.warning("⚠️ No URLs found in Discovery Tab memory. Please run that tab first or use 'Manual Input'.")

    # --- Execution Logic ---
    if st.button("🚀 Launch Arjun Scan", use_container_width=True):
        if not target_urls:
            st.error("❌ Error: No valid URLs provided. Ensure they start with http:// or https://")
        else:
            # Files for Arjun processing
            input_file = "arjun_targets.txt"
            output_file = "arjun_results.json"
            
            # Write targets to file
            with open(input_file, "w") as f:
                f.write("\n".join(target_urls))

            # Build Command
            stable_flag = "--stable" if arjun_stable else ""
            # -m method, -i input file, -oJ output JSON
            cmd = f"arjun -i {input_file} -m {arjun_method.lower()} {stable_flag} -oJ {output_file}"

            # UI Progress Status
            with st.status(f"Scanning {len(target_urls)} targets with Arjun...", expanded=True) as status:
                st.write(f"Executing: `{cmd}`")
                
                # Execute the process
                process = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                
                # Parse Results
                if os.path.exists(output_file):
                    try:
                        with open(output_file, "r") as f:
                            data = json.load(f)
                        
                        st.divider()
                        st.subheader("📊 Discovery Report")
                        
                        found_count = 0
                        for url, params in data.items():
                            if params:
                                found_count += 1
                                # Logic to display where it was found
                                loc = "URL Query String" if arjun_method == "GET" else f"{arjun_method} Request Body"
                                
                                with st.expander(f"✅ {url}", expanded=True):
                                    st.markdown(f"**Found in:** `{loc}`")
                                    for p in params:
                                        st.success(f"Found Parameter: `{p}`")
                            else:
                                st.write(f"🔘 {url}: No hidden parameters found.")
                        
                        if found_count == 0:
                            st.info("Scan finished. No parameters were discovered on these targets.")
                        
                        # Cleanup temporary files
                        os.remove(output_file)
                        os.remove(input_file)
                        
                    except Exception as e:
                        st.error(f"Failed to parse Arjun results: {str(e)}")
                else:
                    st.error("Arjun finished but failed to generate a results file.")
                    if process.stderr:
                        st.code(process.stderr, language="bash")
                
                status.update(label="Scan Complete!", state="complete", expanded=False)

# Call the function to display the tab
render_arjun_tab()
