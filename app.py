from flask import Flask, render_template, request, jsonify, send_file
from pathlib import Path
import shutil, socket, threading, queue, time, hashlib, os, platform

app = Flask(__name__, static_folder='static', template_folder='templates')

# -------------------------
# Configuration / categories
# -------------------------
FILE_CATEGORIES = {
    "Images": [".jpg", ".jpeg", ".png", ".gif", ".bmp", ".svg", ".webp"],
    "Documents": [".pdf", ".doc", ".docx", ".txt", ".odt", ".rtf", ".ppt", ".pptx", ".xls", ".xlsx", ".csv"],
    "Audio": [".mp3", ".wav", ".flac", ".m4a", ".aac", ".ogg"],
    "Videos": [".mp4", ".mkv", ".mov", ".avi", ".webm"],
    "Archives": [".zip", ".rar", ".7z", ".tar", ".gz"],
    "Code": [".py", ".js", ".ts", ".java", ".c", ".cpp", ".html", ".css", ".json", ".xml"],
    "Others": []
}

def get_category(ext):
    ext = ext.lower()
    for cat, exts in FILE_CATEGORIES.items():
        if ext in exts:
            return cat
    return "Others"

# -------------------------
# File Organizer
# -------------------------
def organize_folder(folder_path: str, copy=False):
    folder = Path(folder_path).expanduser()
    if not folder.exists() or not folder.is_dir():
        return {"status":"error","message":"Folder not found or not a directory."}
    moved = []
    errors = []
    for item in folder.iterdir():
        try:
            if item.is_file():
                cat = get_category(item.suffix)
                dest = folder / cat
                dest.mkdir(exist_ok=True)
                target = dest / item.name
                i = 1
                while target.exists():
                    target = dest / f"{item.stem}_{i}{item.suffix}"
                    i += 1
                if copy:
                    shutil.copy2(str(item), str(target))
                else:
                    shutil.move(str(item), str(target))
                moved.append({"from": str(item.name), "to": str(target.relative_to(folder))})
        except Exception as e:
            errors.append({"file": str(item.name), "error": str(e)})
    return {"status":"success","moved_count": len(moved), "moved": moved, "errors": errors}

# -------------------------
# Port Scanner (threaded)
# -------------------------
def scan_worker(host, q_in, q_out, timeout):
    while True:
        port = q_in.get()
        if port is None:
            break
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            res = s.connect_ex((host, port))
            q_out.put((port, res==0))
        except Exception:
            q_out.put((port, False))
        finally:
            s.close()
            q_in.task_done()

def run_port_scan(host, start, end, threads=150, timeout=0.6, max_ports=5000):
    try:
        socket.gethostbyname(host)
    except Exception as e:
        return {"status":"error","message":f"Host resolution failed: {e}"}
    total = end - start + 1
    if total > max_ports:
        return {"status":"error","message":f"Port range too large (> {max_ports}). Use smaller range."}
    q_in = queue.Queue()
    q_out = queue.Queue()
    for p in range(start, end+1):
        q_in.put(p)
    worker_threads = []
    for _ in range(min(threads, total)):
        t = threading.Thread(target=scan_worker, args=(host, q_in, q_out, timeout), daemon=True)
        t.start()
        worker_threads.append(t)
    q_in.join()
    results = []
    while not q_out.empty():
        port, is_open = q_out.get()
        results.append({"port": port, "open": is_open})
    results.sort(key=lambda x: x["port"])
    return {"status":"success","host":host,"ports":results}

# -------------------------
# Hash generator / integrity
# -------------------------
def compute_hash(file_path: Path, algo='sha256'):
    h = hashlib.new(algo)
    with file_path.open('rb') as f:
        for block in iter(lambda: f.read(65536), b''):
            h.update(block)
    return h.hexdigest()

# -------------------------
# Password strength
# -------------------------
import re
def password_strength(pw: str):
    score = 0
    reasons = []
    length = len(pw)
    if length >= 8: score += 1
    else: reasons.append("Too short (min 8 chars)")
    if re.search(r'[a-z]', pw) and re.search(r'[A-Z]', pw):
        score += 1
    else:
        reasons.append("Use both lower and upper case")
    if re.search(r'\d', pw):
        score += 1
    else:
        reasons.append("Add numbers")
    if re.search(r'[^A-Za-z0-9]', pw):
        score += 1
    else:
        reasons.append("Add special characters")
    if length >= 12:
        score += 1
    strength = ["Very weak","Weak","Okay","Good","Strong","Very strong"][min(max(score,0),5)]
    return {"score": score, "strength": strength, "reasons": reasons}

# -------------------------
# Network info
# -------------------------
def get_network_info():
    try:
        hostname = socket.gethostname()
        local_ip = socket.gethostbyname(hostname)
    except:
        hostname = platform.node()
        local_ip = "Unavailable"
    return {"hostname": hostname, "local_ip": local_ip, "platform": platform.platform()}

# -------------------------
# Flask routes
# -------------------------
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/organize', methods=['POST'])
def api_organize():
    data = request.json or {}
    folder = data.get('folder','').strip()
    copy = bool(data.get('copy', False))
    if not folder:
        return jsonify({"status":"error","message":"Folder path is required."}), 400
    res = organize_folder(folder, copy=copy)
    return jsonify(res)

@app.route('/api/scan', methods=['POST'])
def api_scan():
    data = request.json or {}
    host = data.get('host','').strip()
    ports = data.get('ports','1-1024').strip()
    threads = int(data.get('threads',150))
    timeout = float(data.get('timeout',0.6))
    if not host:
        return jsonify({"status":"error","message":"Host is required."}), 400
    try:
        if '-' in ports:
            s,e = ports.split('-',1)
            start = max(1, int(s))
            end = min(65535, int(e))
        else:
            start = end = int(ports)
    except Exception:
        return jsonify({"status":"error","message":"Invalid port range."}), 400
    start_time = time.time()
    res = run_port_scan(host, start, end, threads=threads, timeout=timeout)
    if res.get('status') == 'success':
        res['duration'] = round(time.time() - start_time, 2)
    return jsonify(res)

@app.route('/api/hash', methods=['POST'])
def api_hash():
    data = request.json or {}
    text = data.get('text')
    file_path = data.get('file')  # optional absolute path on server
    algo = data.get('algo','sha256')
    if not text and not file_path:
        return jsonify({"status":"error","message":"Provide text or server file path to hash."}), 400
    try:
        if text:
            h = hashlib.new(algo, text.encode('utf-8')).hexdigest()
        else:
            p = Path(file_path)
            if not p.exists() or not p.is_file():
                return jsonify({"status":"error","message":"File not found on server."}), 400
            h = compute_hash(p, algo=algo)
        return jsonify({"status":"success","algo":algo,"hash":h})
    except Exception as e:
        return jsonify({"status":"error","message":str(e)}), 500

@app.route('/api/password', methods=['POST'])
def api_password():
    data = request.json or {}
    pw = data.get('password','')
    if not pw:
        return jsonify({"status":"error","message":"Password required."}), 400
    return jsonify({"status":"success","result": password_strength(pw)})

@app.route('/api/integrity', methods=['POST'])
def api_integrity():
    data = request.json or {}
    file_path = data.get('file','').strip()
    algo = data.get('algo','sha256')
    compare = data.get('compare')  # optional hash to compare
    if not file_path:
        return jsonify({"status":"error","message":"File path required (server path)."}), 400
    p = Path(file_path)
    if not p.exists() or not p.is_file():
        return jsonify({"status":"error","message":"File not found."}), 400
    try:
        h = compute_hash(p, algo=algo)
        ok = None
        if compare:
            ok = (h == compare)
        return jsonify({"status":"success","file":str(p.name),"algo":algo,"hash":h,"match":ok})
    except Exception as e:
        return jsonify({"status":"error","message":str(e)}), 500

@app.route('/api/network', methods=['GET'])
def api_network():
    return jsonify({"status":"success","info": get_network_info()})

if __name__ == '__main__':
    app.run(debug=True)
