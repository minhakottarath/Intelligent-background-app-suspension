import customtkinter as ctk
import psutil
import threading
import time
import queue
import os
import sys
import subprocess

HAS_MATPLOTLIB = False
try:
    import ctypes
    import matplotlib
    import matplotlib.pyplot as plt
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
    from matplotlib.figure import Figure
    from collections import deque
    matplotlib.use("TkAgg")
    HAS_MATPLOTLIB = True
except ImportError:
    from collections import deque

# --- Administration & UAC ---
def is_admin():
    try:
        if os.name == 'nt':
            return ctypes.windll.shell32.IsUserAnAdmin()
        else:
            return os.getuid() == 0
    except:
        return False

if os.name == 'nt' and not is_admin():
    try:
        ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, " ".join(sys.argv), None, 1)
        sys.exit()
    except Exception as e:
        print(f"Failed to elevate: {e}")

def get_desktop_pids():
    """Identify all PIDs that currently possess a visible desktop window."""
    pids = set()
    if os.name == 'nt':
        def callback(hwnd, extra):
            if ctypes.windll.user32.IsWindowVisible(hwnd):
                pid = ctypes.c_ulong()
                ctypes.windll.user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                if pid.value:
                    pids.add(pid.value)
            return True
        EnumWindowsProc = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
        ctypes.windll.user32.EnumWindows(EnumWindowsProc(callback), 0)
    else:
        try:
            out = subprocess.check_output(['xprop', '-root', '_NET_CLIENT_LIST'], stderr=subprocess.DEVNULL).decode()
            window_ids = [wid.strip() for wid in out.split(',') if wid.strip()]
            for wid in window_ids:
                try:
                    pid_out = subprocess.check_output(['xprop', '-id', wid, '_NET_WM_PID'], stderr=subprocess.DEVNULL).decode()
                    if '=' in pid_out:
                        pids.add(int(pid_out.split('=')[-1].strip()))
                except: continue
        except: pass
    return pids

def get_active_pid():
    if os.name == 'nt':
        try:
            hwnd = ctypes.windll.user32.GetForegroundWindow()
            if hwnd:
                pid = ctypes.c_ulong()
                ctypes.windll.user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                return pid.value
        except: pass
    else:
        try:
            out = subprocess.check_output(['xprop', '-root', '_NET_ACTIVE_WINDOW'], stderr=subprocess.DEVNULL).decode()
            window_id = out.split()[-1]
            if window_id != "0x0":
                pid_out = subprocess.check_output(['xprop', '-id', window_id, '_NET_WM_PID'], stderr=subprocess.DEVNULL).decode()
                if '=' in pid_out:
                    return int(pid_out.split('=')[-1].strip())
        except: pass
    return None

class SuspenderEngine:
    def __init__(self, log_cb, update_cb):
        self.log = log_cb
        self.update_processes = update_cb
        self.is_active = False
        self.is_running = True
        self.idle_timeout = 60 
        
        self.my_pid = os.getpid()
        self.protected_pids = {self.my_pid}
        self.tracked_processes = {}
        self.desktop_pids = set()
        self.family_status = {}

        self.history_max = 60 
        self.history_sys = deque([0]*self.history_max, maxlen=self.history_max)
        self.history_rec = deque([0]*self.history_max, maxlen=self.history_max)
        
        self.data_collection_enabled = False
        self.last_io_counters = {}
        self.metrics_file = "process_metrics.csv"
        
        if not os.path.exists(self.metrics_file):
            import csv
            with open(self.metrics_file, 'w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(['timestamp', 'hour', 'day_of_week', 'pid', 'name', 'cpu_percent', 'memory_percent', 'io_read_delta', 'io_write_delta', 'threads', 'status_label'])
        
        # ML State
        self.ml_mode_enabled = False
        self.ml_classifier = None
        self.model_path = "suspender_brain.joblib"
        self.load_ml_model()

        if os.name == 'nt':
            self.sys_paths = [os.environ.get('SystemRoot', 'C:\\Windows').lower()]
        else:
            self.sys_paths = ['/bin', '/sbin', '/usr/lib', '/lib', '/usr/bin']

    def is_safe(self, p):
        try:
            if p.pid in self.desktop_pids:
                crit_names = ['explorer.exe', 'taskmgr.exe', 'python.exe', 'code.exe', 'cmd.exe', 'powershell.exe']
                name = p.name().lower()
                if any(c in name for c in crit_names): return False
                return True
            exe = p.exe().lower()
            if any(exe.startswith(path) for path in self.sys_paths): return False
            return False
        except: return False

    def start(self):
        self.is_active = True
        self.log("[+] ENGINE START: Monitoring background activity.")

    def stop(self):
        self.is_active = False
        self.log("[-] ENGINE STOP: Resuming all apps...")
        for pid in list(self.tracked_processes.keys()):
            self.resume_process(pid)
        self.tracked_processes.clear()

    def release_process_memory(self, p):
        pid = p.pid
        reclaimed = 0
        try:
            # Measure before
            before = p.memory_info().rss
            
            if os.name == 'nt':
                PROCESS_SET_QUOTA = 0x0100
                PROCESS_QUERY_INFORMATION = 0x0400
                handle = ctypes.windll.kernel32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_QUERY_INFORMATION, False, pid)
                if handle:
                    ctypes.windll.kernel32.SetProcessWorkingSetSize(handle, -1, -1)
                    try: ctypes.windll.psapi.EmptyWorkingSet(handle)
                    except: pass
                    ctypes.windll.kernel32.CloseHandle(handle)
            else:
                # 1. Advanced Advisory (MADV_PAGEOUT)
                try:
                    self.reclaim_linux_advanced(pid)
                except Exception as e:
                    self.log(f"[DEBUG] Advanced Reclaim Error: {e}")
                
                # 2. Cgroup V2 Forced Reclamation (Kernel 5.16+)
                try:
                    self.force_cgroup_reclaim(pid)
                except Exception as e:
                    pass # Silent fallback
                
                # 3. Last Resort: clear_refs (Reset Working Set)
                try:
                    with open(f"/proc/{pid}/clear_refs", "w") as f:
                        f.write("1\n") # 1 = reset all bits
                except Exception as e:
                    self.log(f"[DEBUG] clear_refs failed: {e}")

            time.sleep(0.1) # Wait for OS to sync
            after = p.memory_info().rss
            reclaimed = max(0, (before - after) / (1024 * 1024)) # MB
            
            if reclaimed < 0.1 and not os.name == 'nt':
                # No release detected? Log diagnostic info.
                self.log(f"[INFO] Reclaim attempted for {p.name()} (No physical release detected). Check sudo perms.")

        except: pass
        return reclaimed

    def force_cgroup_reclaim(self, pid):
        """Force the Linux kernel to 'steal' memory from a specific cgroup (Memory Reclaim)."""
        try:
            # 1. Find the process's cgroup v2 path
            cgroup_path = ""
            with open(f"/proc/{pid}/cgroup", "r") as f:
                for line in f:
                    if line.startswith("0::"): # Cgroup v2
                        cgroup_path = line.strip().split(":")[-1]
                        break
            
            if not cgroup_path: return
            
            # 2. Construct the reclamation path
            reclaim_file = f"/sys/fs/cgroup{cgroup_path}/memory.reclaim"
            if os.path.exists(reclaim_file):
                # Try to reclaim a significant amount (e.g., 500MB)
                with open(reclaim_file, "w") as f:
                    f.write("500M\n")
        except: pass

    def reclaim_linux_advanced(self, pid):
        """Advanced Linux Kernel Memory Reclamation (MADV_PAGEOUT)."""
        MADV_PAGEOUT = 21
        SYS_pidfd_open = 434
        SYS_process_madvise = 440
        
        class iovec(ctypes.Structure):
            _fields_ = [("iov_base", ctypes.c_void_p), ("iov_len", ctypes.c_size_t)]
            
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        
        # 1. Force MSYNC (Flush dirty pages to backing store/swap)
        MS_SYNC = 0x04
        try:
            with open(f"/proc/{pid}/maps", "r") as f:
                for line in f:
                    parts = line.split()
                    addr_range = parts[0].split('-')
                    start, end = int(addr_range[0], 16), int(addr_range[1], 16)
                    # Sync this segment to ensure it is 'Persistent'
                    libc.msync(ctypes.c_void_p(start), end - start, MS_SYNC)
        except: pass

        # 2. Open PIDFD for Advisory
        pidfd = libc.syscall(SYS_pidfd_open, pid, 0)
        if pidfd < 0: return

        try:
            # 3. Aggressively page-out ALL valid segments
            with open(f"/proc/{pid}/maps", "r") as f:
                for line in f:
                    parts = line.split()
                    addr_range = parts[0].split('-')
                    start, end = int(addr_range[0], 16), int(addr_range[1], 16)
                    iov = iovec(ctypes.c_void_p(start), end - start)
                    res = libc.syscall(SYS_process_madvise, pidfd, ctypes.byref(iov), 1, MADV_PAGEOUT, 0)
                    if res < 0:
                        errno = ctypes.get_errno()
                        if errno == 1: # EPERM
                            self.log(f"[PERM ERROR] Reclaim PID {pid} requires sudo.")
            
            # 4. Mark pages as 'Cold' (clear_refs Type 1)
            try:
                with open(f"/proc/{pid}/clear_refs", "w") as f:
                    f.write("1\n") # 1 = clear all bits
            except: pass
            
            # 5. Favor this process for eviction (OOM Score Adjustment)
            try:
                with open(f"/proc/{pid}/oom_score_adj", "w") as f:
                    f.write("500\n") # Higher probability of being swapped out or killed if critical
            except: pass
            
        finally:
            os.close(pidfd)

    def force_global_reclaim(self):
        """Perform system-wide memory cache drops and heap trimming."""
        try:
            if os.name != 'nt':
                self.log("[*] Forcing Global Memory Reclaim...")
                subprocess.run(['sync'], check=False)
                try:
                    with open('/proc/sys/vm/drop_caches', 'w') as f: f.write('3\n')
                    self.log("[+] Kernel Drop Caches (3) Successful.")
                except: self.log("[ERROR] Root required to drop caches.")
                try:
                    with open('/proc/sys/vm/compact_memory', 'w') as f: f.write('1\n')
                    self.log("[+] Kernel Memory Compaction Triggered.")
                except: pass
                try:
                    libc = ctypes.CDLL("libc.so.6", use_errno=True)
                    libc.malloc_trim(0)
                    self.log("[+] Suspender Heap Trimmed (malloc_trim).")
                except: pass
            else:
                self.log("[!] Note: Global sync/cache dropping is Linux specific.")
        except Exception as e: self.log(f"[ERROR] Global Reclaim Failed: {e}")

    def load_ml_model(self):
        try:
            import joblib
            if os.path.exists(self.model_path):
                self.ml_classifier = joblib.load(self.model_path)
                self.log("[+] ML Model Loaded. Ready for Smart Suspension.")
            else:
                self.log("[!] No ML Model found. Train one to enable smart features.")
        except ImportError:
            self.log("[ERROR] ML Dependency missing (joblib). Run: pip install -r requirements.txt")
        except Exception as e:
            self.log(f"[ERROR] Failed to load ML Model: {e}")

    def train_ml_model(self):
        self.log("[*] Training ML Brain... please wait.")
        try:
            import pandas as pd
            from sklearn.linear_model import LogisticRegression
            from sklearn.preprocessing import LabelEncoder
            import joblib
            
            if not os.path.exists(self.metrics_file):
                self.log("[ERROR] No data found to train. Enable Data Collection first.")
                return
                
            df = pd.read_csv(self.metrics_file)
            if len(df) < 100:
                self.log(f"[!] Not enough data (Currently {len(df)} samples, need >100). Keep collecting.")
                return
                
            le = LabelEncoder()
            df['name_enc'] = le.fit_transform(df['name'])
            X = df[['hour', 'day_of_week', 'name_enc', 'cpu_percent', 'memory_percent', 'threads']]
            y = df['status_label']
            
            model = LogisticRegression(max_iter=1000)
            model.fit(X, y)
            joblib.dump({'model': model, 'encoder': le}, self.model_path)
            self.ml_classifier = {'model': model, 'encoder': le}
            self.log("[COMPLETED] Brain trained successfully! You can now enable ML Mode.")
        except ImportError as ie:
            self.log(f"[ERROR] ML Dependencies missing ({ie.name}). Run: pip install -r requirements.txt")
        except Exception as e: 
            self.log(f"[ERROR] Training Failed: {e}")

    def resume_process(self, pid):
        try:
            # Restore OOM Score to neutral (0) before resuming
            if os.name != 'nt':
                try:
                    with open(f"/proc/{pid}/oom_score_adj", "w") as f:
                        f.write("0\n")
                except: pass
            
            p = psutil.Process(pid)
            p.resume()
            if pid in self.tracked_processes:
                self.tracked_processes[pid]['status'] = 'Running'
        except: pass

    def run_loop(self):
        psutil.cpu_percent(interval=None)
        while self.is_running:
            if not self.is_active:
                time.sleep(1)
                continue
            self.desktop_pids = get_desktop_pids()
            active_pid = get_active_pid()
            active_name = None
            now = time.time()
            lt = time.localtime(now)
            curr_hour, curr_dow = lt.tm_hour, lt.tm_wday
            
            if active_pid:
                try:
                    p_active = psutil.Process(active_pid)
                    active_name = p_active.name().lower()
                    self.family_status[active_name] = now
                except: pass

            current_pids = set()
            process_metrics = []
            for p in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent', 'num_threads']):
                try:
                    pid, name, status = p.info['pid'], p.info['name'].lower(), p.status()
                    try:
                        io = p.io_counters()
                        curr_io = (io.read_bytes, io.write_bytes)
                        last_io = self.last_io_counters.get(pid, curr_io)
                        io_read_delta, io_write_delta = curr_io[0] - last_io[0], curr_io[1] - last_io[1]
                        self.last_io_counters[pid] = curr_io
                    except: io_read_delta = io_write_delta = 0

                    if self.data_collection_enabled:
                        label = 1 if status == 'running' else 0
                        process_metrics.append([time.strftime('%Y-%m-%d %H:%M:%S'), curr_hour, curr_dow, pid, p.info['name'], p.info['cpu_percent'], p.info['memory_percent'], io_read_delta, io_write_delta, p.info['num_threads'], label])

                    if not self.is_safe(p): continue
                    current_pids.add(pid)
                    if pid not in self.tracked_processes:
                        self.tracked_processes[pid] = {'name': p.info['name'], 'idle_since': now, 'status': 'Running', 'reclaimed': 0}

                    state = self.tracked_processes[pid]
                    is_active_family = (name == active_name) or (now - self.family_status.get(name, 0) < 1.0)
                    
                    if pid == active_pid or is_active_family:
                        state['idle_since'] = now
                        if state['status'] == 'Suspended':
                            self.resume_process(pid)
                            self.log(f"[WAKE] {state['name']} (Focus detected)")
                    else:
                        if state['status'] == 'Running' and (now - state['idle_since'] >= self.idle_timeout):
                            should_suspend = True
                            if self.ml_mode_enabled and self.ml_classifier:
                                try:
                                    model, le = self.ml_classifier['model'], self.ml_classifier['encoder']
                                    try: name_enc = le.transform([p.info['name']])[0]
                                    except: name_enc = -1
                                    features = [[curr_hour, curr_dow, name_enc, p.info['cpu_percent'], p.info['memory_percent'], p.info['num_threads']]]
                                    if model.predict(features)[0] == 1: should_suspend = False
                                except: pass
                            if should_suspend:
                                # 1. Persist and Page-Out State to Disk (Swap)
                                state['reclaimed'] = self.release_process_memory(p)
                                # 2. Technically Suspend (SIGSTOP)
                                p.suspend()
                                state['status'] = 'Suspended'
                                self.log(f"[zZz] Hibernated: {state['name']} ({format_size(state['reclaimed'])} Stored on Disk)")
                except (psutil.NoSuchProcess, psutil.AccessDenied): continue

            total_reclaimed = sum(d.get('reclaimed', 0) for d in self.tracked_processes.values())
            try:
                sys_used = psutil.virtual_memory().used / (1024 * 1024)
                self.history_sys.append(sys_used)
                self.history_rec.append(total_reclaimed)
            except: pass

            if self.data_collection_enabled and process_metrics:
                import csv
                try:
                    with open(self.metrics_file, 'a', newline='') as f:
                        csv.writer(f).writerows(process_metrics)
                except: pass

            for dp in list(self.tracked_processes.keys()):
                if dp not in current_pids: del self.tracked_processes[dp]

            # Periodic self-trim (Linux)
            if os.name != 'nt':
                try:
                    ctypes.CDLL("libc.so.6", use_errno=True).malloc_trim(0)
                except: pass

            gui_list = [(pid, d['name'], d['status'], int(now - d['idle_since']), d['reclaimed']) for pid, d in self.tracked_processes.items()]
            self.update_processes(gui_list)
            time.sleep(2)

class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Guardian Suspender v3.0 - Memory Dashboard")
        self.geometry("1100x750")
        ctk.set_appearance_mode("dark")
        self.table_rows = {} # pid -> {row, name_lbl, rec_lbl}

        self.header = ctk.CTkFrame(self, height=60)
        self.header.pack(fill="x", padx=10, pady=10)
        ctk.CTkLabel(self.header, text="🛡️ Guardian Suspender", font=("Arial", 22, "bold")).pack(side="left", padx=20)

        # Controls Right to Left
        self.sw_collect = ctk.CTkSwitch(self.header, text="Data Log", command=self.toggle_collection)
        self.sw_collect.pack(side="right", padx=15)
        self.sw_engine = ctk.CTkSwitch(self.header, text="Engine ON", command=self.toggle_engine, fg_color="green")
        self.sw_engine.pack(side="right", padx=15)
        self.sw_ml = ctk.CTkSwitch(self.header, text="🧠 Smart ML", command=self.toggle_ml)
        self.sw_ml.pack(side="right", padx=10)
        self.btn_train = ctk.CTkButton(self.header, text="🎓 Train", width=80, fg_color="purple", command=self.trigger_training)
        self.btn_train.pack(side="right", padx=10)
        self.btn_reclaim = ctk.CTkButton(self.header, text="🧹 Force", width=80, fg_color="darkred", hover_color="red", command=self.trigger_reclaim)
        self.btn_reclaim.pack(side="right", padx=10)
        self.sw_timeout = ctk.CTkComboBox(self.header, values=["10 Seconds", "30 Seconds", "1 Minute", "5 Minutes"], command=self.update_idle_timeout, width=100)
        self.sw_timeout.set("1 Minute")
        self.sw_timeout.pack(side="right", padx=10)
        
        status_text, status_color = ("🛡️ Elevated", "green") if is_admin() else ("⚠️ Not Elevated", "orange")
        self.lbl_status = ctk.CTkLabel(self.header, text=status_text, text_color=status_color, font=("Arial", 10))
        self.lbl_status.pack(side="left", padx=10)

        self.content = ctk.CTkFrame(self, fg_color="transparent")
        self.content.pack(fill="both", expand=True, padx=10, pady=10)

        self.left_col = ctk.CTkFrame(self.content, width=450)
        self.left_col.pack(side="left", fill="both", expand=True, padx=(0,5))
        self.table_header = ctk.CTkFrame(self.left_col, height=30, fg_color="#333333")
        self.table_header.pack(fill="x", padx=2, pady=2)
        ctk.CTkLabel(self.table_header, text="PROCESS NAME & STATUS", font=("Arial", 11, "bold")).pack(side="left", padx=10)
        ctk.CTkLabel(self.table_header, text="RECLAIMED", font=("Arial", 11, "bold")).pack(side="right", padx=20)
        self.table_frame = ctk.CTkScrollableFrame(self.left_col, fg_color="#1a1a1a")
        self.table_frame.pack(fill="both", expand=True, padx=2, pady=2)

        self.right_col = ctk.CTkFrame(self.content)
        self.right_col.pack(side="right", fill="both", expand=True, padx=(5,0))
        self.log_box = ctk.CTkTextbox(self.right_col, height=200, font=("Consolas", 11), fg_color="#000000", text_color="#00ff00")
        self.log_box.pack(fill="x", padx=5, pady=5)
        self.graph_frame = ctk.CTkFrame(self.right_col, fg_color="#222222")
        self.graph_frame.pack(fill="both", expand=True, padx=5, pady=5)
        
        if HAS_MATPLOTLIB:
            self.fig = Figure(figsize=(5, 3), dpi=100, facecolor="#222222")
            self.ax = self.fig.add_subplot(111)
            self.ax.set_facecolor("#111111")
            self.ax.tick_params(colors='white', labelsize=8)
            self.ax.set_title("Memory Impact Over Time", color='white', size=10)
            self.canvas = FigureCanvasTkAgg(self.fig, master=self.graph_frame)
            self.canvas.get_tk_widget().pack(fill="both", expand=True)
        else: self.fig = self.ax = self.canvas = None

        self.q_log, self.q_proc = queue.Queue(), queue.Queue()
        self.engine = SuspenderEngine(self.q_log.put, self.q_proc.put)
        threading.Thread(target=self.engine.run_loop, daemon=True).start()
        self.update_ui()

    def toggle_engine(self): self.engine.start() if self.sw_engine.get() else self.engine.stop()
    def toggle_collection(self): self.engine.data_collection_enabled = bool(self.sw_collect.get())
    def toggle_ml(self): self.engine.ml_mode_enabled = bool(self.sw_ml.get())
    def trigger_training(self): threading.Thread(target=self.engine.train_ml_model, daemon=True).start()
    def trigger_reclaim(self): threading.Thread(target=self.engine.force_global_reclaim, daemon=True).start()

    def update_idle_timeout(self, choice):
        v = int(choice.split()[0])
        self.engine.idle_timeout = v * 60 if 'Minute' in choice else v

    def update_ui(self):
        while not self.q_log.empty():
            self.log_box.insert("end", f"[{time.strftime('%H:%M:%S')}] {self.q_log.get()}\n")
            self.log_box.see("end")

        if not self.q_proc.empty():
            procs = self.q_proc.get()
            active_pids = [p[0] for p in procs]
            for pid, name, status, idle, reclaimed in procs:
                icon = "🟢" if status == "Running" else "💤"
                txt = f"{icon} {name} (PID: {pid})\nIdle: {idle}s"
                rec = f"♻️ {format_size(reclaimed)}" if status == "Suspended" else ""
                if pid not in self.table_rows:
                    row = ctk.CTkFrame(self.table_frame, height=45, fg_color="#2a2a2a" if status == "Suspended" else "transparent")
                    row.pack(fill="x", pady=2, padx=2)
                    lbl_n = ctk.CTkLabel(row, text=txt, font=("Arial", 11), justify="left")
                    lbl_n.pack(side="left", padx=10)
                    lbl_r = ctk.CTkLabel(row, text=rec, font=("Arial", 12, "bold"), text_color="#00ff00")
                    lbl_r.pack(side="right", padx=15)
                    self.table_rows[pid] = {'row': row, 'name': lbl_n, 'rec': lbl_r}
                else:
                    self.table_rows[pid]['row'].configure(fg_color="#2a2a2a" if status == "Suspended" else "transparent")
                    self.table_rows[pid]['name'].configure(text=txt)
                    self.table_rows[pid]['rec'].configure(text=rec)
            for pid in list(self.table_rows.keys()):
                if pid not in active_pids:
                    self.table_rows[pid]['row'].destroy()
                    del self.table_rows[pid]
            if HAS_MATPLOTLIB and self.canvas:
                self.ax.clear()
                self.ax.set_facecolor("#111111")
                self.ax.plot(list(self.engine.history_sys), color='cyan', label='Used')
                self.ax.plot(list(self.engine.history_rec), color='lime', label='Reclaimed')
                self.ax.legend(prop={'size': 7}, facecolor='#222222', labelcolor='white')
                self.ax.tick_params(colors='white', labelsize=7)
                self.canvas.draw()
        self.after(1000, self.update_ui)

def format_size(mb):
    if mb <= 0: return "0 B"
    b = mb * 1024 * 1024
    if b < 1024: return f"{int(b)} B"
    if b < 1024**2: return f"{b/1024:.1f} KB"
    return f"{mb:.1f} MB"

if __name__ == "__main__":
    App().mainloop()
