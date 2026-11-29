#!/usr/bin/env python3
"""
Process Network Monitor v3
Tracks TCP, UDP, DNS for selected processes.
Requirements: Python 3.8+, psutil (pip install psutil)
Run as Administrator for full functionality!
"""
import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog, messagebox
import psutil
import threading
import time
import socket
import subprocess
import os
import re
import sys
import ctypes
import ctypes.wintypes
import struct
from datetime import datetime
from collections import OrderedDict, defaultdict


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False


# === Windows IP Helper API for UDP ===
iphlpapi = ctypes.windll.iphlpapi
UDP_TABLE_OWNER_PID = 1
AF_INET = 2


class MIB_UDPOWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwLocalAddr", ctypes.wintypes.DWORD),
        ("dwLocalPort", ctypes.wintypes.DWORD),
        ("dwOwningPid", ctypes.wintypes.DWORD),
    ]


def get_all_tcp_connections():
    """netstat -ano, ESTABLISHED only"""
    result = []
    try:
        r = subprocess.run(
            ["netstat", "-ano"],
            capture_output=True, text=True, timeout=5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        for line in r.stdout.splitlines():
            line = line.strip()
            if not line or not line.startswith("TCP"):
                continue
            parts = line.split()
            if len(parts) < 5:
                continue
            state = parts[3]
            if state != "ESTABLISHED":
                continue
            remote = parts[2]
            pid = int(parts[4]) if parts[4].isdigit() else 0
            if ":" not in remote or "]" in remote:
                continue
            rip, rport = remote.rsplit(":", 1)
            result.append({
                "pid": pid,
                "remote_ip": rip,
                "remote_port": int(rport) if rport.isdigit() else 0,
                "local": parts[1],
            })
    except Exception:
        pass
    return result


def get_all_udp_endpoints():
    result = []
    try:
        size = ctypes.wintypes.DWORD(0)
        iphlpapi.GetExtendedUdpTable(
            None, ctypes.byref(size), False, UDP_TABLE_OWNER_PID, AF_INET, 0
        )
        buf = ctypes.create_string_buffer(size.value)
        ret = iphlpapi.GetExtendedUdpTable(
            buf, ctypes.byref(size), False, UDP_TABLE_OWNER_PID, AF_INET, 0
        )
        if ret != 0:
            return result
        num = struct.unpack_from("I", buf, 0)[0]
        off = 4
        for i in range(num):
            e = MIB_UDPOWNER_PID.from_buffer_copy(
                buf, off + i * ctypes.sizeof(MIB_UDPOWNER_PID)
            )
            lip = socket.inet_ntoa(struct.pack("<I", e.dwLocalAddr))
            lport = socket.ntohs(e.dwLocalPort)
            if lport > 0:
                result.append({"pid": e.dwOwningPid, "local_addr": lip, "local_port": lport})
    except Exception:
        pass
    return result


def get_dns_cache_ipmap():
    """
    Returns dict ip -> domain from DNS cache via PowerShell.
    Works without admin privileges.
    """
    ip_map = {}
    # Type 1 = A record (IPv4), Type 28 = AAAA record (IPv6)
    for rtype in (1, 28):
        try:
            r = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "Get-DnsClientCache -RecordName * | "
                 f"Where-Object Type -eq {rtype} | "
                 "Select-Object Name,Data | Format-Table -AutoSize -Wrap"],
                capture_output=True, text=True, timeout=10,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            for line in r.stdout.splitlines():
                line = line.strip()
                if not line or line.startswith("Name") or line.startswith("----"):
                    continue
                parts = re.split(r'\s{2,}', line)
                if len(parts) >= 2:
                    name = parts[0].strip()
                    ip_val = parts[1].strip()
                    if ip_val and name and ip_val != "0.0.0.0":
                        ip_map[ip_val] = name
        except Exception:
            pass
    return ip_map


def get_dns_cache_entries():
    """Returns list of {name, type, data} for DNS cache diff (new entries detection)"""
    entries = []
    try:
        # Get all records with Format-List for easy parsing
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-DnsClientCache -RecordName * | "
             "Select-Object Name,Type,Data | Format-List"],
            capture_output=True, text=True, timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        current = {}
        for line in r.stdout.splitlines():
            line = line.strip()
            if line.startswith("Name"):
                if current.get("name"):
                    entries.append(current)
                current = {"name": line.split(":", 1)[1].strip() if ":" in line else ""}
            elif line.startswith("Type") and ":" in line:
                current["type"] = line.split(":", 1)[1].strip()
            elif line.startswith("Data") and ":" in line:
                current["data"] = line.split(":", 1)[1].strip()
        if current.get("name"):
            entries.append(current)
    except Exception:
        pass
    return entries


def resolve_ip(ip):
    """Try nslookup for reverse resolution"""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except Exception:
        pass
    try:
        r = subprocess.run(
            ["nslookup", ip],
            capture_output=True, text=True, timeout=3,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        for line in r.stdout.splitlines():
            if "name =" in line.lower():
                name = line.split("=", 1)[1].strip().rstrip(".")
                if name:
                    return name
    except Exception:
        pass
    return None


def get_child_pids(parent_pids):
    children = set()
    for proc in psutil.process_iter(["pid", "ppid"]):
        try:
            if proc.info["ppid"] in parent_pids:
                children.add(proc.info["pid"])
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    if children:
        children |= get_child_pids(children)
    return children


class ProcessNetworkMonitor:
    def __init__(self, root):
        self.root = root
        self.root.title(
            "Process Network Monitor v3"
            + (" [ADMIN]" if is_admin() else " [limited - run as Admin]")
        )
        self.root.geometry("1050x720")
        self.root.minsize(850, 500)

        self.monitoring = False
        self.monitor_thread = None
        self.target_pids = set()
        self.all_tracked_pids = set()
        self.target_name = ""

        # Simple set of seen keys - if already in set, skip
        self.seen_connections = set()
        self.seen_domains = set()
        self.log_file = None
        self.dns_cache_names = set()
        self.interval = 1

        # IP -> domain mapping built from DNS cache
        self.ip_to_domain = {}

        self._build_gui()

    def _build_gui(self):
        style = ttk.Style()
        style.configure("Green.TLabel", foreground="green")
        style.configure("Red.TLabel", foreground="red")
        style.configure("Gray.TLabel", foreground="gray")

        # --- Process selection ---
        f1 = ttk.LabelFrame(self.root, text="Process Selection", padding=8)
        f1.pack(fill=tk.X, padx=8, pady=(8, 4))

        row1 = ttk.Frame(f1)
        row1.pack(fill=tk.X)

        ttk.Label(row1, text="Name:").pack(side=tk.LEFT)
        self.entry_name = ttk.Entry(row1, width=30)
        self.entry_name.pack(side=tk.LEFT, padx=(4, 8))
        self.entry_name.bind("<Return>", lambda e: self.find_processes())

        ttk.Button(row1, text="Find", command=self.find_processes).pack(side=tk.LEFT, padx=2)
        ttk.Button(row1, text="List All", command=self.list_all_processes).pack(side=tk.LEFT, padx=2)

        ttk.Label(row1, text="  Every(s):").pack(side=tk.LEFT, padx=(12, 2))
        self.entry_interval = ttk.Entry(row1, width=4)
        self.entry_interval.pack(side=tk.LEFT)
        self.entry_interval.insert(0, "1")

        self.var_children = tk.BooleanVar(value=True)
        ttk.Checkbutton(row1, text="Child procs", variable=self.var_children).pack(
            side=tk.LEFT, padx=(12, 0)
        )

        row2 = ttk.Frame(f1)
        row2.pack(fill=tk.X, pady=(4, 0))
        self.lbl_pids = ttk.Label(row2, text="PIDs: -", style="Gray.TLabel")
        self.lbl_pids.pack(side=tk.LEFT)

        # --- Control ---
        f2 = ttk.Frame(self.root, padding=4)
        f2.pack(fill=tk.X, padx=8)

        self.btn_start = ttk.Button(f2, text="Start", command=self.start_monitoring)
        self.btn_start.pack(side=tk.LEFT, padx=2)
        self.btn_stop = ttk.Button(f2, text="Stop", command=self.stop_monitoring, state=tk.DISABLED)
        self.btn_stop.pack(side=tk.LEFT, padx=2)

        ttk.Separator(f2, orient=tk.VERTICAL).pack(side=tk.LEFT, fill=tk.Y, padx=8)

        ttk.Button(f2, text="Export", command=self.export_log).pack(side=tk.LEFT, padx=2)
        ttk.Button(f2, text="Clear", command=self.clear_log).pack(side=tk.LEFT, padx=2)
        ttk.Button(f2, text="Refresh DNS Map", command=self.force_refresh_dns).pack(side=tk.LEFT, padx=2)

        self.lbl_status = ttk.Label(f2, text="Ready", style="Gray.TLabel")
        self.lbl_status.pack(side=tk.RIGHT, padx=8)

        # --- Stats ---
        f3 = ttk.Frame(self.root, padding=4)
        f3.pack(fill=tk.X, padx=8)
        self.lbl_stats = ttk.Label(f3, text="Connections: 0 | Domains: 0 | PIDs: 0")
        self.lbl_stats.pack(side=tk.LEFT)

        # --- Log ---
        f4 = ttk.LabelFrame(self.root, text="Network Log", padding=4)
        f4.pack(fill=tk.BOTH, expand=True, padx=8, pady=(4, 8))

        self.log_text = scrolledtext.ScrolledText(
            f4, wrap=tk.WORD, font=("Consolas", 9),
            state=tk.DISABLED, bg="#1e1e1e", fg="#d4d4d4",
            insertbackground="white",
        )
        self.log_text.pack(fill=tk.BOTH, expand=True)

        self.log_text.tag_config("time", foreground="#6a9955")
        self.log_text.tag_config("tcp", foreground="#569cd6")
        self.log_text.tag_config("udp", foreground="#ce9178")
        self.log_text.tag_config("dns", foreground="#dcdcaa")
        self.log_text.tag_config("new", foreground="#ff6b6b")
        self.log_text.tag_config("info", foreground="#808080")
        self.log_text.tag_config("child", foreground="#c586c0")

    # ─── Process discovery ───────────────────────────────────────────

    def find_processes(self):
        name = self.entry_name.get().strip().lower()
        if not name:
            return
        self.target_name = name
        pids = []
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                pname = (proc.info["name"] or "").lower()
                pexe = (proc.info.get("exe") or "").lower()
                if name in pname or name in pexe:
                    pids.append(proc.info["pid"])
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        self.target_pids = set(pids)
        self._update_tracked_pids()

        if pids:
            names = []
            for p in sorted(pids)[:5]:
                try:
                    names.append(f"{p}({psutil.Process(p).name()})")
                except Exception:
                    names.append(str(p))
            txt = f"PIDs: {', '.join(names)}"
            if len(pids) > 5:
                txt += f" +{len(pids)-5} more"
            self.lbl_pids.config(text=txt, style="Green.TLabel")
        else:
            self.lbl_pids.config(text="PIDs: not found", style="Red.TLabel")

    def _update_tracked_pids(self):
        self.all_tracked_pids = set(self.target_pids)
        if self.var_children.get():
            self.all_tracked_pids |= get_child_pids(self.target_pids)

    def list_all_processes(self):
        win = tk.Toplevel(self.root)
        win.title("All Processes - double-click to select")
        win.geometry("650x500")
        search_var = tk.StringVar()
        ttk.Entry(win, textvariable=search_var, width=40).pack(padx=8, pady=4)
        lb = tk.Listbox(win, font=("Consolas", 9))
        lb.pack(fill=tk.BOTH, expand=True, padx=8)
        procs = []
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                procs.append((proc.info["pid"], proc.info["name"] or "", proc.info.get("exe") or ""))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        procs.sort(key=lambda x: x[1].lower())

        def refresh(ft=""):
            lb.delete(0, tk.END)
            fl = ft.lower()
            for pid, name, exe in procs:
                if fl and fl not in name.lower() and fl not in exe.lower() and fl not in str(pid):
                    continue
                lb.insert(tk.END, f"{pid:6}  {name:30}  {exe}")

        refresh()
        search_var.trace_add("write", lambda *a: refresh(search_var.get()))

        def on_select(event):
            sel = lb.curselection()
            if sel:
                line = lb.get(sel[0])
                pid_str = line.split()[0]
                try:
                    pname = psutil.Process(int(pid_str)).name()
                    self.entry_name.delete(0, tk.END)
                    self.entry_name.insert(0, pname.lower().replace(".exe", ""))
                    self.find_processes()
                    win.destroy()
                except Exception:
                    pass

        lb.bind("<Double-Button-1>", on_select)

    # ─── Monitoring ──────────────────────────────────────────────────

    def start_monitoring(self):
        if not self.entry_name.get().strip():
            messagebox.showwarning("Warning", "Enter a process name.")
            return
        self.find_processes()
        if not self.target_pids:
            messagebox.showwarning("Warning", "Process not found.")
            return
        try:
            self.interval = max(0.3, float(self.entry_interval.get()))
        except ValueError:
            self.interval = 1

        self.monitoring = True
        self.btn_start.config(state=tk.DISABLED)
        self.btn_stop.config(state=tk.NORMAL)
        self.lbl_status.config(text="Monitoring...", style="Green.TLabel")

        # Snapshot DNS cache -> build ip_to_domain map
        self._refresh_dns_map()
        self.dns_cache_names = {e.get("name", "").lower() for e in get_dns_cache_entries()}

        self.monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.monitor_thread.start()

    def stop_monitoring(self):
        self.monitoring = False
        self.btn_start.config(state=tk.NORMAL)
        self.btn_stop.config(state=tk.DISABLED)
        self.lbl_status.config(text="Stopped", style="Gray.TLabel")

    def _monitor_loop(self):
        while self.monitoring:
            try:
                self._refresh_pids()
                self._check_dns()       # DNS first, to build ip_to_domain map
                self._check_tcp_netstat()
                self._check_udp()
            except Exception as e:
                self._log(f"ERROR: {e}", "info")
            self.root.after(0, self._update_stats)
            time.sleep(self.interval)

    def _refresh_pids(self):
        new_pids = set()
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                pname = (proc.info["name"] or "").lower()
                pexe = (proc.info.get("exe") or "").lower()
                if self.target_name in pname or self.target_name in pexe:
                    new_pids.add(proc.info["pid"])
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        self.target_pids = new_pids
        self._update_tracked_pids()

    # ─── DNS cache + IP->domain map ──────────────────────────────────

    def _refresh_dns_map(self):
        """Build ip_to_domain from DNS cache (PowerShell Get-DnsClientCache)"""
        new_map = get_dns_cache_ipmap()
        old_count = len(self.ip_to_domain)
        self.ip_to_domain.update(new_map)
        if len(self.ip_to_domain) > old_count:
            self._log(f"DNS map: +{len(new_map)} entries, total {len(self.ip_to_domain)} IPs mapped", "info")

    def _check_dns(self):
        entries = get_dns_cache_entries()
        current_names = {e.get("name", "").lower() for e in entries}
        new_names = current_names - self.dns_cache_names
        self.dns_cache_names = current_names

        # Always refresh ip->domain map
        self._refresh_dns_map()

        for entry in entries:
            name = entry.get("name", "").lower()
            if name not in new_names:
                continue
            rtype = entry.get("type", "?")
            data = entry.get("data", "")
            ip_str = f"  {data}" if data else ""
            self._log(f"DNS  {entry.get('name', '')}  [{rtype}]{ip_str}", "dns")
            if self.log_file:
                ts = datetime.now().strftime("%H:%M:%S")
                self.log_file.write(f"[{ts}] DNS {entry.get('name','')} type={rtype} data={data}\n")
                self.log_file.flush()

    # ─── TCP ─────────────────────────────────────────────────────────

    def _domain_for_ip(self, ip):
        """Resolve IP -> domain: ip_to_domain map -> nslookup -> gethostbyaddr"""
        if ip in self.ip_to_domain:
            return self.ip_to_domain[ip]
        domain = resolve_ip(ip)
        if domain:
            self.ip_to_domain[ip] = domain  # cache it
            return domain
        return ""

    def _check_tcp_netstat(self):
        conns = get_all_tcp_connections()

        for c in conns:
            if c["pid"] not in self.all_tracked_pids:
                continue

            rip = c["remote_ip"]
            rport = c["remote_port"]
            pid = c["pid"]
            key = f"{rip}:{rport}"

            # --- Dedup: skip if already seen ---
            if key in self.seen_connections:
                continue

            self.seen_connections.add(key)

            domain = self._domain_for_ip(rip)
            is_new_domain = bool(domain and domain.lower() not in self.seen_domains)
            if is_new_domain:
                self.seen_domains.add(domain.lower())

            is_child = pid not in self.target_pids
            tag = "new" if is_new_domain else ("child" if is_child else "tcp")
            pid_label = f"PID={pid}" + (" [child]" if is_child else "")
            dom_str = f"  ->  {domain}" if domain else ""
            self._log(f"TCP  {pid_label}  {rip}:{rport}{dom_str}", tag)

            if self.log_file:
                ts = datetime.now().strftime("%H:%M:%S")
                self.log_file.write(
                    f"[{ts}] TCP PID={pid} {rip}:{rport} {domain} "
                    f"{'child' if is_child else 'main'}\n"
                )
                self.log_file.flush()

    # ─── UDP ─────────────────────────────────────────────────────────

    def _check_udp(self):
        try:
            udps = get_all_udp_endpoints()
        except Exception:
            return
        for u in udps:
            if u["pid"] not in self.all_tracked_pids:
                continue
            if u["local_port"] <= 0:
                continue

            key = f"U:{u['local_addr']}:{u['local_port']}"
            if key in self.seen_connections:
                continue

            self.seen_connections.add(key)
            is_child = u["pid"] not in self.target_pids
            tag = "child" if is_child else "udp"
            pid_label = f"PID={u['pid']}" + (" [child]" if is_child else "")
            self._log(f"UDP  {pid_label}  {u['local_addr']}:{u['local_port']}", tag)
            if self.log_file:
                ts = datetime.now().strftime("%H:%M:%S")
                self.log_file.write(
                    f"[{ts}] UDP PID={u['pid']} {u['local_addr']}:{u['local_port']}\n"
                )
                self.log_file.flush()

    # ─── UI ──────────────────────────────────────────────────────────

    def _log(self, text, tag="info"):
        def _do():
            self.log_text.config(state=tk.NORMAL)
            ts = datetime.now().strftime("%H:%M:%S")
            self.log_text.insert(tk.END, f"[{ts}] ", "time")
            self.log_text.insert(tk.END, f"{text}\n", tag)
            self.log_text.see(tk.END)
            self.log_text.config(state=tk.DISABLED)
        self.root.after(0, _do)

    def _update_stats(self):
        self.lbl_stats.config(
            text=f"Connections: {len(self.seen_connections)} | "
                 f"Domains: {len(self.seen_domains)} | "
                 f"IP map: {len(self.ip_to_domain)} | "
                 f"PIDs: {len(self.all_tracked_pids)} (target: {len(self.target_pids)})"
        )

    def force_refresh_dns(self):
        """Manually refresh the IP->domain mapping from DNS cache"""
        self._refresh_dns_map()
        self._log(f"DNS map refreshed: {len(self.ip_to_domain)} IPs mapped", "info")

    def clear_log(self):
        self.seen_connections.clear()
        self.seen_domains.clear()
        self.ip_to_domain.clear()
        self.dns_cache_names = set()
        self.log_text.config(state=tk.NORMAL)
        self.log_text.delete("1.0", tk.END)
        self.log_text.config(state=tk.DISABLED)
        self._update_stats()

    def export_log(self):
        if not self.seen_connections and not self.seen_domains:
            messagebox.showinfo("Info", "Nothing to export.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".log",
            filetypes=[("Log", "*.log"), ("Text", "*.txt"), ("All", "*.*")],
            initialfile="connections.log",
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            f.write("Process Network Monitor v3 Export\n")
            f.write(f"Process: {self.target_name}\n")
            f.write(f"PIDs: {', '.join(str(p) for p in sorted(self.target_pids))}\n")
            f.write(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("=" * 60 + "\n\n")
            f.write(f"--- Unique Domains ({len(self.seen_domains)}) ---\n")
            for d in sorted(self.seen_domains):
                f.write(f"  {d}\n")
            f.write(f"\n--- IP -> Domain Map ({len(self.ip_to_domain)}) ---\n")
            for ip, dom in sorted(self.ip_to_domain.items()):
                f.write(f"  {ip:20} -> {dom}\n")
            f.write(f"\n--- Connections ({len(self.seen_connections)}) ---\n")
            for k in sorted(self.seen_connections):
                f.write(f"  {k}\n")
        messagebox.showinfo("Exported", f"Saved to:\n{path}")


if __name__ == "__main__":
    root = tk.Tk()
    ProcessNetworkMonitor(root)
    root.mainloop()
