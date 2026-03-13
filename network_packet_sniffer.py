#!/usr/bin/env python3
"""Network Packet Sniffer - Optimized & Compact"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog
from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, wrpcap
from datetime import datetime
from collections import defaultdict
import threading, queue


class PacketSniffer:
    def __init__(self, root):
        self.root = root
        root.title("Network Packet Sniffer")
        root.geometry("1100x650")
        
        self.packets, self.alerts = [], []
        self.queue = queue.Queue()
        self.sniffing = False
        self.stats = defaultdict(int)
        self.port_tracker = defaultdict(set)
        
        self.build_gui()
        self.update_queue()
    
    def build_gui(self):
        # Title
        tk.Label(self.root, text="🔒 Network Packet Sniffer", font=("Arial", 16, "bold"),
                bg="#2c3e50", fg="white", pady=8).pack(fill="x")
        
        # Controls
        ctrl = tk.Frame(self.root, bg="#ecf0f1", pady=8)
        ctrl.pack(fill="x")
        
        self.iface = tk.StringVar(value="default")
        self.count = tk.StringVar(value="100")
        self.filter = tk.StringVar(value="all")
        
        for i, (lbl, var, w) in enumerate([("Interface:", self.iface, 10), 
                                           ("Count:", self.count, 8)]):
            tk.Label(ctrl, text=lbl, bg="#ecf0f1").grid(row=0, column=i*2, padx=3)
            tk.Entry(ctrl, textvariable=var, width=w).grid(row=0, column=i*2+1, padx=3)
        
        tk.Label(ctrl, text="Filter:", bg="#ecf0f1").grid(row=0, column=4, padx=3)
        ttk.Combobox(ctrl, textvariable=self.filter, width=8, state="readonly",
                    values=["all", "tcp", "udp", "icmp"]).grid(row=0, column=5, padx=3)
        
        self.btn_start = tk.Button(ctrl, text="▶ Start", command=self.start,
                                   bg="#27ae60", fg="white", padx=12)
        self.btn_start.grid(row=0, column=6, padx=3)
        
        self.btn_stop = tk.Button(ctrl, text="⏹ Stop", command=self.stop,
                                 bg="#e74c3c", fg="white", padx=12, state="disabled")
        self.btn_stop.grid(row=0, column=7, padx=3)
        
        for i, (txt, cmd, clr) in enumerate([("💾 Save", self.save, "#3498db"),
                                             ("🗑 Clear", self.clear, "#95a5a6")]):
            tk.Button(ctrl, text=txt, command=cmd, bg=clr, fg="white", 
                     padx=12).grid(row=0, column=8+i, padx=3)
        
        # Main panels
        main = tk.PanedWindow(self.root, orient="horizontal")
        main.pack(fill="both", expand=True, padx=8, pady=8)
        
        # Stats panel
        left = tk.LabelFrame(main, text="📊 Stats & Alerts", font=("Arial", 10, "bold"))
        self.stats_box = scrolledtext.ScrolledText(left, width=22, height=32, font=("Courier", 9))
        self.stats_box.pack(fill="both", expand=True, padx=3, pady=3)
        main.add(left)
        
        # Packet table
        mid = tk.LabelFrame(main, text="📦 Packets", font=("Arial", 10, "bold"))
        self.tree = ttk.Treeview(mid, columns=("No", "Time", "Src", "Dst", "Proto", "Info"),
                                show="headings", height=28)
        for col, w in [("No", 40), ("Time", 70), ("Src", 110), ("Dst", 110), 
                      ("Proto", 60), ("Info", 180)]:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=w)
        
        ttk.Scrollbar(mid, command=self.tree.yview).pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=lambda *a: None)
        self.tree.pack(side="left", fill="both", expand=True, padx=3, pady=3)
        self.tree.bind("<<TreeviewSelect>>", self.show_detail)
        main.add(mid)
        
        # Details panel
        right = tk.LabelFrame(main, text="📄 Details", font=("Arial", 10, "bold"))
        self.detail_box = scrolledtext.ScrolledText(right, width=32, height=32, font=("Courier", 8))
        self.detail_box.pack(fill="both", expand=True, padx=3, pady=3)
        main.add(right)
        
        # Status bar
        self.status = tk.Label(self.root, text="Ready", bg="#34495e", fg="white", anchor="w", padx=8)
        self.status.pack(fill="x", side="bottom")
    
    def start(self):
        if self.sniffing: return
        try:
            count = int(self.count.get())
        except:
            return messagebox.showerror("Error", "Invalid count!")
        
        self.sniffing = True
        self.btn_start.config(state="disabled")
        self.btn_stop.config(state="normal")
        self.status.config(text="Capturing...")
        threading.Thread(target=self.sniff, args=(count,), daemon=True).start()
    
    def sniff(self, count):
        try:
            iface = None if self.iface.get() == "default" else self.iface.get()
            filters = {"all": "", "tcp": "tcp", "udp": "udp", "icmp": "icmp"}
            sniff(iface=iface, prn=lambda p: self.queue.put(p), count=count,
                 filter=filters.get(self.filter.get(), ""), store=False)
            self.root.after(0, lambda: self.status.config(
                text=f"Done - {len(self.packets)} packets, {len(self.alerts)} alerts"))
        except PermissionError:
            self.root.after(0, lambda: messagebox.showerror("Error", "Run with sudo!"))
        except Exception as e:
            self.root.after(0, lambda: messagebox.showerror("Error", str(e)))
        finally:
            self.sniffing = False
            self.root.after(0, lambda: (self.btn_start.config(state="normal"),
                                       self.btn_stop.config(state="disabled")))
    
    def update_queue(self):
        while not self.queue.empty():
            self.process(self.queue.get())
        self.root.after(100, self.update_queue)
    
    def process(self, pkt):
        self.packets.append(pkt)
        num, time = len(self.packets), datetime.now().strftime("%H:%M:%S")
        src = dst = proto = info = "N/A"
        
        if pkt.haslayer(IP):
            src, dst = pkt[IP].src, pkt[IP].dst
            
            if pkt.haslayer(TCP):
                proto = "TCP"
                self.stats["TCP"] += 1
                sport, dport = pkt[TCP].sport, pkt[TCP].dport
                info = f"{sport}→{dport}"
                
                # Security: Port scan & SYN flood detection
                self.port_tracker[src].add(dport)
                if len(self.port_tracker[src]) > 5:
                    self.add_alert(f"Port scan: {src}")
                
                if pkt[TCP].flags == "S":
                    self.stats[f"syn_{src}"] = self.stats.get(f"syn_{src}", 0) + 1
                    if self.stats[f"syn_{src}"] > 10:
                        self.add_alert(f"SYN flood: {src}")
                        
            elif pkt.haslayer(UDP):
                proto = "UDP"
                self.stats["UDP"] += 1
                info = f"{pkt[UDP].sport}→{pkt[UDP].dport}"
                
            elif pkt.haslayer(ICMP):
                proto = "ICMP"
                self.stats["ICMP"] += 1
                info = f"Type {pkt[ICMP].type}"
                
                # Security: ICMP flood detection
                self.stats[f"icmp_{src}"] = self.stats.get(f"icmp_{src}", 0) + 1
                if self.stats[f"icmp_{src}"] > 8:
                    self.add_alert(f"ICMP flood: {src}")
                        
        elif pkt.haslayer(ARP):
            proto = "ARP"
            self.stats["ARP"] += 1
            src, dst = pkt[ARP].psrc, pkt[ARP].pdst
            info = "Req" if pkt[ARP].op == 1 else "Reply"
        
        self.tree.insert("", "end", values=(num, time, src, dst, proto, info))
        self.tree.yview_moveto(1)
        self.update_stats()
        self.status.config(text=f"Packets: {num} | Alerts: {len(self.alerts)}")
    
    def add_alert(self, alert):
        if alert not in self.alerts:
            self.alerts.append(alert)
    
    def update_stats(self):
        self.stats_box.delete("1.0", "end")
        text = f"{'='*25}\nSTATISTICS\n{'='*25}\n\nTotal: {len(self.packets)}\n\n"
        
        for proto in ["TCP", "UDP", "ICMP", "ARP"]:
            count = self.stats.get(proto, 0)
            if len(self.packets) > 0:
                pct = count * 100 / len(self.packets)
                text += f"{proto:6} {count:4} ({pct:4.1f}%)\n{'█' * int(pct/5)}\n"
        
        if self.alerts:
            text += f"\n{'='*25}\n⚠️ ALERTS\n{'='*25}\n"
            for alert in self.alerts[-6:]:
                text += f"\n⚠️ {alert}"
        
        self.stats_box.insert("1.0", text)
    
    def show_detail(self, e):
        sel = self.tree.selection()
        if sel:
            num = int(self.tree.item(sel[0])["values"][0]) - 1
            if num < len(self.packets):
                self.detail_box.delete("1.0", "end")
                self.detail_box.insert("1.0", self.packets[num].show(dump=True))
    
    def stop(self):
        self.sniffing = False
        self.btn_stop.config(state="disabled")
        self.btn_start.config(state="normal")
    
    def save(self):
        if not self.packets:
            return messagebox.showwarning("Warning", "No packets!")
        
        f = filedialog.asksaveasfilename(defaultextension=".pcap",
                                         filetypes=[("PCAP", "*.pcap")])
        if f:
            try:
                wrpcap(f, self.packets)
                messagebox.showinfo("Success", f"Saved {len(self.packets)} packets")
            except Exception as e:
                messagebox.showerror("Error", str(e))
    
    def clear(self):
        if messagebox.askyesno("Clear", "Clear all?"):
            self.packets.clear()
            self.stats.clear()
            self.alerts.clear()
            self.port_tracker.clear()
            self.tree.delete(*self.tree.get_children())
            self.stats_box.delete("1.0", "end")
            self.detail_box.delete("1.0", "end")
            self.status.config(text="Ready")


if __name__ == "__main__":
    root = tk.Tk()
    PacketSniffer(root)
    root.mainloop()