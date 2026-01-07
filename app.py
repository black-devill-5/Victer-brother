import threading
import json
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from scanner import scan_target


class App:
    def __init__(self, root):
        self.root = root
        root.title("Vulnerability Scanner (basic)")

        frm = ttk.Frame(root, padding=12)
        frm.grid(sticky="nsew")

        ttk.Label(frm, text="Target (host or URL):").grid(row=0, column=0, sticky="w")
        self.target_var = tk.StringVar(value="localhost")
        self.target_entry = ttk.Entry(frm, width=40, textvariable=self.target_var)
        self.target_entry.grid(row=0, column=1, sticky="w")

        self.start_btn = ttk.Button(frm, text="Start Scan", command=self.start_scan)
        self.start_btn.grid(row=0, column=2, padx=6)

        self.export_btn = ttk.Button(frm, text="Export JSON", command=self.export_json)
        self.export_btn.grid(row=0, column=3)

        self.results = tk.Text(frm, width=100, height=30)
        self.results.grid(row=1, column=0, columnspan=4, pady=8)

        root.columnconfigure(0, weight=1)
        root.rowconfigure(0, weight=1)

        self.last_report = None

    def start_scan(self):
        target = self.target_var.get().strip()
        if not target:
            messagebox.showwarning("Input needed", "Please enter a target host or URL")
            return
        self.start_btn.config(state="disabled")
        self.results.delete("1.0", tk.END)
        threading.Thread(target=self._run_scan, args=(target,), daemon=True).start()

    def _run_scan(self, target):
        try:
            self._append(f"Scanning {target}...\n")
            report = scan_target(target)
            self.last_report = report
            self._append(json.dumps(report, indent=2))
        except Exception as e:
            self._append(f"Error: {e}\n")
        finally:
            self.start_btn.config(state="normal")

    def _append(self, text):
        def _inner():
            self.results.insert(tk.END, text + "\n")
            self.results.see(tk.END)

        self.root.after(0, _inner)

    def export_json(self):
        if not self.last_report:
            messagebox.showinfo("No report", "Run a scan first")
            return
        path = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON files","*.json")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self.last_report, f, indent=2)
            messagebox.showinfo("Saved", f"Report saved to {path}")
        except Exception as e:
            messagebox.showerror("Error", str(e))


def run_app():
    root = tk.Tk()
    app = App(root)
    root.mainloop()
