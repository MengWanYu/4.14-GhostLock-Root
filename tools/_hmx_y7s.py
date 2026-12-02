"""Persistent headless IDA MCP runner for x70 vmlinux.

Keeps ONE supervisor alive; pays the ~30s i64 open cost once per invocation
chain only when needed (supervisor keeps sessions across script runs is NOT
possible — each run is a new supervisor; within one run it's one open).

Usage:
  python _hmx.py <tool> '<json_args>'          # single call
  python _hmx.py chain <<EOF ... EOF            # multi-call script (one open)
"""
import json, subprocess, sys, os, threading

PYEXE = r"C:\Users\<USER>\AppData\Local\Programs\Python\Python313\python.exe"
ARGS = ["-m", "idalib_mcp", "--stdio", "--max-workers", "4",
        "--ida-home", r"C:\Program Files\IDA Professional 9.0"]
ENV = {
    "IDADIR": r"C:\Program Files\IDA Professional 9.0",
    "IDA_MCP_OPEN_TIMEOUT": "1800",
    "START_MCP_TIMEOUT_MS": "300000",
    "RUN_MCP_TIMEOUT_MS": "300000",
}
IDB = r"G:\Brands\vivo\Y系列\y7s-adapt\kernel\vmlinux_y7s_A11.elf.i64"

class Client:
    def __init__(self):
        env = dict(os.environ)
        env.update(ENV)
        self.proc = subprocess.Popen(
            [PYEXE, *ARGS], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env=env)
        self._id = 0
        self._lock = threading.Lock()

    def _rpc(self, method, params):
        with self._lock:
            self._id += 1
            rid = self._id
            msg = json.dumps({"jsonrpc": "2.0", "id": rid, "method": method,
                              "params": params}) + "\n"
            self.proc.stdin.write(msg.encode())
            self.proc.stdin.flush()
            while True:
                line = self.proc.stdout.readline()
                if not line:
                    raise RuntimeError("server closed")
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                if obj.get("id") == rid:
                    return obj

    def call(self, name, args):
        r = self._rpc("tools/call", {"name": name, "arguments": args})
        if "error" in r:
            return {"__error__": json.dumps(r["error"])[:1500]}
        out = []
        for c in r["result"].get("content", []):
            if c.get("type") == "text":
                out.append(c["text"])
        return {"__text__": "\n".join(out)}

def cleanup_tree(proc):
    """Kill supervisor and all idalib workers (they leak if only parent dies)."""
    proc.kill()
    subprocess.run(["powershell", "-NoProfile", "-Command",
        "Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | "
        "Where-Object { $_.CommandLine -match 'idalib' } | "
        "ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"],
        capture_output=True)

def open_session(c):
    r = c.call("idb_open", {"input_path": IDB})
    if "__error__" in r:
        raise RuntimeError("open failed: " + r["__error__"])
    sid = json.loads(r["__text__"])["session"]["session_id"]
    return sid

def call_db(c, sid, tool, args):
    args = dict(args)
    args["database"] = sid
    r = c.call(tool, args)
    return r.get("__text__", "") if "__error__" not in r else "ERROR: " + r["__error__"]

if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    c = Client()
    try:
        sid = open_session(c)
        if sys.argv[1] == "chain":
            # read call list from stdin: each line "tool json_args"
            for line in sys.stdin:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                tool, _, argstr = line.partition(" ")
                args = json.loads(argstr) if argstr.strip() else {}
                print("=== CALL", tool, json.dumps(args, ensure_ascii=False)[:120])
                print(call_db(c, sid, tool, args))
        else:
            tool = sys.argv[1]
            args = json.loads(sys.argv[2]) if len(sys.argv) > 2 else {}
            print(call_db(c, sid, tool, args))
    finally:
        cleanup_tree(c.proc)
