import os
import platform
import socket
import subprocess
from datetime import datetime

def _powershell(command):
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command],
            capture_output=True, text=True, timeout=15
        )
        return result.stdout.strip() if result.returncode == 0 else ""
    except Exception:
        return ""

def collect_system_info():
    memory = None
    try:
        raw = _powershell("(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory")
        if raw:
            memory = round(int(raw) / (1024 ** 3), 2)
    except Exception:
        pass
    cpu = _powershell("(Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name)")
    gpu = _powershell("(Get-CimInstance Win32_VideoController | Select-Object -ExpandProperty Name) -join '; '")
    return {
        "collected_at": datetime.now().isoformat(timespec="seconds"),
        "os": platform.platform(),
        "windows_version": platform.version(),
        "computer_name": socket.gethostname(),
        "architecture": platform.machine(),
        "cpu": cpu or platform.processor() or "未知",
        "gpu": gpu or "未知",
        "memory_gb": memory if memory is not None else "未知",
        "python_version": platform.python_version(),
        "python_executable": os.path.abspath(os.sys.executable)
    }
