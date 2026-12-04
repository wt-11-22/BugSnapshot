
"""受控修复执行器。

安全原则：
1. 必须经过用户明确批准。
2. 只允许执行固定白名单动作。
3. 不执行日志、诊断报告或外部输入提供的任意命令。
4. Windows 正常执行时，通过 UAC 直接启动系统 ipconfig.exe。
5. 不使用项目目录中的 Python 脚本执行管理员操作。
6. 命令执行成功不代表原始故障已经解决。
"""

import ctypes
import platform
import subprocess
from ctypes import wintypes


# =========================================================
# 一、固定白名单
# =========================================================

ALLOWED_ACTIONS = frozenset({
    "flush_dns_cache",
})

DNS_COMMAND = ["ipconfig", "/flushdns"]

SEE_MASK_NOCLOSEPROCESS = 0x00000040

SW_SHOWNORMAL = 1

WAIT_OBJECT_0 = 0x00000000
WAIT_TIMEOUT = 0x00000102

ERROR_CANCELLED = 1223

DEFAULT_TIMEOUT = 40


# =========================================================
# 二、异常类型
# =========================================================

class RepairError(RuntimeError):
    """修复操作发生错误。"""


class RepairCancelled(RepairError):
    """用户取消 Windows UAC 授权。"""


# =========================================================
# 三、Windows ShellExecuteEx 结构
# =========================================================

class SHELLEXECUTEINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("fMask", ctypes.c_ulong),
        ("hwnd", wintypes.HWND),
        ("lpVerb", wintypes.LPCWSTR),
        ("lpFile", wintypes.LPCWSTR),
        ("lpParameters", wintypes.LPCWSTR),
        ("lpDirectory", wintypes.LPCWSTR),
        ("nShow", ctypes.c_int),
        ("hInstApp", wintypes.HINSTANCE),
        ("lpIDList", ctypes.c_void_p),
        ("lpClass", wintypes.LPCWSTR),
        ("hkeyClass", wintypes.HKEY),
        ("dwHotKey", wintypes.DWORD),
        ("hIcon", wintypes.HANDLE),
        ("hProcess", wintypes.HANDLE),
    ]


# =========================================================
# 四、获取 Windows 系统目录
# =========================================================

def _get_system_directory():
    """通过 Windows API 获取系统目录，不依赖项目目录。"""

    if platform.system() != "Windows":
        raise RepairError("当前操作系统不是 Windows。")

    buffer = ctypes.create_unicode_buffer(32768)

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    get_system_directory = kernel32.GetSystemDirectoryW
    get_system_directory.argtypes = [
        wintypes.LPWSTR,
        wintypes.UINT,
    ]
    get_system_directory.restype = wintypes.UINT

    length = get_system_directory(
        buffer,
        len(buffer),
    )

    if length == 0:
        error_code = ctypes.get_last_error()
        raise RepairError(
            "无法获取 Windows 系统目录，错误代码：{}".format(
                error_code
            )
        )

    if length >= len(buffer):
        raise RepairError("Windows 系统目录长度超出缓冲区。")

    return buffer.value


# =========================================================
# 五、直接通过 UAC 启动系统 ipconfig.exe
# =========================================================

def _run_elevated_ipconfig(action, timeout=DEFAULT_TIMEOUT):
    """使用 UAC 执行固定的 Windows 系统命令。

    不启动 Python helper。
    不使用 cmd.exe。
    不使用 shell=True。
    """

    if action not in ALLOWED_ACTIONS:
        raise RepairError("修复动作不在白名单中。")

    if platform.system() != "Windows":
        raise RepairError("该修复动作仅支持 Windows。")

    system_directory = _get_system_directory()

    executable = system_directory.rstrip("\\/") + "\\ipconfig.exe"

    if action == "flush_dns_cache":
        parameters = "/flushdns"
    else:
        raise RepairError("未知修复动作。")

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    shell_execute_ex = shell32.ShellExecuteExW
    shell_execute_ex.argtypes = [
        ctypes.POINTER(SHELLEXECUTEINFO),
    ]
    shell_execute_ex.restype = wintypes.BOOL

    wait_for_single_object = kernel32.WaitForSingleObject
    wait_for_single_object.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
    ]
    wait_for_single_object.restype = wintypes.DWORD

    get_exit_code_process = kernel32.GetExitCodeProcess
    get_exit_code_process.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.DWORD),
    ]
    get_exit_code_process.restype = wintypes.BOOL

    close_handle = kernel32.CloseHandle
    close_handle.argtypes = [wintypes.HANDLE]
    close_handle.restype = wintypes.BOOL

    info = SHELLEXECUTEINFO()

    info.cbSize = ctypes.sizeof(SHELLEXECUTEINFO)
    info.fMask = SEE_MASK_NOCLOSEPROCESS
    info.hwnd = None
    info.lpVerb = "runas"
    info.lpFile = executable
    info.lpParameters = parameters
    info.lpDirectory = system_directory

    # 显示系统命令窗口，让用户能够看到执行过程。
    info.nShow = SW_SHOWNORMAL

    success = shell_execute_ex(ctypes.byref(info))

    if not success:
        error_code = ctypes.get_last_error()

        if error_code == ERROR_CANCELLED:
            raise RepairCancelled("用户取消了 Windows 管理员授权。")

        raise RepairError(
            "无法启动 Windows 修复命令，错误代码：{}".format(
                error_code
            )
        )

    process_handle = info.hProcess

    if not process_handle:
        raise RepairError("Windows 未返回有效的进程句柄。")

    try:
        wait_result = wait_for_single_object(
            process_handle,
            int(timeout * 1000),
        )

        if wait_result == WAIT_TIMEOUT:
            raise RepairError(
                "修复命令执行超时，无法确认命令是否完成。"
            )

        if wait_result != WAIT_OBJECT_0:
            error_code = ctypes.get_last_error()

            raise RepairError(
                "等待修复命令结束失败，错误代码：{}".format(
                    error_code
                )
            )

        exit_code = wintypes.DWORD()

        if not get_exit_code_process(
            process_handle,
            ctypes.byref(exit_code),
        ):
            error_code = ctypes.get_last_error()

            raise RepairError(
                "无法读取修复命令退出代码，错误代码：{}".format(
                    error_code
                )
            )

        return {
            "returncode": int(exit_code.value),
            "stdout": (
                "已通过 Windows UAC 启动系统 ipconfig.exe /flushdns。\n"
                "请根据命令窗口输出和后续测试确认执行效果。"
            ),
            "stderr": "",
        }

    finally:
        close_handle(process_handle)


# =========================================================
# 六、统一执行入口
# =========================================================

def execute_repair_plan(
    plan,
    approved=False,
    runner=None,
    is_windows=None,
    elevated_runner=None,
):
    """执行已经经过用户确认的修复方案。"""

    # 必须明确批准，不能依赖默认值。
    if approved is not True:
        raise RepairError("修复操作尚未获得用户明确批准。")

    if not isinstance(plan, dict):
        raise RepairError("修复方案格式无效。")

    if plan.get("executable") is not True:
        raise RepairError("该方案仅提供人工排查建议，不允许自动执行。")

    action = plan.get("action")

    if action not in ALLOWED_ACTIONS:
        raise RepairError("修复动作不在白名单中。")

    if is_windows is None:
        is_windows = platform.system() == "Windows"

    if not is_windows:
        raise RepairError("该修复动作仅支持 Windows。")

    try:
        # 测试入口：只允许调用固定命令，不接受外部命令参数。
        if runner is not None:
            completed = runner(
                list(DNS_COMMAND),
                capture_output=True,
                text=True,
                timeout=25,
                shell=False,
            )

            return_code = completed.returncode
            stdout = completed.stdout or ""
            stderr = completed.stderr or ""

        # 兼容测试注入的提权执行器。
        elif elevated_runner is not None:
            completed = elevated_runner(action)

            if isinstance(completed, dict):
                return_code = completed.get("returncode", 0)
                stdout = completed.get("stdout", "") or ""
                stderr = completed.get("stderr", "") or ""
            else:
                return_code = completed.returncode
                stdout = getattr(completed, "stdout", "") or ""
                stderr = getattr(completed, "stderr", "") or ""

        # 正常运行：直接通过 UAC 启动系统 ipconfig.exe。
        else:
            completed = _run_elevated_ipconfig(action)

            return_code = completed["returncode"]
            stdout = completed["stdout"]
            stderr = completed["stderr"]

        success = return_code == 0

        output = "\n".join(
            item for item in (stdout, stderr) if item
        )

        if not output:
            output = (
                "命令已结束，退出代码：{}".format(return_code)
            )

        if success:
            verification = (
                "DNS 缓存清理命令执行成功，但不能据此认定原始故障已经解决。"
                "请重新运行原来失败的程序或重新测试原来失败的域名，"
                "再人工确认故障是否消失。"
            )
            verification_status = "pending_manual"
            execution_status = "success"
        else:
            verification = (
                "DNS 缓存清理命令执行失败。"
                "原始故障尚未验证，请检查命令输出。"
            )
            verification_status = "unverified"
            execution_status = "failed"

        return {
            "success": success,
            "execution_status": execution_status,
            "verification_status": verification_status,
            "approved": True,
            "action": action,
            "return_code": return_code,
            "output": output,
            "verification": verification,
        }

    except RepairCancelled:
        # 保留独立的 UAC 取消异常，让调用者能够区分取消和失败。
        raise

    except RepairError:
        raise

    except subprocess.TimeoutExpired as exc:
        output = str(exc)

        return {
            "success": False,
            "execution_status": "failed",
            "verification_status": "unverified",
            "approved": True,
            "action": action,
            "return_code": None,
            "output": output,
            "verification": "命令执行超时，原始故障尚未验证。",
        }

    except Exception as exc:
        return {
            "success": False,
            "execution_status": "failed",
            "verification_status": "unverified",
            "approved": True,
            "action": action,
            "return_code": None,
            "output": "{}: {}".format(
                type(exc).__name__,
                exc,
            ),
            "verification": "修复执行异常，原始故障尚未验证。",
        }
