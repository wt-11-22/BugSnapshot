"""Windows 服务只读深度检测模块。

只读取 Windows 服务注册表配置、服务状态和文件信息。

不会：
1. 启动、停止或重启服务。
2. 修改注册表。
3. 修改、删除或修复文件。
4. 执行服务 ImagePath 中的程序或命令。
"""

import os
import re
import subprocess
from pathlib import Path
from datetime import datetime


def extract_service_name(message):
    """从服务启动失败事件中提取服务名称。"""

    text = str(message or "").strip()

    patterns = (
        r"([^\s，,。:：]+)\s+服务启动失败",
        r"服务\s*['\"“”]?([^'\"“”\s，,。:：]+)['\"“”]?\s*启动失败",
        r"(?:the\s+)?['\"]?([^'\"\s]+)['\"]?\s+service\s+failed\s+to\s+start",
        r"service\s+['\"]?([^'\"\s]+)['\"]?\s+failed\s+to\s+start",
    )

    for pattern in patterns:
        match = re.search(pattern, text, re.IGNORECASE)

        if match:
            name = match.group(1).strip()

            if name and name.lower() not in (
                "the", "windows", "service"
            ):
                return name

    return ""


def _decode_output(data):
    """兼容 Windows 命令输出编码。"""

    if isinstance(data, str):
        return data

    for encoding in ("mbcs", "utf-8", "gbk"):
        try:
            return data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            pass

    return data.decode("utf-8", errors="replace")


def _read_registry_config(service_name):
    """只读查询服务注册表配置。"""

    if os.name != "nt":
        return {
            "available": False,
            "error": "当前系统不是 Windows。",
        }

    try:
        import winreg

        key_path = (
            r"SYSTEM\CurrentControlSet\Services\{}".format(
                service_name
            )
        )

        access = winreg.KEY_READ

        if hasattr(winreg, "KEY_WOW64_64KEY"):
            access |= winreg.KEY_WOW64_64KEY

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            key_path,
            0,
            access,
        ) as key:

            values = {}

            for name in (
                "Type",
                "Start",
                "ImagePath",
                "DisplayName",
                "Description",
                "ObjectName",
            ):
                try:
                    value, value_type = winreg.QueryValueEx(
                        key, name
                    )
                    values[name] = value
                except FileNotFoundError:
                    values[name] = None

        return {
            "available": True,
            "values": values,
            "error": "",
        }

    except FileNotFoundError:
        return {
            "available": False,
            "error": "注册表中不存在该服务配置。",
        }

    except PermissionError:
        return {
            "available": False,
            "error": "读取服务注册表配置时权限不足。",
        }

    except Exception as exc:
        return {
            "available": False,
            "error": "读取服务注册表配置失败：{}".format(exc),
        }


def _service_type_text(value):
    """解释 Windows 服务类型。"""

    mapping = {
        1: "内核驱动（KERNEL_DRIVER）",
        2: "文件系统驱动（FILE_SYSTEM_DRIVER）",
        4: "适配器（ADAPTER）",
        8: "识别驱动（RECOGNIZER_DRIVER）",
        16: "独立进程服务（WIN32_OWN_PROCESS）",
        32: "共享进程服务（WIN32_SHARE_PROCESS）",
    }

    try:
        number = int(value)
    except (TypeError, ValueError):
        return "无法识别"

    return mapping.get(
        number,
        "其他服务类型（数值：{}）".format(number),
    )


def _start_type_text(value):
    """解释 Windows 服务启动类型。"""

    mapping = {
        0: "引导启动（BOOT_START）",
        1: "系统启动（SYSTEM_START）",
        2: "自动启动（AUTO_START）",
        3: "手动启动（DEMAND_START）",
        4: "禁用（DISABLED）",
    }

    try:
        number = int(value)
    except (TypeError, ValueError):
        return "无法识别"

    return mapping.get(
        number,
        "其他启动类型（数值：{}）".format(number),
    )


def _read_service_state(service_name):
    """通过 sc.exe query 只读查询服务状态。"""

    try:
        completed = subprocess.run(
            ["sc.exe", "query", service_name],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            shell=False,
            timeout=10,
            check=False,
        )

        output = _decode_output(completed.stdout)

        match = re.search(
            r"STATE\s*:\s*\d+\s+([A-Z_]+)",
            output,
            re.IGNORECASE,
        )

        if match:
            state = match.group(1).upper()

            state_mapping = {
                "RUNNING": "正在运行",
                "STOPPED": "已停止",
                "START_PENDING": "正在启动",
                "STOP_PENDING": "正在停止",
                "PAUSED": "已暂停",
                "CONTINUE_PENDING": "正在恢复",
                "PAUSE_PENDING": "正在暂停",
            }

            return {
                "state": state_mapping.get(state, state),
                "error": "",
            }

        return {
            "state": "",
            "error": output.strip() or "无法读取服务状态。",
        }

    except subprocess.TimeoutExpired:
        return {
            "state": "",
            "error": "读取服务状态超时。",
        }

    except Exception as exc:
        return {
            "state": "",
            "error": "读取服务状态失败：{}".format(exc),
        }


def _normalize_image_path(raw_path):
    """解析 ImagePath，无法可靠解析时不猜测。"""

    if raw_path is None:
        return {
            "path": "",
            "error": "ImagePath 未提供。",
        }

    value = str(raw_path).strip()

    if not value:
        return {
            "path": "",
            "error": "ImagePath 为空。",
        }

    value = os.path.expandvars(value)

    if value.startswith("\\??\\"):
        value = value[4:]
    elif value.startswith("\\\\?\\"):
        value = value[4:]

    if value.lower().startswith("\\systemroot"):
        system_root = os.environ.get(
            "SystemRoot", r"C:\Windows"
        )
        value = system_root + value[len("\\SystemRoot"):]

    if value.startswith('"'):
        end = value.find('"', 1)

        if end > 1:
            path = value[1:end].strip()
        else:
            return {
                "path": "",
                "error": "ImagePath 的引号不完整，无法安全解析。",
            }

    else:
        match = re.match(
            r"^(.*?\.(?:exe|sys))(?=\s|$)",
            value,
            re.IGNORECASE,
        )

        if match:
            path = match.group(1).strip()
        else:
            if " " in value:
                return {
                    "path": "",
                    "error": (
                        "ImagePath 未加引号且包含空格，"
                        "无法可靠区分文件路径和启动参数。"
                    ),
                }

            path = value

    if not path:
        return {
            "path": "",
            "error": "无法从 ImagePath 提取文件路径。",
        }

    return {
        "path": path,
        "error": "",
    }


def _paths_equal(path_a, path_b):
    """比较两个路径，忽略 Windows 路径大小写和格式差异。"""

    if not path_a or not path_b:
        return False

    try:
        a = os.path.normcase(os.path.normpath(str(path_a)))
        b = os.path.normcase(os.path.normpath(str(path_b)))
        return a == b
    except (OSError, ValueError, TypeError):
        return False


def _inspect_file_details(path_text):
    """只读检查文件、父目录和文件元数据。"""

    result = {
        "exists": False,
        "parent_exists": False,
        "readable": None,
        "size_bytes": None,
        "modified_time": "",
        "error": "",
    }

    try:
        file_path = Path(path_text)
        parent_path = file_path.parent

        result["parent_exists"] = parent_path.is_dir()

        if not file_path.exists():
            result["exists"] = False
            return result

        if not file_path.is_file():
            result["exists"] = False
            result["error"] = "目标路径存在，但不是普通文件。"
            return result

        result["exists"] = True

        # 只读取文件元数据。
        stat_info = file_path.stat()

        result["size_bytes"] = stat_info.st_size

        result["modified_time"] = datetime.fromtimestamp(
            stat_info.st_mtime
        ).strftime("%Y-%m-%d %H:%M:%S")

        # 只读打开文件，尝试读取一个字节。
        # 不修改文件内容。
        try:
            with open(str(file_path), "rb") as file_obj:
                file_obj.read(1)

            result["readable"] = True

        except PermissionError:
            result["readable"] = False
            result["error"] = "文件存在，但当前进程没有读取权限。"

        except OSError as exc:
            result["readable"] = False
            result["error"] = "读取文件失败：{}".format(exc)

    except PermissionError:
        result["error"] = "检查文件或目录时权限不足。"

    except (OSError, ValueError) as exc:
        result["error"] = "文件检查失败：{}".format(exc)

    return result


def _check_file_exists(raw_path):
    """检查服务文件及元数据，尝试识别中文路径编码异常。"""

    parsed = _normalize_image_path(raw_path)

    empty_result = {
        "path": "",
        "original_path": "",
        "exists": None,
        "status": "",
        "parent_exists": None,
        "readable": None,
        "size_bytes": None,
        "modified_time": "",
        "path_encoding_issue": False,
        "path_matches_registry": None,
        "error": "",
    }

    if parsed["error"]:
        empty_result["status"] = parsed["error"]
        empty_result["error"] = parsed["error"]
        return empty_result

    path_text = parsed["path"]

    # 先检查注册表路径直接解析后的文件。
    details = _inspect_file_details(path_text)

    actual_path = path_text
    encoding_issue = False

    # 如果没有找到，尝试识别常见的 GBK / Latin-1 编码错乱。
    if not details["exists"]:
        try:
            recovered_path = path_text.encode(
                "latin-1"
            ).decode("gbk")

            if recovered_path != path_text:
                recovered_details = _inspect_file_details(
                    recovered_path
                )

                if recovered_details["exists"]:
                    actual_path = recovered_path
                    details = recovered_details
                    encoding_issue = True

        except (UnicodeEncodeError, UnicodeDecodeError):
            pass

    exists = details["exists"]

    if exists:
        if encoding_issue:
            status = (
                "文件存在，但检测到中文路径编码异常；"
                "已找到实际文件路径，注册表原始值未修改。"
            )
        else:
            status = "文件存在。"

        if details["size_bytes"] == 0:
            status += " 文件大小为 0 字节。"

        if details["readable"] is False:
            status += " 文件当前无法读取。"

        if details["readable"] is True:
            status += " 文件只读打开检查通过。"

    else:
        if details["parent_exists"]:
            status = "父目录存在，但目标文件不存在。"
        else:
            status = "目标文件及其父目录未能确认存在。"

    return {
        "path": actual_path,
        "original_path": path_text,
        "exists": exists,
        "status": status,
        "parent_exists": details["parent_exists"],
        "readable": details["readable"],
        "size_bytes": details["size_bytes"],
        "modified_time": details["modified_time"],
        "path_encoding_issue": encoding_issue,
        "path_matches_registry": _paths_equal(
            path_text, actual_path
        ),
        "error": details["error"],
    }


def _build_diagnostic_findings(result):
    """根据只读检查结果整理诊断线索，不直接认定根因。"""

    findings = []

    if result.get("file_exists") is False:
        if result.get("parent_exists") is True:
            findings.append(
                "驱动所在父目录存在，但目标文件不存在。"
            )
        elif result.get("parent_exists") is False:
            findings.append(
                "驱动所在父目录也未能确认存在。"
            )

    if result.get("path_encoding_issue"):
        findings.append(
            "注册表 ImagePath 存在中文路径编码异常，"
            "但已通过编码转换找到实际文件。"
        )

    if result.get("file_exists") is True:
        if result.get("file_size_bytes") == 0:
            findings.append(
                "驱动文件大小为 0 字节，需要进一步核实文件完整性。"
            )

        if result.get("file_readable") is False:
            findings.append(
                "驱动文件存在，但当前进程无法读取。"
            )

        if result.get("file_readable") is True:
            findings.append(
                "驱动文件只读打开检查通过。"
            )

    if result.get("file_exists") is True:
        if result.get("path_encoding_issue"):
            findings.append(
                "当前文件存在性检查通过，不能仅凭路径编码异常"
                "断定它就是服务启动失败的原因。"
            )

    if result.get("state") == "已停止":
        findings.append(
            "服务当前处于停止状态；这不能单独证明停止原因。"
        )

    if not findings:
        findings.append(
            "当前只读检查没有发现明确的文件缺失证据，"
            "仍需结合驱动加载日志和系统事件进一步分析。"
        )

    return findings


def inspect_service(service_name):
    """读取 Windows 服务配置、状态和文件深度信息。"""

    service_name = str(service_name or "").strip()

    if not service_name:
        return {
            "success": False,
            "service_name": "",
            "error": "没有从故障证据中提取到服务名称。",
        }

    if os.name != "nt":
        return {
            "success": False,
            "service_name": service_name,
            "error": "当前系统不是 Windows。",
        }

    registry = _read_registry_config(service_name)
    state_result = _read_service_state(service_name)

    result = {
        "success": registry["available"],
        "service_name": service_name,
        "display_name": "",
        "description": "",
        "service_type": "",
        "start_type": "",
        "state": state_result.get("state", ""),
        "image_path": "",
        "file_path": "",
        "file_exists": None,
        "file_status": "",
        "account": "",

        # 新增深度检测字段。
        "parent_exists": None,
        "file_readable": None,
        "file_size_bytes": None,
        "file_modified_time": "",
        "path_encoding_issue": False,
        "path_matches_registry": None,
        "diagnostic_findings": [],

        "error": "",
    }

    if not registry["available"]:
        result["error"] = registry.get("error", "")

        if state_result.get("error"):
            result["error"] += (
                "\n服务状态：" + state_result["error"]
            )

        return result

    values = registry["values"]

    result["display_name"] = str(
        values.get("DisplayName") or ""
    )

    result["description"] = str(
        values.get("Description") or ""
    )

    result["account"] = str(
        values.get("ObjectName") or ""
    )

    service_type = values.get("Type")

    if service_type is not None:
        result["service_type"] = _service_type_text(
            service_type
        )

    start_type = values.get("Start")

    if start_type is not None:
        result["start_type"] = _start_type_text(
            start_type
        )

    raw_image_path = values.get("ImagePath")

    if raw_image_path is not None:
        result["image_path"] = str(raw_image_path)

        file_result = _check_file_exists(raw_image_path)

        result["file_path"] = file_result["path"]
        result["file_exists"] = file_result["exists"]
        result["file_status"] = file_result["status"]

        result["parent_exists"] = file_result["parent_exists"]
        result["file_readable"] = file_result["readable"]
        result["file_size_bytes"] = file_result["size_bytes"]
        result["file_modified_time"] = file_result["modified_time"]
        result["path_encoding_issue"] = file_result[
            "path_encoding_issue"
        ]
        result["path_matches_registry"] = file_result[
            "path_matches_registry"
        ]

        if file_result.get("error"):
            if result["error"]:
                result["error"] += "\n"

            result["error"] += file_result["error"]

    if state_result.get("error"):
        if result["error"]:
            result["error"] += "\n"

        result["error"] += state_result["error"]

    result["diagnostic_findings"] = (
        _build_diagnostic_findings(result)
    )

    return result