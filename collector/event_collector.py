
import json
import platform
import subprocess


def collect_windows_events(start_time, end_time, limit=200):
    """
    采集指定时间范围内的 Windows Application/System 事件。

    设计原则：
    1. 所有符合时间范围的事件都保留，包括已知问题 R001。
    2. R001 只增加 known_issue 标记，不过滤、不丢弃。
    3. 普通事件和已知问题事件共同参与 limit 限制。
    4. 优先保留时间较新的事件，避免大量重复事件挤掉其他事件。
    5. 返回结构兼容原有调用方式。
    """

    if platform.system() != "Windows":
        return []

    try:
        limit = max(1, int(limit))
    except (TypeError, ValueError):
        limit = 200

    start = start_time.strftime("%Y-%m-%dT%H:%M:%S")
    end = end_time.strftime("%Y-%m-%dT%H:%M:%S")

    ps = r"""
$start = [datetime]::Parse('%s')
$end = [datetime]::Parse('%s')
$limit = %d

try {
    $events = @(
        Get-WinEvent -FilterHashtable @{
            LogName = @('Application', 'System')
            StartTime = $start
            EndTime = $end
        } -ErrorAction Stop |
        Sort-Object TimeCreated -Descending |
        Select-Object -First $limit
    )
}
catch {
    if ($_.FullyQualifiedErrorId -like '*NoMatchingEventsFound*') {
        $events = @()
    }
    else {
        throw
    }
}

$result = @(
    foreach ($event in $events) {
        $message = [string]$event.Message

        $isKnownR001 = (
            $event.Id -eq 7000 -and
            $event.ProviderName -eq 'Service Control Manager' -and
            $message -match '(?i)jwNetfilter'
        )

        [pscustomobject]@{
            TimeCreated = $event.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
            Id = $event.Id
            LevelDisplayName = $event.LevelDisplayName
            ProviderName = $event.ProviderName
            LogName = $event.LogName
            Message = $message
            KnownIssue = [bool]$isKnownR001
            KnownIssueId = if ($isKnownR001) { 'R001' } else { '' }
        }
    }
)

ConvertTo-Json -InputObject $result -Depth 4 -Compress
""" % (start, end, limit)

    try:
        result = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                ps
            ],
            capture_output=True,
            text=True,
            timeout=45
        )

    except FileNotFoundError as exc:
        raise RuntimeError(
            "未找到 Windows PowerShell，无法采集系统事件。"
        ) from exc

    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            "Windows 事件采集超过 45 秒，已停止等待。"
        ) from exc

    if result.returncode != 0:
        detail = (
            result.stderr or result.stdout or "无详细错误信息"
        ).strip()

        raise RuntimeError(
            "PowerShell 采集 Windows 事件失败：{}".format(
                detail[:1000]
            )
        )

    if not result.stdout.strip():
        return []

    try:
        data = json.loads(result.stdout)

    except ValueError as exc:
        raise RuntimeError(
            "Windows 事件采集结果不是有效 JSON。"
        ) from exc

    if isinstance(data, dict):
        data = [data]

    if not isinstance(data, list):
        raise RuntimeError(
            "Windows 事件采集结果格式不正确。"
        )

    cleaned = []

    for item in data:

        if not isinstance(item, dict):
            continue

        known_issue = item.get("KnownIssue") is True

        cleaned.append({
            "time": str(item.get("TimeCreated", "")),
            "event_id": item.get("Id"),
            "level": item.get("LevelDisplayName", ""),
            "source": item.get("ProviderName", ""),
            "log": item.get("LogName", ""),
            "message": item.get("Message", ""),

            # 只标记，不过滤。
            "known_issue": known_issue,
            "known_issue_id": (
                item.get("KnownIssueId", "")
                if known_issue else ""
            ),

            # 兼容旧字段，明确不再表示忽略。
            "_bugsnapshot_ignored_known_issue": False
        })

    return cleaned
