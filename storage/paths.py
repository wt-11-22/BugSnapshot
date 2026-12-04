"""项目运行数据的统一路径配置。"""

from pathlib import Path

# 以源码所在位置为基准，不受启动时 PowerShell 当前目录影响。
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
REPORTS_DIR = DATA_DIR / "reports"
DB_PATH = DATA_DIR / "bugsnapshot.db"
